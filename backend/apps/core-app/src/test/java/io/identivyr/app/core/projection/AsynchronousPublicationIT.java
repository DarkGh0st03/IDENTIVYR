package io.identivyr.app.core.projection;

import static io.identivyr.app.core.projection.ProjectionLab.grant;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.identivyr.app.core.observation.ConnectorAuthorization;
import io.identivyr.app.core.observation.IngestRejection;
import io.identivyr.app.core.observation.JdbcObservationStore;
import io.identivyr.app.core.observation.JdbcObservationStore.AbandonmentRefused;
import io.identivyr.app.core.observation.JdbcObservationStore.Attempt;
import io.identivyr.app.core.observation.JdbcObservationStore.Attempted;
import io.identivyr.app.core.observation.JdbcObservationStore.Completed;
import io.identivyr.app.core.observation.JdbcObservationStore.ObservationStoreUnavailableException;
import io.identivyr.app.core.observation.JdbcObservationStore.PublicationAuthorizer;
import io.identivyr.app.core.observation.JdbcObservationStore.RejectionReason;
import io.identivyr.app.core.observation.ObservationPublicationProperties;
import io.identivyr.app.core.observation.ObservationPublisher;
import io.identivyr.app.core.persistence.PlatformTestDatabase;
import io.identivyr.observation.projection.Projection.Applicability;
import io.identivyr.observation.projection.Projection.DiscoveryHealth;
import io.identivyr.observation.projection.Projection.Finding;
import io.identivyr.observation.projection.Projection.IdentityConfidence;
import io.identivyr.observation.projection.Projection.Reason;
import io.identivyr.platform.security.metrics.Metrics;
import java.sql.Connection;
import java.sql.SQLException;
import java.sql.Statement;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;
import org.junit.jupiter.params.provider.ValueSource;

/**
 * Received runs and their publication (R-1, ADR-047): several publishers, failures at every step, revocation
 * and recovery, against a real database. A publisher here is the deployed {@link ObservationPublisher}, driven
 * step by step on the lab's clock, so that a pause passes when the test says so. Rows named {@code gate-*} wait
 * for a lock the test holds, which keeps a publication running for as long as the test needs.
 */
class AsynchronousPublicationIT {

    private static final String NS = "namespace:a";
    private static final Duration PAUSE = Duration.ofSeconds(10);
    private static final int ATTEMPTS = 3;
    private static final int LOCK = 4712;
    private static PlatformTestDatabase db;

    @BeforeAll
    static void start() {
        db = PlatformTestDatabase.dedicated();
        db.superuser("""
                CREATE SCHEMA async_it;
                CREATE TABLE async_it.poison (k text);
                GRANT USAGE ON SCHEMA async_it TO identivyr_app;
                GRANT SELECT ON async_it.poison TO identivyr_app;
                CREATE FUNCTION async_it.item() RETURNS trigger LANGUAGE plpgsql SET lock_timeout = 0 AS $$
                BEGIN
                    IF NEW.native_id LIKE 'gate-%' THEN PERFORM pg_advisory_xact_lock_shared(4712); END IF;
                    IF EXISTS (SELECT 1 FROM async_it.poison WHERE k = NEW.native_id) THEN
                        RAISE EXCEPTION 'injected secret-content' USING ERRCODE = 'XX000'; END IF;
                    RETURN NEW;
                END $$;
                CREATE TRIGGER zz_it BEFORE INSERT OR UPDATE ON identivyr.source_object FOR EACH ROW EXECUTE FUNCTION async_it.item();
                """);
    }

    @AfterAll
    static void stop() {
        db.close();
    }

    @AfterEach
    void nothingIsLeftBehind() {
        db.superuser("TRUNCATE async_it.poison");
        String left = db.superuser("SELECT string_agg(source_system, ' ') FROM identivyr.observation_run WHERE status = 'COMPLETING'");
        ProjectionLab lab = new ProjectionLab(db);
        while (lab.store.rejectExhausted(Clock.systemUTC().instant(), 0).isPresent()) {
            // one at a time: a test that fails must not fail the next ones
        }
        assertThat(left).as("runs left received, which another test would publish").isEmpty();
    }

    // --- Two publishers -----------------------------------------------------------------------------

    @Test
    @DisplayName("Several publishers over several runs: each run is published once, and none is missed")
    void severalPublishersPublishEveryRunOnce() throws Exception {
        List<ProjectionLab.Run> runs = new ArrayList<>();
        ProjectionLab lab = new ProjectionLab(db);
        for (int i = 0; i < 12; i++) {
            String s = configure(lab, "many");
            ProjectionLab.Run run = lab.run(s).object(NS, "k8s.role", "r1").object(NS, "k8s.role", "r2").delivered();
            assertThat(run.receive()).isEqualTo(received(false));
            runs.add(run);
        }
        List<CompletableFuture<Integer>> publishers = new ArrayList<>();
        for (int p = 0; p < 4; p++) {
            ObservationPublisher publisher = publisher(lab);
            publishers.add(CompletableFuture.supplyAsync(() -> {
                int steps = 0;
                while (publisher.publishNext()) {
                    steps++;
                }
                return steps;
            }));
        }
        int steps = 0;
        for (CompletableFuture<Integer> p : publishers) {
            steps += p.get(60, TimeUnit.SECONDS);
        }
        assertThat(steps).isEqualTo(12); // no attempt was made twice
        for (ProjectionLab.Run run : runs) {
            assertThat(state(run)).isEqualTo("PUBLISHED:1");
            assertThat(run.receive()).isEqualTo(new Completed("PUBLISHED", true, Optional.empty()));
            assertThat(versions(run)).isEqualTo("2");
        }
    }

    @Test
    @DisplayName("A publication that outlasts its pause is not begun again by another publisher, nor given up at its last attempt")
    void aRunningPublicationIsLeftAlone() throws Exception {
        ProjectionLab lab = new ProjectionLab(db);
        ProjectionLab.Run run = gated(lab, configure(lab, "slow"));
        db.superuser("INSERT INTO async_it.poison VALUES ('r1')");
        ObservationPublisher first = publisher(lab);
        for (int attempt = 1; attempt < ATTEMPTS; attempt++) {
            assertThat(first.publishNext()).isTrue();
            assertThat(state(run)).isEqualTo("COMPLETING:" + attempt);
            lab.advance(PAUSE.multipliedBy(attempt).minusMillis(1)); // the pause grows with the attempts
            assertThat(first.publishNext()).isFalse();
            lab.advance(Duration.ofMillis(1));
        }
        db.superuser("TRUNCATE async_it.poison");
        try (Gate gate = new Gate()) {
            CompletableFuture<Boolean> last = CompletableFuture.supplyAsync(first::publishNext);
            gate.awaitWaiter();
            lab.advance(Duration.ofHours(1));
            assertThat(publisher(lab).publishNext()).isFalse(); // due, without attempts left, and locked
            assertThat(state(run)).isEqualTo("COMPLETING:3");
            assertThat(last).isNotDone();
            gate.open();
            assertThat(last.get(30, TimeUnit.SECONDS)).isTrue();
        }
        assertThat(state(run)).isEqualTo("PUBLISHED:3");

        ProjectionLab.Run other = gated(lab, configure(lab, "slow"));
        try (Gate gate = new Gate()) {
            CompletableFuture<Boolean> running = CompletableFuture.supplyAsync(publisher(lab)::publishNext);
            gate.awaitWaiter();
            lab.advance(Duration.ofHours(1));
            assertThat(publisher(lab).publishNext()).isFalse(); // due, with attempts left: passed over, not waited for
            assertThat(state(other)).isEqualTo("COMPLETING:1");
            gate.open();
            assertThat(running.get(30, TimeUnit.SECONDS)).isTrue();
        }
        assertThat(state(other)).isEqualTo("PUBLISHED:1");
    }

    @Test
    @DisplayName("Fencing: a publisher whose attempt was superseded changes nothing, before and after the later one publishes")
    void anObsoleteAttemptChangesNothing() {
        ProjectionLab lab = new ProjectionLab(db);
        ProjectionLab.Run run = lab.run(configure(lab, "fence")).object(NS, "k8s.role", "r1").delivered();
        run.receive();
        Attempt obsolete = begin(lab).orElseThrow();
        assertThat(begin(lab)).isEmpty(); // the pause of the first
        lab.advance(PAUSE);
        Attempt current = begin(lab).orElseThrow();
        assertThat(List.of(obsolete.number(), current.number())).containsExactly(1, 2);

        assertThat(lab.store.publish(obsolete, clock(lab), allowed())).isInstanceOf(Attempted.Superseded.class);
        assertThat(lab.store.publish(obsolete, clock(lab), revoked())).isInstanceOf(Attempted.Superseded.class);
        String before = row(run);
        lab.store.postpone(obsolete, lab.now.plus(Duration.ofHours(1)), PAUSE); // nor puts off the later one
        assertThat(row(run)).isEqualTo(before);
        assertThat(state(run)).isEqualTo("COMPLETING:2");
        assertThat(versions(run)).isEqualTo("0");

        assertThat(lab.store.publish(current, clock(lab), allowed())).isInstanceOf(Attempted.Published.class);
        String row = row(run);
        assertThat(lab.store.publish(obsolete, clock(lab), allowed())).isInstanceOf(Attempted.Superseded.class);
        assertThat(lab.store.publish(current, clock(lab), allowed())).isInstanceOf(Attempted.Superseded.class);
        assertThat(row(run)).isEqualTo(row);
        assertThat(versions(run)).isEqualTo("1");
    }

    // --- Receipt ------------------------------------------------------------------------------------

    @Test
    @DisplayName("Concurrent identical receipts are one receipt; a different completion never replaces it")
    void concurrentReceipts() throws Exception {
        ProjectionLab lab = new ProjectionLab(db);
        String s = configure(lab, "receipts");
        ProjectionLab.Run run = lab.run(s).object(NS, "k8s.role", "r1").delivered();
        List<CompletableFuture<String>> answers = new ArrayList<>();
        for (int i = 0; i < 8; i++) {
            boolean same = i % 2 == 0;
            answers.add(CompletableFuture.supplyAsync(() -> {
                try {
                    return same ? "same:" + run.receive().status() : "other:" + receive(lab, run, "other", ProjectionLab.PEER).status();
                } catch (IngestRejection e) {
                    return (same ? "same:" : "other:") + e.code();
                }
            }));
        }
        List<String> seen = new ArrayList<>();
        for (CompletableFuture<String> a : answers) {
            seen.add(a.get(30, TimeUnit.SECONDS));
        }
        // Whichever came first was received, by all who sent it; the other was refused, each time.
        assertThat(new java.util.TreeSet<>(seen)).isIn(java.util.Set.of("same:COMPLETING", "other:completion-conflict"),
                java.util.Set.of("other:COMPLETING", "same:completion-conflict"));
        assertThat(publisher(lab).publishNext()).isTrue();
        assertThat(state(run)).isEqualTo("PUBLISHED:1");
        boolean sameWon = seen.contains("same:COMPLETING");
        assertThatThrownBy(() -> {
            if (sameWon) {
                receive(lab, run, "other", ProjectionLab.PEER);
            } else {
                run.receive();
            }
        }).hasMessageContaining("run-closed");
    }

    @Test
    @DisplayName("While a run is published, everything sent for it is answered at once, and nothing of it is visible")
    void duringALongPublication() throws Exception {
        ProjectionLab lab = new ProjectionLab(db);
        String s = configure(lab, "during");
        assertThat(lab.run(s).object(NS, "k8s.role", "r0").object(NS, "k8s.role", "r1").publish()).isEqualTo("PUBLISHED");
        lab.advance(Duration.ofMinutes(1));
        ProjectionLab.Run run = gated(lab, s);
        var published = lab.source(s);
        String before = view(lab, s);
        try (Gate gate = new Gate()) {
            CompletableFuture<Boolean> publication = CompletableFuture.supplyAsync(publisher(lab)::publishNext);
            gate.awaitWaiter();
            long start = System.nanoTime();
            assertThat(run.receive()).isEqualTo(received(true));
            assertThatThrownBy(() -> receive(lab, run, "other", ProjectionLab.PEER)).hasMessageContaining("completion-conflict");
            assertThatThrownBy(() -> receive(lab, run, null, "spiffe://identivyr.lab/read-plane/another")).hasMessageContaining("unknown-run");
            assertThatThrownBy(() -> lab.run(s).open()).hasMessageContaining("run-in-progress");
            assertThatThrownBy(() -> abandon(lab, run)).isInstanceOfSatisfying(AbandonmentRefused.class, e -> {
                assertThat(e.status()).isEqualTo(409);
                assertThat(e.code()).isEqualTo("run-completing");
            });
            assertThat(view(lab, s)).isEqualTo(before);
            var source = lab.source(s);
            assertThat(source.openRun().run().runId()).isEqualTo(run.id.value());
            assertThat(source.latestPublished()).isEqualTo(published.latestPublished());
            assertThat(source.latestClosedAttempt()).isEqualTo(published.latestClosedAttempt());
            assertThat(source.health()).isEqualTo(published.health());
            assertThat(source.unsuccessfulSinceLatestPublished()).isEmpty();
            assertThat(source.epoch()).isEqualTo(published.epoch());
            assertThat(Duration.ofNanos(System.nanoTime() - start)).isLessThan(Duration.ofSeconds(4)); // lock_timeout is 5 s
            assertThat(publication).isNotDone();
            gate.open();
            publication.get(30, TimeUnit.SECONDS);
        }
        assertThat(view(lab, s)).isNotEqualTo(before).contains("gate-1", "r0=NOT_OBSERVED_IN_COMPLETE_RUN");
        assertThat(lab.source(s).openRun()).isNull();
    }

    // --- Failures and recovery ----------------------------------------------------------------------

    @ParameterizedTest(name = "crash {0}")
    @ValueSource(strings = {"after the receipt", "after the attempt was recorded", "during the publication", "of the database"})
    @DisplayName("A crash at any step loses nothing: another publisher finishes, once")
    void aCrashLosesNothing(String when) throws Exception {
        ProjectionLab lab = new ProjectionLab(db);
        ProjectionLab.Run run = gated(lab, configure(lab, "crash"));
        int used = switch (when) {
            case "after the receipt" -> 0; // the process that received it never looked for work
            case "after the attempt was recorded" -> begin(lab).orElseThrow().number(); // and never came back
            default -> {
                try (Gate gate = new Gate()) {
                    CompletableFuture<Boolean> publication = CompletableFuture.supplyAsync(publisher(lab)::publishNext);
                    String pid = gate.awaitWaiter();
                    if (when.equals("during the publication")) {
                        db.superuser("SELECT pg_terminate_backend(" + pid + ")");
                    } else {
                        // One killed backend makes PostgreSQL drop every session and recover from its log.
                        db.container().execInContainer("kill", "-9", pid);
                    }
                    assertThat(publication.get(60, TimeUnit.SECONDS)).isTrue(); // an attempt that failed, not a crash of the publisher
                }
                awaitDatabase();
                yield 1;
            }
        };
        assertThat(state(run)).isEqualTo("COMPLETING:" + used);
        assertThat(versions(run)).isEqualTo("0");
        if (used == 1) {
            assertThat(publisher(lab).publishNext()).isFalse(); // the pause
            lab.advance(PAUSE);
        }
        assertThat(publisher(lab).publishNext()).isTrue();
        assertThat(state(run)).isEqualTo("PUBLISHED:" + (used + 1));
        assertThat(versions(run)).isEqualTo("2");
        lab.advance(Duration.ofHours(1));
        assertThat(publisher(lab).publishNext()).isFalse(); // after the commit there is nothing to repeat
    }

    @Test
    @DisplayName("A run that cannot be published is rejected after its attempts; the others do not wait for it; its source is free")
    void aPoisonRunIsRejectedAndStopsNobody() {
        ProjectionLab lab = new ProjectionLab(db);
        String bad = configure(lab, "poison");
        assertThat(lab.run(bad).object(NS, "k8s.role", "r0").publish()).isEqualTo("PUBLISHED");
        lab.advance(Duration.ofMinutes(1));
        String before = view(lab, bad);
        ProjectionLab.Run poison = lab.run(bad).object(NS, "k8s.role", "bad-1").delivered();
        poison.receive();
        db.superuser("INSERT INTO async_it.poison VALUES ('bad-1')");
        for (int attempt = 1; attempt <= ATTEMPTS; attempt++) {
            lab.advance(Duration.ofMillis(1));
            ProjectionLab.Run good = lab.run(configure(lab, "healthy")).object(NS, "k8s.role", "r1").delivered();
            good.receive();
            ObservationPublisher publisher = publisher(lab); // with the policy that has the new source
            assertThat(publisher.publishNext()).isTrue(); // the poison run, due first
            assertThat(state(poison)).isEqualTo("COMPLETING:" + attempt);
            assertThat(state(good)).isEqualTo("COMPLETING:0");
            assertThat(publisher.publishNext()).isTrue(); // and the healthy one right after it, not after its pause
            assertThat(state(good)).isEqualTo("PUBLISHED:1");
            assertThat(publisher.publishNext()).isFalse();
            lab.advance(PAUSE.multipliedBy(attempt));
        }
        assertThat(publisher(lab).publishNext()).isTrue();
        assertThat(state(poison)).isEqualTo("REJECTED:3");
        assertThat(db.superuser("SELECT close_reason || ':' || outcome || ':' || (completion_document IS NULL) || ':' || (rejection_basis IS NULL)"
                + " FROM identivyr.observation_run WHERE run_id = '" + poison.id + "'")).isEqualTo("PUBLICATION_FAILED:COMPLETE:true:true");
        assertThat(poison.receive()).isEqualTo(new Completed("REJECTED", true, Optional.of("publication-failed")));
        // What was published stays, qualified as after every run that did not succeed (M1.3).
        assertThat(before).contains("CONTEMPORARY");
        assertThat(view(lab, bad)).isEqualTo(before.replace("CONTEMPORARY", "UNCERTAIN"));
        assertThat(lab.source(bad).toString()).contains("PUBLICATION_FAILED");
        assertThat(lab.run(bad).object(NS, "k8s.role", "r0").publish()).isEqualTo("PUBLISHED");
    }

    @Test
    @DisplayName("The pause begins when an attempt fails: a publication that takes longer than its pause still has one, behind the others")
    void thePauseFollowsALongAttempt() throws Exception {
        ProjectionLab lab = new ProjectionLab(db);
        ProjectionLab.Run slow = gated(lab, configure(lab, "slow-failure"));
        try (Gate gate = new Gate()) {
            CompletableFuture<Boolean> publication = CompletableFuture.supplyAsync(publisher(lab)::publishNext);
            String pid = gate.awaitWaiter();
            lab.advance(Duration.ofMinutes(2)); // its pause of 10 s, counted from the beginning, is long over
            db.superuser("SELECT pg_terminate_backend(" + pid + ")");
            assertThat(publication.get(60, TimeUnit.SECONDS)).isTrue();
        }
        ProjectionLab.Run other = lab.run(configure(lab, "behind")).object(NS, "k8s.role", "r1").delivered();
        other.receive();
        assertThat(publisher(lab).publishNext()).isTrue();
        assertThat(List.of(state(slow), state(other))).containsExactly("COMPLETING:1", "PUBLISHED:1");
        lab.advance(PAUSE.minusMillis(1));
        assertThat(publisher(lab).publishNext()).isFalse();
        assertRefused(slow, "COMPLETING:1", List.of("UPDATE identivyr.observation_run SET publication_due_at = publication_due_at"
                + " - interval '1 second' WHERE run_id = '" + slow.id + "'")); // put off, never brought forward
        lab.advance(Duration.ofMillis(1));
        assertThat(publisher(lab).publishNext()).isTrue();
        assertThat(state(slow)).isEqualTo("PUBLISHED:2");
    }

    @Test
    @DisplayName("The pause grows also when the process dies during every attempt, and the last one is waited for as well")
    void thePauseGrowsAfterEveryCrash() {
        ProjectionLab lab = new ProjectionLab(db);
        ProjectionLab.Run run = lab.run(configure(lab, "dead")).object(NS, "k8s.role", "r1").delivered();
        run.receive();
        for (int attempt = 1; attempt <= ATTEMPTS; attempt++) {
            assertThat(begin(lab).orElseThrow().number()).isEqualTo(attempt); // and its process died: nothing postpones it
            lab.advance(PAUSE.multipliedBy(attempt).minusMillis(1));
            assertThat(publisher(lab).publishNext()).as("before the pause of attempt %s is over", attempt).isFalse();
            assertThat(state(run)).isEqualTo("COMPLETING:" + attempt);
            lab.advance(Duration.ofMillis(1));
        }
        assertThat(publisher(lab).publishNext()).isTrue();
        assertThat(state(run)).isEqualTo("REJECTED:3");
    }

    @Test
    @DisplayName("A run rejected after its attempts keeps the problems its connector reported")
    void reportedProblemsAreKept() {
        ProjectionLab lab = new ProjectionLab(db);
        ProjectionLab.Run run = lab.run(configure(lab, "problems")).object(NS, "k8s.role", "bad-3").delivered();
        var c = run.completion();
        var sent = new io.identivyr.observation.RunCompletion(c.run(), c.outcome(), c.consistency(), c.batchCount(), c.objectCount(),
                c.relationshipCount(), c.coverage(), List.of(new io.identivyr.observation.Problem(
                        io.identivyr.observation.ErrorClass.INVALID_SOURCE_DATA, "k8s.reported", Optional.empty(), 3)), c.nextCursor(),
                c.sourceVersion(), c.sourceIdentity(), c.finishedAt());
        String document = io.identivyr.observation.CanonicalJson.write(io.identivyr.observation.ObservationWireFormat.encode(sent));
        lab.store.complete(sent, ProjectionLab.PEER, ProjectionLab.sha256(document), document, lab.now, facts -> Optional.of("uid-a"));
        assertThat(lab.store.rejectExhausted(lab.now, 0)).contains(run.id);
        assertThat(state(run)).isEqualTo("REJECTED:0");
        assertThat(db.superuser("SELECT string_agg(code || ':' || occurrences, ',') FROM identivyr.observation_problem WHERE run_id = '"
                + run.id + "'")).isEqualTo("k8s.reported:3");
    }

    @Test
    @DisplayName("A COMMIT longer than the connection's own limit is waited for, not taken for a failure")
    void aLongCommitIsWaitedFor() {
        ProjectionLab lab = new ProjectionLab(db, new ProjectionLab.AppDataSource(db) {
            @Override
            public Connection getConnection() throws SQLException {
                Connection c = super.getConnection();
                c.setNetworkTimeout(Runnable::run, 1500); // as socketTimeout in the URL of the deployed core
                return c;
            }
        });
        ProjectionLab.Run run = lab.run(configure(lab, "commit")).object(NS, "k8s.role", "r1").delivered();
        run.receive();
        db.superuser("""
                CREATE FUNCTION async_it.slow() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN PERFORM pg_sleep(3); RETURN NULL; END $$;
                CREATE CONSTRAINT TRIGGER zz_slow AFTER INSERT ON identivyr.source_object DEFERRABLE INITIALLY DEFERRED
                    FOR EACH ROW EXECUTE FUNCTION async_it.slow();
                """);
        try {
            Attempt attempt = begin(lab).orElseThrow();
            assertThat(lab.store.publish(attempt, clock(lab), allowed())).isInstanceOf(Attempted.Published.class);
        } finally {
            db.superuser("DROP TRIGGER zz_slow ON identivyr.source_object; DROP FUNCTION async_it.slow()");
        }
        assertThat(state(run)).isEqualTo("PUBLISHED:1");
    }

    @Test
    @DisplayName("The publisher's own threads recover from a database that is away, and stop when told to")
    void theThreadsSurviveFailures() throws Exception {
        AtomicInteger failures = new AtomicInteger(5);
        ProjectionLab lab = new ProjectionLab(db, new ProjectionLab.AppDataSource(db) {
            @Override
            public Connection getConnection() throws SQLException {
                if (failures.getAndDecrement() > 0) {
                    throw new SQLException("away", "08006");
                }
                return super.getConnection();
            }
        });
        String s = configure(lab, "threads");
        failures.set(0);
        ProjectionLab.Run run = lab.run(s).object(NS, "k8s.role", "r1").delivered();
        run.receive();
        failures.set(5);
        ObservationPublisher publisher = new ObservationPublisher(lab.store, lab.authorization(),
                new ObservationPublicationProperties(2, Duration.ofMillis(100), PAUSE, ATTEMPTS), clock(lab), true, new Metrics());
        publisher.start();
        try {
            await(run, "PUBLISHED:1");
            ProjectionLab.Run next = lab.run(s).object(NS, "k8s.role", "r1").delivered();
            next.receive();
            publisher.wake();
            await(next, "PUBLISHED:1");
        } finally {
            publisher.stop();
        }
        assertThat(publisher.isRunning()).isFalse();
        ProjectionLab.Run later = lab.run(s).object(NS, "k8s.role", "r1").delivered();
        later.receive();
        publisher.wake();
        Thread.sleep(400);
        assertThat(state(later)).isEqualTo("COMPLETING:0");
        ObservationPublisher disabled = new ObservationPublisher(lab.store, lab.authorization(),
                new ObservationPublicationProperties(1, Duration.ofMillis(100), PAUSE, ATTEMPTS), clock(lab), false, new Metrics());
        disabled.start(); // no ingest, no policy: it must not take the run for a revoked one
        assertThat(disabled.isRunning()).isFalse();
        assertThat(publisher(lab).publishNext()).isTrue();
        assertThat(state(later)).isEqualTo("PUBLISHED:1");
    }

    // --- Revocation ---------------------------------------------------------------------------------

    @Test
    @DisplayName("Revoked between receipt and publication: rejected, nothing published, whatever is configured later")
    void revokedBeforeThePublication() {
        ProjectionLab lab = new ProjectionLab(db);
        String s = configure(lab, "revoked");
        ProjectionLab.Run run = lab.run(s).object(NS, "k8s.role", "r1").delivered();
        run.receive();
        ConnectorAuthorization before = lab.authorization();
        lab.unconfigure(s);
        assertThat(publisher(lab).publishNext()).isTrue();
        assertThat(state(run)).isEqualTo("REJECTED:1");
        assertThat(versions(run)).isEqualTo("0");
        assertThat(run.receive()).isEqualTo(new Completed("REJECTED", true, Optional.of("authorization-revoked")));
        assertThat(publisher(lab, before).publishNext()).isFalse();
        assertThat(state(run)).isEqualTo("REJECTED:1");
    }

    @Test
    @DisplayName("Linearization: revoked before the second check, everything written is undone; after it, the run is published")
    void revocationDuringThePublication() {
        ProjectionLab lab = new ProjectionLab(db);
        for (int allowedChecks = 0; allowedChecks <= 2; allowedChecks++) {
            ProjectionLab.Run run = lab.run(configure(lab, "during-revocation")).object(NS, "k8s.role", "r1").delivered();
            run.receive();
            AtomicInteger left = new AtomicInteger(allowedChecks);
            List<String> written = new ArrayList<>();
            Attempt attempt = begin(lab).orElseThrow();
            Attempted result = lab.store.publish(attempt, clock(lab), (peer, facts, completion) -> {
                assertThat(peer).isEqualTo(ProjectionLab.PEER);
                written.add(versions(run)); // seen by others at each check: nothing
                if (left.getAndDecrement() <= 0) {
                    throw new IngestRejection(403, "authorization-revoked");
                }
                return Optional.of("uid-a");
            });
            assertThat(written).hasSize(Math.min(2, allowedChecks + 1)).containsOnly("0");
            if (allowedChecks == 2) {
                assertThat(result).isInstanceOf(Attempted.Published.class);
                assertThat(state(run)).isEqualTo("PUBLISHED:1");
                assertThat(versions(run)).isEqualTo("1");
            } else {
                assertThat(result).isEqualTo(new Attempted.Rejected(RejectionReason.AUTHORIZATION_REVOKED));
                assertThat(state(run)).isEqualTo("REJECTED:1");
                assertThat(versions(run)).isEqualTo("0");
                assertThat(db.superuser("SELECT count(*) FROM identivyr.observation_coverage WHERE run_id = '" + run.id + "'")).isEqualTo("0");
            }
        }
    }

    @Test
    @DisplayName("A pin that changed after the receipt is compared again; a source bound meanwhile keeps its binding")
    void theSourceIdentityIsComparedAgain() {
        ProjectionLab lab = new ProjectionLab(db);
        ProjectionLab.Run run = lab.run(configure(lab, "pin")).object(NS, "k8s.role", "r1").delivered();
        run.receive();
        Attempted result = lab.store.publish(begin(lab).orElseThrow(), clock(lab), (p, f, c) -> Optional.of("uid-b"));
        assertThat(result).isEqualTo(new Attempted.Rejected(RejectionReason.SOURCE_IDENTITY_MISMATCH));
        assertThat(db.superuser("SELECT rejection_basis || ':' || claimed_source_identity || ':' || expected_source_identity"
                + " FROM identivyr.observation_run WHERE run_id = '" + run.id + "'")).isEqualTo("POLICY_PIN:uid-a:uid-b");
        assertThat(versions(run)).isEqualTo("0");
    }

    // --- What the projection says of a run refused after its receipt -----------------------------------

    @ParameterizedTest
    @EnumSource(names = {"PUBLICATION_FAILED", "AUTHORIZATION_REVOKED"})
    @DisplayName("A source without an identity of its own (HR) stays without one: the refusal is a failed attempt, and the next run repairs it")
    void aRefusalAfterTheReceiptIsNoIdentityProblem(RejectionReason reason) {
        ProjectionLab lab = new ProjectionLab(db);
        String s = hr(lab, null);
        assertThat(lab.run(s).object("source", "hr.employee", "e1").publish()).isEqualTo("PUBLISHED");
        var before = lab.source(s);
        assertThat(before.identityConfidence()).isEqualTo(IdentityConfidence.NOT_APPLICABLE);

        lab.advance(Duration.ofMinutes(1));
        ProjectionLab.Run refused = lab.run(s).object("source", "hr.employee", "e1").delivered();
        refuse(lab, refused, reason);
        var after = lab.source(s);
        assertThat(after.identityConfidence()).isEqualTo(IdentityConfidence.NOT_APPLICABLE);
        assertThat(after.identityFindings()).isEqualTo(before.identityFindings());
        assertThat(after.health()).isEqualTo(DiscoveryHealth.FAILING);
        assertThat(after.healthFindings()).containsExactly(new Finding(Reason.LATEST_ATTEMPT_REJECTED, refused.id.value(), reason.name()));
        var employee = lab.object(s, "hr.employee", "e1");
        assertThat(employee.applicability()).isEqualTo(Applicability.UNCERTAIN); // as after every attempt that did not succeed
        assertThat(employee.findings()).extracting(Finding::reason).contains(Reason.LATER_ATTEMPT_UNSUCCESSFUL)
                .doesNotContain(Reason.IDENTITY_NOT_RECENTLY_CONFIRMED);

        lab.advance(Duration.ofMinutes(1));
        assertThat(lab.run(s).object("source", "hr.employee", "e1").publish()).isEqualTo("PUBLISHED");
        assertThat(lab.source(s).identityConfidence()).isEqualTo(IdentityConfidence.NOT_APPLICABLE);
        assertThat(lab.source(s).health()).isEqualTo(DiscoveryHealth.SUCCEEDING);
        assertThat(lab.object(s, "hr.employee", "e1").applicability()).isEqualTo(Applicability.CONTEMPORARY);
    }

    @ParameterizedTest
    @EnumSource(names = {"PUBLICATION_FAILED", "AUTHORIZATION_REVOKED"})
    @DisplayName("A source with an identity (Kubernetes): the identity was not confirmed again, which is not a target that was not identified")
    void aRefusalAfterTheReceiptDoesNotReconfirm(RejectionReason reason) {
        ProjectionLab lab = new ProjectionLab(db);
        String s = configure(lab, "refused");
        assertThat(lab.run(s).object(NS, "k8s.role", "r1").publish()).isEqualTo("PUBLISHED");
        assertThat(lab.source(s).identityConfidence()).isEqualTo(IdentityConfidence.CONFIRMED);

        lab.advance(Duration.ofMinutes(1));
        ProjectionLab.Run refused = lab.run(s).object(NS, "k8s.role", "r1").delivered();
        refuse(lab, refused, reason);
        var after = lab.source(s);
        assertThat(after.identityConfidence()).isEqualTo(IdentityConfidence.NOT_RECENTLY_CONFIRMED);
        assertThat(after.identityFindings()).containsExactly(
                new Finding(Reason.LATER_ATTEMPTS_DID_NOT_RECONFIRM, refused.id.value(), reason.name()));
        assertThat(after.healthFindings()).containsExactly(new Finding(Reason.LATEST_ATTEMPT_REJECTED, refused.id.value(), reason.name()));
        assertThat(lab.object(s, "k8s.role", "r1").applicability()).isEqualTo(Applicability.UNCERTAIN);

        lab.advance(Duration.ofMinutes(1));
        assertThat(lab.run(s).object(NS, "k8s.role", "r1").publish()).isEqualTo("PUBLISHED");
        assertThat(lab.source(s).identityConfidence()).isEqualTo(IdentityConfidence.CONFIRMED);
        assertThat(lab.object(s, "k8s.role", "r1").applicability()).isEqualTo(Applicability.CONTEMPORARY);
    }

    @Test
    @DisplayName("A refusal of the source identity still counts for a source that needs none, also after its pin is removed")
    void aRefusedIdentityStillCounts() {
        ProjectionLab lab = new ProjectionLab(db);
        String absent = hr(lab, "file-1");
        ProjectionLab.Run without = lab.run(absent);
        without.identity = null;
        assertThat(without.object("source", "hr.employee", "e1").publish()).isEqualTo("REJECTED");
        String mismatch = hr(lab, "file-1");
        ProjectionLab.Run other = lab.run(mismatch);
        other.identity = "file-2";
        assertThat(other.object("source", "hr.employee", "e1").publish()).isEqualTo("REJECTED");
        for (String s : List.of(absent, mismatch)) {
            lab.configure(s, s, "hr-csv", null, grant("source", List.of("hr.employee"), List.of()));
        }
        assertThat(lab.source(absent).identityConfidence()).isEqualTo(IdentityConfidence.UNIDENTIFIED);
        assertThat(lab.source(absent).identityFindings()).extracting(Finding::reason).contains(Reason.TARGET_NOT_IDENTIFIED_SINCE);
        assertThat(lab.source(mismatch).identityConfidence()).isEqualTo(IdentityConfidence.CONFLICTS_WITH_CONFIGURATION);
    }

    // --- The database's own rules -------------------------------------------------------------------

    @Test
    @DisplayName("The runtime role cannot reopen, replace, skip or repeat a received completion, nor add to it")
    void theDatabaseGuardsAReceivedRun() throws Exception {
        ProjectionLab lab = new ProjectionLab(db);
        ProjectionLab.Run run = lab.run(configure(lab, "guards")).object(NS, "k8s.role", "r1").delivered();
        String set = "UPDATE identivyr.observation_run SET ";
        String where = " WHERE run_id = '" + run.id + "'";
        String stored = "outcome = 'COMPLETE', consistency = 'POINT_IN_TIME', batch_count = 1, object_count = 1, relationship_count = 0,"
                + " finished_at = now(), completion_received_at = now(), ";
        String due = "publication_due_at = now(), ";
        assertRefused(run, "OPEN:null", List.of(
                set + stored + "status = 'PUBLISHED', closed_at = now(), completion_digest = sha256('x'), publication_attempts = 1,"
                        + " publication_due_at = NULL" + where,
                // as every release before V8 published
                set + stored.replace(", completion_received_at = now()", "") + "status = 'PUBLISHED', closed_at = now(), completion_digest = sha256('x')" + where,
                set + stored + due + "status = 'COMPLETING', completion_document = 'x', completion_digest = sha256('y'), publication_attempts = 0" + where,
                set + stored + due + "status = 'COMPLETING', completion_document = 'x', completion_digest = sha256('x'), publication_attempts = 1" + where));
        run.receive();
        String close = "completion_document = NULL, publication_due_at = NULL, closed_at = now(), ";
        assertRefused(run, "COMPLETING:0", List.of(
                set + "status = 'OPEN'" + where,
                set + close + "status = 'ABANDONED', close_reason = 'STALE'" + where,
                set + close + "status = 'FAILED', outcome = 'FAILED'" + where,
                set + close + "status = 'PUBLISHED'" + where, // no attempt was begun
                set + close + "status = 'REJECTED'" + where, // no reason
                set + close + "status = 'REJECTED', close_reason = 'PUBLICATION_FAILED', publication_attempts = 3" + where,
                set + "publication_attempts = 2" + where,
                set + "publication_attempts = 0" + where,
                set + "publication_due_at = publication_due_at + interval '1 hour'" + where, // put off before any attempt
                set + "publication_attempts = NULL" + where,
                set + "publication_attempts = 1, completion_document = completion_document || ' '" + where,
                set + "publication_attempts = 1, completion_digest = sha256('x')" + where,
                set + "publication_attempts = 1, object_count = 2" + where,
                set + "publication_attempts = 1, completion_received_at = now()" + where,
                set + "publication_attempts = 1, delivered_by = 'x'" + where,
                "INSERT INTO identivyr.observation_batch (run_id, sequence, object_count, relationship_count, digest, received_at)"
                        + " VALUES ('" + run.id + "', 7, 1, 0, sha256('x'), now())"));
        assertThat(publisher(lab).publishNext()).isTrue();
        assertThat(state(run)).isEqualTo("PUBLISHED:1");
        assertRefused(run, "PUBLISHED:1", List.of(set + "status = 'COMPLETING'" + where, set + "publication_attempts = 2" + where));
        ProjectionLab.Run other = lab.run(run.source).delivered();
        other.receive();
        assertRefused(other, "COMPLETING:0", List.of("INSERT INTO identivyr.observation_run (run_id, source_system, connector_instance,"
                + " connector_type, connector_version, delivered_by, mode, scope, started_at, received_at, last_activity_at, start_digest, status)"
                + " SELECT gen_random_uuid(), source_system, connector_instance, connector_type, connector_version, delivered_by, mode,"
                + " scope, started_at, received_at, last_activity_at, start_digest, 'OPEN' FROM identivyr.observation_run WHERE run_id = '" + other.id + "'"));
        publisher(lab).publishNext();
    }

    @Test
    @DisplayName("Observations the runtime role adds to a batch after the receipt are not refused by the database, and are never published")
    void observationsAddedAfterTheReceiptAreNeverPublished() throws Exception {
        ProjectionLab lab = new ProjectionLab(db);
        ProjectionLab.Run run = lab.run(configure(lab, "late")).object(NS, "k8s.role", "r1").delivered();
        run.receive();
        try (Connection app = db.app(); Statement st = app.createStatement()) {
            assertThat(st.executeUpdate("INSERT INTO identivyr.object_observation (observation_id, run_id, sequence, source_system,"
                    + " object_type, native_id, facts, facts_digest, locator, observed_at, uncertainties, partition)"
                    + " SELECT gen_random_uuid(), run_id, sequence, source_system, object_type, 'late', facts, facts_digest, locator,"
                    + " observed_at, uncertainties, partition FROM identivyr.object_observation WHERE run_id = '" + run.id + "'")).isEqualTo(1);
        }
        for (int attempt = 1; attempt <= ATTEMPTS; attempt++) {
            assertThat(publisher(lab).publishNext()).isTrue();
            assertThat(state(run)).isEqualTo("COMPLETING:" + attempt);
            lab.advance(PAUSE.multipliedBy(attempt));
        }
        assertThat(publisher(lab).publishNext()).isTrue();
        assertThat(state(run)).isEqualTo("REJECTED:3");
        assertThat(versions(run)).isEqualTo("0");
    }

    private static void assertRefused(ProjectionLab.Run run, String state, List<String> statements) throws SQLException {
        try (Connection app = db.app(); Statement st = app.createStatement()) {
            for (String sql : statements) {
                assertThatThrownBy(() -> st.execute(sql)).as(sql).isInstanceOfSatisfying(SQLException.class,
                        // refused by a rule, not for a mistake in the statement
                        e -> assertThat(e.getSQLState()).as(sql + ": " + e.getMessage()).isIn("42501", "23514", "23505"));
            }
        }
        assertThat(state(run)).isEqualTo(state);
    }

    @Test
    @DisplayName("What a failure logs is its SQL state: no content, no message of the database")
    void failuresAreReportedWithoutContent() {
        ProjectionLab lab = new ProjectionLab(db);
        ProjectionLab.Run run = lab.run(configure(lab, "content")).object(NS, "k8s.role", "bad-2").delivered();
        run.receive();
        db.superuser("INSERT INTO async_it.poison VALUES ('bad-2')");
        assertThatThrownBy(() -> lab.store.publish(begin(lab).orElseThrow(), clock(lab), allowed()))
                .isInstanceOf(ObservationStoreUnavailableException.class).hasMessageContaining("XX000")
                .hasMessageNotContaining("secret-content").hasMessageNotContaining("bad-2");
        db.superuser("TRUNCATE async_it.poison");
        lab.advance(PAUSE);
        publisher(lab).publishNext();
    }

    // --- Helpers ------------------------------------------------------------------------------------

    private static String configure(ProjectionLab lab, String prefix) {
        String s = ProjectionLab.key("async-" + prefix);
        lab.configure(s, s, "kubernetes", "uid-a", grant(NS, List.of("k8s.role"), List.of("k8s.has-rule")));
        return s;
    }

    /** An HR source: its type needs no source identity. */
    private static String hr(ProjectionLab lab, String pin) {
        String s = ProjectionLab.key("async-hr");
        lab.configure(s, s, "hr-csv", pin, grant("source", List.of("hr.employee"), List.of()));
        return s;
    }

    /** Receives a delivered run and closes it for {@code reason}, as the publisher does. */
    private static void refuse(ProjectionLab lab, ProjectionLab.Run run, RejectionReason reason) {
        run.receive();
        if (reason == RejectionReason.PUBLICATION_FAILED) {
            assertThat(lab.store.rejectExhausted(lab.now, 0)).contains(run.id);
        } else {
            assertThat(lab.store.publish(begin(lab).orElseThrow(), clock(lab), revoked())).isEqualTo(new Attempted.Rejected(reason));
        }
        assertThat(db.superuser("SELECT close_reason FROM identivyr.observation_run WHERE run_id = '" + run.id + "'")).isEqualTo(reason.name());
    }

    /** A received run whose publication waits, on its last object, for as long as a {@link Gate} is held. */
    private static ProjectionLab.Run gated(ProjectionLab lab, String source) {
        ProjectionLab.Run run = lab.run(source).object(NS, "k8s.role", "r1").object(NS, "k8s.role", "gate-1").delivered();
        run.receive();
        return run;
    }

    private static Clock clock(ProjectionLab lab) {
        return new Clock() {
            @Override
            public Instant instant() {
                return lab.now;
            }

            @Override
            public ZoneId getZone() {
                return ZoneOffset.UTC;
            }

            @Override
            public Clock withZone(ZoneId zone) {
                return this;
            }
        };
    }

    private static ObservationPublisher publisher(ProjectionLab lab) {
        return publisher(lab, lab.authorization());
    }

    private static ObservationPublisher publisher(ProjectionLab lab, ConnectorAuthorization policy) {
        return new ObservationPublisher(lab.store, policy, new ObservationPublicationProperties(1, null, PAUSE, ATTEMPTS), clock(lab), true, new Metrics());
    }

    private static Optional<Attempt> begin(ProjectionLab lab) {
        return lab.store.beginAttempt(lab.now, PAUSE, ATTEMPTS);
    }

    private static PublicationAuthorizer allowed() {
        return (peer, run, completion) -> Optional.of("uid-a");
    }

    private static PublicationAuthorizer revoked() {
        return (peer, run, completion) -> {
            throw new IngestRejection(403, "authorization-revoked");
        };
    }

    private static Completed received(boolean duplicate) {
        return new Completed("COMPLETING", duplicate, Optional.empty());
    }

    /** Sends a completion as {@code peer}: the run's own, or another one if {@code marker} is given. */
    private static Completed receive(ProjectionLab lab, ProjectionLab.Run run, String marker, String peer) {
        var c = run.completion();
        var sent = marker == null ? c : new io.identivyr.observation.RunCompletion(c.run(), c.outcome(), c.consistency(), c.batchCount(),
                c.objectCount(), c.relationshipCount(), c.coverage(), c.problems(), c.nextCursor(), Optional.of(marker), c.sourceIdentity(),
                c.finishedAt());
        String document = io.identivyr.observation.CanonicalJson.write(io.identivyr.observation.ObservationWireFormat.encode(sent));
        return lab.store.complete(sent, peer, ProjectionLab.sha256(document), document, lab.now, facts -> Optional.of("uid-a"));
    }

    private static void abandon(ProjectionLab lab, ProjectionLab.Run run) {
        lab.store.abandon(run.id, "admin-it", lab.now, Clock.systemUTC().instant().plusSeconds(60), Clock.systemUTC(),
                (c, open, at) -> UUID.randomUUID());
    }

    private static String state(ProjectionLab.Run run) {
        return db.superuser("SELECT status || ':' || coalesce(publication_attempts::text, 'null') FROM identivyr.observation_run"
                + " WHERE run_id = '" + run.id + "'");
    }

    private static String row(ProjectionLab.Run run) {
        return db.superuser("SELECT r::text FROM identivyr.observation_run r WHERE run_id = '" + run.id + "'");
    }

    /** How many object versions the run's source has. */
    private static String versions(ProjectionLab.Run run) {
        return db.superuser("SELECT count(*) FROM identivyr.source_object_version v JOIN identivyr.source_object o USING (object_id)"
                + " JOIN identivyr.observation_run r USING (source_system) WHERE r.run_id = '" + run.id + "'");
    }

    /** What the projection says of the source's objects. */
    private static String view(ProjectionLab lab, String source) {
        StringBuilder out = new StringBuilder();
        lab.objects(source).forEach(o -> out.append(o.nativeId()).append('=').append(db.superuser(
                "SELECT presence || '@' || last_run_id FROM identivyr.source_object WHERE source_system = '" + source
                        + "' AND native_id = '" + o.nativeId() + "'")).append(' ').append(o.applicability()).append('\n'));
        return out.toString();
    }

    private static void await(ProjectionLab.Run run, String state) throws InterruptedException {
        for (int i = 0; i < 200 && !state(run).equals(state); i++) {
            Thread.sleep(50);
        }
        assertThat(state(run)).isEqualTo(state);
    }

    private static void awaitDatabase() throws InterruptedException {
        for (int i = 0; i < 200; i++) {
            try (Connection c = db.app()) {
                return;
            } catch (SQLException e) {
                Thread.sleep(100);
            }
        }
        throw new AssertionError("the database did not recover");
    }

    /** Holds back every {@code gate-*} row until it is opened or closed. */
    private static final class Gate implements AutoCloseable {

        private final Connection connection = db.app();
        private final AtomicBoolean held = new AtomicBoolean();

        Gate() throws SQLException {
            try (Statement st = connection.createStatement()) {
                st.execute("SELECT pg_advisory_lock(" + LOCK + ")");
            }
            held.set(true);
        }

        /** Waits until a publication has reached its gate; returns its backend's process id. */
        String awaitWaiter() throws InterruptedException {
            for (int i = 0; i < 200; i++) {
                String pid = db.superuser("SELECT string_agg(pid::text, ',') FROM pg_locks WHERE locktype = 'advisory' AND NOT granted");
                if (!pid.isEmpty()) {
                    return pid;
                }
                Thread.sleep(50);
            }
            throw new AssertionError("no publication reached the gate");
        }

        void open() throws SQLException {
            try (Statement st = connection.createStatement()) {
                st.execute("SELECT pg_advisory_unlock(" + LOCK + ")");
            }
            held.set(false);
        }

        @Override
        public void close() throws SQLException {
            connection.close(); // which also ends the lock
        }
    }
}
