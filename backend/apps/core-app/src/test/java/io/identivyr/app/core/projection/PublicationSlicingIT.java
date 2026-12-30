package io.identivyr.app.core.projection;

import static io.identivyr.app.core.projection.ProjectionLab.grant;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.identivyr.app.core.observation.JdbcObservationStore;
import io.identivyr.app.core.observation.JdbcObservationStore.ObservationStoreUnavailableException;
import io.identivyr.app.core.observation.ObservationIngestProperties.Grant;
import io.identivyr.app.core.persistence.PlatformTestDatabase;
import io.identivyr.observation.RunId;
import java.sql.Connection;
import java.sql.SQLException;
import java.sql.Statement;
import java.time.Duration;
import java.util.List;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;
import java.util.stream.IntStream;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;

/**
 * A publication split into bounded statements (R-1) keeps every guarantee of a single one: the same result,
 * all or nothing, nothing visible before the commit, safe repetition. Through the real store, as the
 * runtime role, on the real migrations. Failures and delays are injected by triggers of the test database's
 * superuser, limited to marked rows.
 */
class PublicationSlicingIT {

    private static final String NS = "namespace:a";
    private static final int SLICE = 4;
    private static PlatformTestDatabase db;

    @BeforeAll
    static void start() {
        db = PlatformTestDatabase.dedicated();
        // fail-*: refused; slow-*: 40 ms per row; gate-*: waits for the advisory lock the test holds
        db.superuser("""
                CREATE SCHEMA slicing;
                CREATE FUNCTION slicing.slicing_it() RETURNS trigger LANGUAGE plpgsql SET lock_timeout = 0 AS $$
                DECLARE item text := CASE TG_TABLE_NAME WHEN 'source_object' THEN to_jsonb(NEW) ->> 'native_id'
                    ELSE to_jsonb(NEW) ->> 'from_native_id' END;
                BEGIN
                    IF item LIKE 'slow-%' THEN PERFORM pg_sleep(0.04); END IF;
                    IF item LIKE 'gate-%' THEN PERFORM pg_advisory_xact_lock_shared(4711); END IF;
                    IF EXISTS (SELECT 1 FROM slicing.slicing_fail f WHERE f.k = item AND f.presence = NEW.presence) THEN
                        RAISE EXCEPTION 'injected' USING ERRCODE = 'XX000'; END IF;
                    RETURN NEW;
                END $$;
                CREATE TABLE slicing.slicing_fail (k text, presence text);
                GRANT SELECT ON slicing.slicing_fail TO identivyr_app;
                GRANT USAGE ON SCHEMA slicing TO identivyr_app;
                CREATE TRIGGER zz_it BEFORE INSERT OR UPDATE ON identivyr.source_object FOR EACH ROW EXECUTE FUNCTION slicing.slicing_it();
                CREATE TRIGGER zz_it BEFORE INSERT OR UPDATE ON identivyr.source_relationship FOR EACH ROW EXECUTE FUNCTION slicing.slicing_it();
                """);
    }

    @AfterAll
    static void stop() {
        db.close();
    }

    @AfterEach
    void noFailure() {
        db.superuser("TRUNCATE slicing.slicing_fail");
        // Some tests end with a run that cannot be published; the next test's attempt must not take it.
        JdbcObservationStore store = new JdbcObservationStore(new ProjectionLab.AppDataSource(db), SLICE);
        while (store.rejectExhausted(java.time.Clock.systemUTC().instant(), 0).isPresent()) {
            // one at a time
        }
    }

    private static ProjectionLab lab(String source, int slice) {
        ProjectionLab lab = new ProjectionLab(db, new JdbcObservationStore(new ProjectionLab.AppDataSource(db), slice))
                .configure(source, "k8s-1", "kubernetes", "uid-a",
                        grant(NS, List.of("k8s.role", "k8s.service-account"), List.of("k8s.binds-role")));
        lab.batchItems = 2;
        return lab;
    }

    /** {@code n} accounts, each bound to the one role; {@code from} the first account's number. */
    private static ProjectionLab.Run run(ProjectionLab lab, String source, String prefix, int from, int n, String revision) {
        return filled(lab.run(source), prefix, from, n, revision);
    }

    private static ProjectionLab.Run filled(ProjectionLab.Run run, String prefix, int from, int n, String revision) {
        run.object(NS, "k8s.role", "role");
        for (int i = from; i < from + n; i++) {
            run.object(NS, "k8s.service-account", prefix + i, "revision", i % 3 == 0 ? revision : "1");
        }
        for (int i = from; i < from + n; i++) {
            run.relationship(NS, "k8s.binds-role", "k8s.service-account", prefix + i, "k8s.role", "role");
        }
        return run;
    }

    /** Everything published of a source, in stable order, without generated identifiers. */
    private static String published(String source) {
        String runs = "(SELECT count(*) FROM identivyr.observation_run b WHERE b.source_system = r.source_system AND b.started_at < r.started_at)";
        return db.superuser("SELECT 'o', o.object_type, o.native_id, o.presence, o.current_version, o.partition, o.last_observed_at,"
                + " (SELECT " + runs + " FROM identivyr.observation_run r WHERE r.run_id = o.first_run_id),"
                + " (SELECT " + runs + " FROM identivyr.observation_run r WHERE r.run_id = o.last_run_id),"
                + " (SELECT " + runs + " FROM identivyr.observation_run r WHERE r.run_id = o.presence_run_id),"
                + " (SELECT string_agg(v.version || encode(v.facts_digest, 'hex') || v.observed_at, ',' ORDER BY v.version)"
                + "   FROM identivyr.source_object_version v WHERE v.object_id = o.object_id)"
                + " FROM identivyr.source_object o WHERE o.source_system = '" + source + "' ORDER BY 2, 3")
                + "\n" + db.superuser("SELECT 'r', o.from_native_id, o.to_native_id, o.presence, o.partition, o.last_observed_at,"
                + " (SELECT " + runs + " FROM identivyr.observation_run r WHERE r.run_id = o.first_run_id),"
                + " (SELECT " + runs + " FROM identivyr.observation_run r WHERE r.run_id = o.last_run_id),"
                + " (SELECT " + runs + " FROM identivyr.observation_run r WHERE r.run_id = o.presence_run_id)"
                + " FROM identivyr.source_relationship o WHERE o.source_system = '" + source + "' ORDER BY 2, 3");
    }

    private static String status(ProjectionLab.Run run) {
        return db.superuser("SELECT status FROM identivyr.observation_run WHERE run_id = '" + run.id.value() + "'");
    }

    @ParameterizedTest(name = "{0} accounts")
    @ValueSource(ints = {0, 1, 3, 4, 5, 8, 13})
    void theResultIsThatOfASingleStatement(int n) {
        String[] states = new String[2];
        List<List<Object>> counts = List.of(new java.util.ArrayList<>(), new java.util.ArrayList<>());
        int[] slices = {Integer.MAX_VALUE, SLICE};
        for (int v = 0; v < 2; v++) {
            String s = ProjectionLab.key("slices");
            ProjectionLab lab = lab(s, slices[v]);
            // new; unchanged and changed facts with some gone and some new; everything gone; everything back
            for (ProjectionLab.Run r : new ProjectionLab.Run[] {null, null, null, null}) {
                int step = counts.get(v).size();
                r = switch (step) {
                    case 0 -> run(lab, s, "sa-", 0, n, "1");
                    case 1 -> run(lab, s, "sa-", n / 2, n, "2");
                    case 2 -> run(lab, s, "sa-", 0, 0, "1");
                    default -> run(lab, s, "sa-", 0, n, "2");
                };
                ProjectionLab.Closed closed = r.delivered().complete();
                assertThat(closed.status()).isEqualTo("PUBLISHED");
                counts.get(v).add(closed.publication().orElseThrow());
                lab.advance(Duration.ofMinutes(1));
            }
            states[v] = published(s);
        }
        assertThat(counts.get(1)).isEqualTo(counts.get(0));
        assertThat(states[1]).isEqualTo(states[0]);
        JdbcObservationStore.Publication gone = (JdbcObservationStore.Publication) counts.get(1).get(2);
        assertThat(gone.objectsNotObserved()).isEqualTo(n);
        assertThat(gone.relationshipsNotObserved()).isEqualTo(n);
    }

    @ParameterizedTest(name = "{0} {1}")
    @CsvSource({
            // 12 accounts and the role in batches of 2, slices of 4 in the order of the keys (sa-10 follows sa-1): these are in
            // the first, a middle and the last slice of the objects and of the relationships; "gone" rows fail while absence is recorded
            "sa-0,OBSERVED", "sa-6,OBSERVED", "sa-9,OBSERVED",
            "rel-0,OBSERVED", "rel-4,OBSERVED", "rel-9,OBSERVED",
            "old-0,NOT_OBSERVED_IN_COMPLETE_RUN", "old-6,NOT_OBSERVED_IN_COMPLETE_RUN", "old-11,NOT_OBSERVED_IN_COMPLETE_RUN"})
    void aFailureInAnySlicePublishesNothingAndTheRetryPublishesOnce(String row, String presence) {
        String s = ProjectionLab.key("failure");
        ProjectionLab lab = lab(s, SLICE);
        assertThat(run(lab, s, "old-", 0, 12, "1").publish()).isEqualTo("PUBLISHED");
        String before = published(s);
        lab.advance(Duration.ofMinutes(1));
        ProjectionLab.Run run = lab.run(s).object(NS, "k8s.role", "role");
        for (int i = 0; i < 12; i++) {
            run.object(NS, "k8s.service-account", "sa-" + i);
        }
        for (int i = 0; i < 12; i++) {
            run.relationship(NS, "k8s.binds-role", "k8s.service-account", "rel-" + i, "k8s.role", "role");
        }
        run.delivered();
        db.superuser("INSERT INTO slicing.slicing_fail VALUES ('" + row + "', '" + presence + "')");
        for (int attempt = 0; attempt < 2; attempt++) {
            assertThatThrownBy(run::complete).isInstanceOf(ObservationStoreUnavailableException.class).hasMessageContaining("XX000");
            assertThat(published(s)).isEqualTo(before);
            assertThat(status(run)).isEqualTo("COMPLETING");
            assertThat(db.superuser("SELECT count(*) FROM identivyr.observation_coverage WHERE run_id = '" + run.id.value() + "'"))
                    .isEqualTo("0");
        }
        db.superuser("TRUNCATE slicing.slicing_fail");

        ProjectionLab.Closed closed = run.complete();
        assertThat(closed.duplicate()).isFalse();
        assertThat(closed.publication().orElseThrow()).satisfies(p -> {
            assertThat(p.newObjects()).isEqualTo(12);
            assertThat(p.unchangedObjects()).isEqualTo(1);
            assertThat(p.newRelationships()).isEqualTo(12);
            assertThat(p.objectsNotObserved()).isEqualTo(12);
            assertThat(p.relationshipsNotObserved()).isEqualTo(12);
        });
        String after = published(s);
        assertThat(after).isNotEqualTo(before);
        ProjectionLab.Closed again = run.complete(); // the answer was lost: the same completion changes nothing
        assertThat(again.duplicate()).isTrue();
        assertThat(again.publication()).isEmpty();
        assertThat(published(s)).isEqualTo(after);
    }

    @Test
    void aReaderSeesNothingOfAPublicationBeforeItsCommit() throws Exception {
        String s = ProjectionLab.key("reader");
        ProjectionLab lab = lab(s, SLICE);
        assertThat(run(lab, s, "sa-", 0, 12, "1").publish()).isEqualTo("PUBLISHED");
        lab.advance(Duration.ofMinutes(1));
        // the last relationship, in the order of the keys, waits: every slice before it, objects included, has been written by then
        ProjectionLab.Run run = lab.run(s).object(NS, "k8s.role", "role", "revision", "2");
        for (int i = 0; i < 11; i++) {
            run.object(NS, "k8s.service-account", "fresh-" + i);
            run.relationship(NS, "k8s.binds-role", "k8s.service-account", "fresh-" + i, "k8s.role", "role");
        }
        run.relationship(NS, "k8s.binds-role", "k8s.service-account", "gate-1", "k8s.role", "role");
        run.delivered();
        String before = published(s);
        List<ObjectSeen> seenBefore = seen(lab, s);
        CompletableFuture<ProjectionLab.Closed> publication;
        try (Connection gate = db.app(); Statement st = gate.createStatement()) {
            st.execute("SELECT pg_advisory_lock(4711)");
            publication = CompletableFuture.supplyAsync(run::complete);
            for (int i = 0; i < 100 && !waiting(); i++) {
                Thread.sleep(50);
            }
            assertThat(waiting()).as("the publication reached its last slice").isTrue();
            assertThat(seen(lab, s)).isEqualTo(seenBefore);
            assertThat(published(s)).isEqualTo(before);
            assertThat(publication).isNotDone();
            st.execute("SELECT pg_advisory_unlock(4711)");
        }
        assertThat(publication.get(30, TimeUnit.SECONDS).status()).isEqualTo("PUBLISHED");
        assertThat(seen(lab, s)).hasSize(24).isNotEqualTo(seenBefore);
    }

    /** Nothing that is sent while a run is published waits for it, and nothing is published twice (ADR-047). */
    @Test
    void aRetryAndANewRunDuringAPublicationAreAnsweredAtOnce() throws Exception {
        String s = ProjectionLab.key("overlap");
        ProjectionLab lab = lab(s, SLICE);
        ProjectionLab.Run run = lab.run(s).object(NS, "k8s.role", "role").relationship(NS, "k8s.binds-role",
                "k8s.service-account", "gate-1", "k8s.role", "role").delivered();
        try (Connection gate = db.app(); Statement st = gate.createStatement()) {
            st.execute("SELECT pg_advisory_lock(4711)");
            CompletableFuture<ProjectionLab.Closed> first = CompletableFuture.supplyAsync(run::complete);
            waitForLocks(1);
            long start = System.nanoTime();
            assertThat(run.receive()).isEqualTo(new JdbcObservationStore.Completed("COMPLETING", true, java.util.Optional.empty()));
            assertThatThrownBy(() -> lab.run(s).open()).hasMessageContaining("run-in-progress");
            assertThat(Duration.ofNanos(System.nanoTime() - start)).isLessThan(Duration.ofSeconds(4)); // lock_timeout is 5 s
            assertThat(first).isNotDone();
            st.execute("SELECT pg_advisory_unlock(4711)");
            assertThat(first.get(30, TimeUnit.SECONDS)).satisfies(c -> {
                assertThat(c.duplicate()).isFalse();
                assertThat(c.publication().orElseThrow().newObjects()).isEqualTo(1);
            });
        }
        assertThat(run.receive()).isEqualTo(new JdbcObservationStore.Completed("PUBLISHED", true, java.util.Optional.empty()));
        assertThat(status(lab.run(s).object(NS, "k8s.role", "role").delivered())).isEqualTo("OPEN");
        assertThat(db.superuser("SELECT count(*) FROM identivyr.source_object_version v JOIN identivyr.source_object o"
                + " USING (object_id) WHERE o.source_system = '" + s + "'")).isEqualTo("1");
    }

    private static void waitForLocks(int waiting) throws InterruptedException {
        for (int i = 0; i < 80; i++) {
            if (Integer.parseInt(db.superuser("SELECT count(*) FROM pg_locks WHERE NOT granted")) >= waiting) {
                return;
            }
            Thread.sleep(50);
        }
        throw new AssertionError("fewer than " + waiting + " operations are waiting");
    }

    private static int ids;

    private static RunId id(String prefix) {
        return RunId.parse(prefix + "%012d".formatted(++ids));
    }

    /** The observations of a run lie between those of other runs in the index: a slice that reaches the end takes none of theirs. */
    @ParameterizedTest(name = "{0} objects, {1} relationships")
    @CsvSource({"8,8", "4,4", "9,5", "5,9", "0,8", "0,5", "8,0", "9,0", "0,0"})
    void theNextRunIsNotRead(int objects, int relationships) {
        for (int slice : new int[] {SLICE, Integer.MAX_VALUE}) {
            // the run before and the run after are still open, with the same keys but for the source; so their sources stay empty
            String s = ProjectionLab.key("between");
            ProjectionLab.Run before = filled(lab(s + "-a", slice).run(s + "-a", id("00000000-0000-4000-8000-")), "sa-", 0, 9, "1");
            ProjectionLab.Run after = filled(lab(s + "-z", slice).run(s + "-z", id("ffffffff-ffff-4fff-bfff-")), "sa-", 0, 9, "1");
            before.delivered();
            after.delivered();
            ProjectionLab lab = lab(s, slice);
            ProjectionLab.Run run = lab.run(s);
            for (int i = 0; i < objects; i++) {
                run.object(NS, "k8s.service-account", "sa-" + i);
            }
            for (int i = 0; i < relationships; i++) {
                run.relationship(NS, "k8s.binds-role", "k8s.service-account", "sa-" + i, "k8s.role", "role");
            }
            assertThat(run.delivered().complete().publication().orElseThrow()).satisfies(p -> {
                assertThat(p.newObjects()).isEqualTo(objects);
                assertThat(p.newRelationships()).isEqualTo(relationships);
            });
            assertThat(lab.objects(s)).hasSize(objects);
            assertThat(lab.relationships(s)).hasSize(relationships);
            assertThat(published(s + "-a").strip() + published(s + "-z").strip()).isEmpty();
        }
    }

    /** Nine items that differ in one part of the key only, more than a slice holds: each part is needed to go on from the last one. */
    @ParameterizedTest
    @ValueSource(strings = {"object type", "object", "relationship type", "from type", "from", "to type", "to"})
    void everyPartOfTheKeyTellsTheItemsApart(String part) {
        String s = ProjectionLab.key("key");
        ProjectionLab lab = new ProjectionLab(db, new JdbcObservationStore(new ProjectionLab.AppDataSource(db), SLICE))
                .configure(s, "k8s-1", "kubernetes", "uid-a", grant(NS, numbered("k8s.kind-"), numbered("k8s.link-")));
        lab.batchItems = 2;
        ProjectionLab.Run run = lab.run(s);
        boolean objects = part.startsWith("object");
        for (int i = 0; i < 9; i++) {
            if (objects) {
                run.object(NS, "k8s.kind-" + (part.equals("object type") ? i : 0), "x-" + (part.equals("object") ? i : 0));
            } else {
                run.relationship(NS, "k8s.link-" + (part.equals("relationship type") ? i : 0),
                        "k8s.kind-" + (part.equals("from type") ? i : 0), "x-" + (part.equals("from") ? i : 0),
                        "k8s.kind-" + (part.equals("to type") ? i : 0), "y-" + (part.equals("to") ? i : 0));
            }
        }
        assertThat(run.delivered().complete().publication().orElseThrow()).satisfies(p -> {
            assertThat(p.newObjects()).isEqualTo(objects ? 9 : 0);
            assertThat(p.newRelationships()).isEqualTo(objects ? 0 : 9);
        });
    }

    private static List<String> numbered(String prefix) {
        return IntStream.range(0, 9).mapToObj(i -> prefix + i).toList();
    }

    /** An item observed in another partition than before is published in the new one. */
    @Test
    void anItemMovesToThePartitionInWhichItWasObserved() {
        String s = ProjectionLab.key("moves");
        ProjectionLab lab = new ProjectionLab(db, new JdbcObservationStore(new ProjectionLab.AppDataSource(db), SLICE))
                .configure(s, "k8s-1", "kubernetes", "uid-a",
                        new Grant(List.of(NS, "namespace:other"), List.of("k8s.service-account"), List.of("k8s.binds-role")));
        for (String partition : new String[] {NS, "namespace:other"}) {
            ProjectionLab.Run run = lab.run(s);
            for (int i = 0; i < 9; i++) {
                run.object(partition, "k8s.service-account", "sa-" + i);
                run.relationship(partition, "k8s.binds-role", "k8s.service-account", "sa-" + i, "k8s.role", "role");
            }
            assertThat(run.publish()).isEqualTo("PUBLISHED");
            for (String table : new String[] {"source_object", "source_relationship"}) {
                assertThat(db.superuser("SELECT partition, presence, count(*) FROM identivyr." + table + " WHERE source_system = '" + s
                        + "' GROUP BY 1, 2")).isEqualTo(partition + "|OBSERVED|9");
            }
            lab.advance(Duration.ofMinutes(1));
        }
    }

    /** No batch at all, then relationships only: neither has a slice of the other kind. */
    @Test
    void runsWithoutObjectsOrWithoutAnyBatchArePublished() {
        String s = ProjectionLab.key("empty");
        ProjectionLab lab = lab(s, SLICE);
        assertThat(run(lab, s, "sa-", 0, 9, "1").publish()).isEqualTo("PUBLISHED");
        lab.advance(Duration.ofMinutes(1));
        ProjectionLab.Run only = lab.run(s);
        for (int i = 0; i < 9; i++) {
            only.relationship(NS, "k8s.binds-role", "k8s.service-account", "sa-" + i, "k8s.role", "role");
        }
        assertThat(only.delivered().complete().publication().orElseThrow()).satisfies(p -> {
            assertThat(p.objectsNotObserved()).isEqualTo(10);
            assertThat(p.newRelationships()).isZero();
            assertThat(p.relationshipsNotObserved()).isZero();
        });
        lab.advance(Duration.ofMinutes(1));
        ProjectionLab.Run nothing = lab.run(s).delivered();
        assertThat(db.superuser("SELECT count(*) FROM identivyr.observation_batch WHERE run_id = '" + nothing.id.value() + "'")).isEqualTo("0");
        assertThat(nothing.complete().publication().orElseThrow()).satisfies(p -> {
            assertThat(p.objectsNotObserved()).isZero();
            assertThat(p.relationshipsNotObserved()).isEqualTo(9);
        });
    }

    /** What was delivered is counted when it is received. If a part of it is gone by then, the publication fails as a whole. */
    @ParameterizedTest
    @ValueSource(strings = {"object_observation", "relationship_observation"})
    void anObservationThatNoSliceCoversFailsThePublication(String table) {
        String s = ProjectionLab.key("counts");
        ProjectionLab lab = lab(s, SLICE);
        ProjectionLab.Run run = run(lab, s, "sa-", 0, 9, "1").delivered();
        run.receive();
        db.superuser("SET session_replication_role = replica; DELETE FROM identivyr." + table + " WHERE run_id = '" + run.id.value()
                + "' AND locator LIKE 'it:sa-4%'");
        assertThatThrownBy(run::complete).isInstanceOf(IllegalStateException.class).hasMessageContaining("did not cover");
        assertThat(status(run)).isEqualTo("COMPLETING");
        assertThat(published(s).strip()).isEmpty();
    }

    private record ObjectSeen(String type, String nativeId, String applicability) {
    }

    private static List<ObjectSeen> seen(ProjectionLab lab, String source) {
        return lab.objects(source).stream().map(o -> new ObjectSeen(o.type(), o.nativeId(), o.applicability().name())).toList();
    }

    private static boolean waiting() {
        return !db.superuser("SELECT count(*) FROM pg_locks WHERE locktype = 'advisory' AND NOT granted").equals("0");
    }

    /** R-1 in small: rows made slow, and a stricter statement limit (2 s) than the runtime role's own (10 s). */
    @Test
    void aRunTooLargeForOneStatementIsPublishedInSlices() {
        for (int slice : new int[] {Integer.MAX_VALUE, 10}) {
            String s = ProjectionLab.key("limit");
            ProjectionLab lab = new ProjectionLab(db, new JdbcObservationStore(new ProjectionLab.AppDataSource(db) {
                @Override
                public Connection getConnection() throws SQLException {
                    Connection c = super.getConnection();
                    try (Statement st = c.createStatement()) {
                        st.execute("SET statement_timeout = '2s'");
                    }
                    return c;
                }
            }, slice)).configure(s, "k8s-1", "kubernetes", "uid-a",
                    grant(NS, List.of("k8s.role", "k8s.service-account"), List.of("k8s.binds-role")));
            lab.batchItems = 10;
            ProjectionLab.Run run = run(lab, s, "slow-", 0, 80, "1").delivered(); // 80 rows of 40 ms: 3.2 s each kind
            if (slice == 10) {
                assertThat(run.complete().status()).isEqualTo("PUBLISHED");
                assertThat(lab.objects(s)).hasSize(81);
                assertThat(lab.relationships(s)).hasSize(80);
            } else {
                assertThatThrownBy(run::complete).isInstanceOf(ObservationStoreUnavailableException.class)
                        .hasMessageContaining("57014"); // the defect, still there without slices
                assertThat(status(run)).isEqualTo("COMPLETING");
                // Still due, at the same time as the next run: which of the two comes first would be chance.
                assertThat(lab.store.rejectExhausted(lab.now, 0)).contains(run.id);
            }
        }
    }
}
