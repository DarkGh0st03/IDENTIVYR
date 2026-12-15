package io.identivyr.app.core.projection;

import static io.identivyr.app.core.projection.ProjectionLab.grant;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.identivyr.app.core.persistence.PlatformTestDatabase;
import io.identivyr.app.core.projection.ProjectionLab.Run;
import io.identivyr.observation.ObservationBatch;
import io.identivyr.observation.projection.Projection.Applicability;
import io.identivyr.observation.projection.Projection.ObjectState;
import io.identivyr.observation.projection.Projection.SourceState;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/**
 * The read boundary of the projection (M1.4b, ADR-042 §11): one read-only snapshot per session,
 * publications visible atomically, staged observations never read, deterministic results, provenance
 * that resolves to the stored observations.
 */
class ProjectionGuaranteesIT {

    static final PlatformTestDatabase DB = PlatformTestDatabase.shared();
    static final String EMP = "hr.employee";

    private static ProjectionLab hr(String source) {
        return new ProjectionLab(DB).configure(source, "hr-1", "hr-csv", null, grant("source", List.of(EMP), List.of()));
    }

    @Test
    @DisplayName("A session is one REPEATABLE READ, READ ONLY transaction: the database refuses any write in it")
    void sessionIsReadOnly() {
        String s = ProjectionLab.key("ro");
        ProjectionLab lab = hr(s);
        lab.run(s).object("source", EMP, "e1").publish();
        AtomicReference<Connection> used = new AtomicReference<>();
        JdbcCurrentStateProjection projection = new JdbcCurrentStateProjection(new ProjectionLab.AppDataSource(DB) {
            @Override
            public Connection getConnection() throws SQLException {
                Connection c = super.getConnection();
                used.set(c);
                return c;
            }
        }, lab.authorization(), new ProjectionProperties(null, null, null), Duration.ofMinutes(15),
                java.time.Clock.systemUTC());
        projection.read(lab.now, session -> {
            session.sources();
            try (Statement st = used.get().createStatement()) {
                assertThat(value(st, "SHOW transaction_read_only")).isEqualTo("on");
                assertThat(value(st, "SHOW transaction_isolation")).isEqualTo("repeatable read");
                assertThatThrownBy(() -> st.execute("UPDATE identivyr.observation_run SET last_activity_at = now() "
                        + "WHERE source_system = '" + s + "'")).isInstanceOf(SQLException.class)
                        .satisfies(e -> assertThat(((SQLException) e).getSQLState()).isEqualTo("25006"));
            } catch (SQLException e) {
                throw new IllegalStateException(e);
            }
            return null;
        });
    }

    private static String value(Statement st, String sql) throws SQLException {
        try (ResultSet r = st.executeQuery(sql)) {
            r.next();
            return r.getString(1);
        }
    }

    @Test
    @DisplayName("Staged batches of an open run are never read; the published state stands until a completion")
    void stagedObservationsAreInvisible() {
        String s = ProjectionLab.key("staged");
        ProjectionLab lab = hr(s);
        Run r1 = lab.run(s).object("source", EMP, "e1");
        r1.publish();
        lab.advance(Duration.ofMinutes(1));
        Run open = lab.run(s).object("source", EMP, "e1").object("source", EMP, "staged-1");
        open.open();
        lab.store.batch(new ObservationBatch(open.id, 0, open.objects, List.of()), ProjectionLab.PEER,
                ProjectionLab.digest(), lab.now, run -> { });
        assertThat(count("object_observation", "run_id = '" + open.id.value() + "'")).isEqualTo(2);

        List<ObjectState> objects = lab.objects(s);
        assertThat(objects).extracting(ObjectState::nativeId).containsExactly("e1");
        assertThat(objects.getFirst().latestObservation().runId()).isEqualTo(r1.id.value());
        SourceState state = lab.source(s);
        assertThat(state.latestPublished().runId()).isEqualTo(r1.id.value());
        assertThat(state.openRun().run().runId()).isEqualTo(open.id.value());
    }

    @Test
    @DisplayName("Concurrent publications and reads: every session sees whole publications, never a mix")
    void concurrentPublicationAndReads() throws Exception {
        String s = ProjectionLab.key("conc");
        ProjectionLab lab = hr(s);
        int objects = 300;
        int generations = 12;
        publishGeneration(lab, s, 0, objects);
        JdbcCurrentStateProjection projection = lab.projection();
        // One evaluation time after every publication of the test, so that freshness never qualifies a result.
        java.time.Instant at = lab.now.plus(Duration.ofHours(1));
        AtomicBoolean done = new AtomicBoolean();
        AtomicInteger sessions = new AtomicInteger();
        List<String> violations = java.util.Collections.synchronizedList(new ArrayList<>());
        ExecutorService pool = Executors.newFixedThreadPool(4);
        try {
            Future<?> publisher = pool.submit(() -> {
                for (int g = 1; g <= generations; g++) {
                    publishGeneration(lab, s, g, objects);
                }
                done.set(true);
                return null;
            });
            List<Future<?>> readers = new ArrayList<>();
            for (int t = 0; t < 3; t++) {
                readers.add(pool.submit(() -> {
                    while (!done.get()) {
                        projection.read(at, session -> {
                            UUID latest = session.source(s).orElseThrow().latestPublished().runId();
                            List<ObjectState> all = new ArrayList<>();
                            Optional<io.identivyr.observation.projection.CurrentStateProjection.ObjectKey> after =
                                    Optional.empty();
                            while (true) {
                                List<ObjectState> page = session.objects(s, after, 100);
                                all.addAll(page);
                                if (page.size() < 100) {
                                    break;
                                }
                                after = Optional.of(new io.identivyr.observation.projection.CurrentStateProjection.ObjectKey(
                                        page.getLast().type(), page.getLast().nativeId()));
                            }
                            if (all.size() != objects) {
                                violations.add("count " + all.size());
                            }
                            String generation = null;
                            for (ObjectState o : all) {
                                if (!o.latestObservation().runId().equals(latest)
                                        || !o.applicableVersion().runId().equals(latest)) {
                                    violations.add(o.nativeId() + " from another run than the latest publication");
                                }
                                String g = o.applicableVersion().facts().get("generation");
                                if (generation == null) {
                                    generation = g;
                                } else if (!generation.equals(g)) {
                                    violations.add("mixed generations " + generation + "/" + g);
                                }
                                if (o.applicability() != Applicability.CONTEMPORARY) {
                                    violations.add(o.nativeId() + " " + o.applicability());
                                }
                            }
                            sessions.incrementAndGet();
                            return null;
                        });
                    }
                    return null;
                }));
            }
            publisher.get(120, TimeUnit.SECONDS);
            for (Future<?> r : readers) {
                r.get(60, TimeUnit.SECONDS);
            }
        } finally {
            pool.shutdownNow();
        }
        assertThat(violations).isEmpty();
        assertThat(sessions.get()).as("sessions read during publication").isGreaterThan(3);
        System.out.println("[projection concurrency] " + generations + " publications of " + objects + " objects, "
                + sessions.get() + " concurrent sessions, 0 mixed results");
    }

    private static void publishGeneration(ProjectionLab lab, String s, int generation, int objects) {
        synchronized (lab) {
            Run run = lab.run(s);
            for (int i = 0; i < objects; i++) {
                run.object("source", EMP, String.format("e%04d", i), "generation", Integer.toString(generation));
            }
            assertThat(run.publish()).isEqualTo("PUBLISHED");
            lab.advance(Duration.ofSeconds(10));
        }
    }

    @Test
    @DisplayName("Determinism: the same evaluation time and epochs give the same projection, in a stable order")
    void deterministic() {
        String s = ProjectionLab.key("det");
        ProjectionLab lab = hr(s);
        lab.run(s).object("source", EMP, "b").object("source", EMP, "a").object("source", EMP, "c").publish();
        lab.advance(Duration.ofMinutes(1));
        lab.run(s).object("source", EMP, "a").object("source", EMP, "c").publish();
        var first = lab.read(session -> List.of(session.context().epochs().get(s), session.source(s).orElseThrow(),
                session.coverage(s), session.objects(s, Optional.empty(), 100)));
        var second = lab.read(session -> List.of(session.context().epochs().get(s), session.source(s).orElseThrow(),
                session.coverage(s), session.objects(s, Optional.empty(), 100)));
        assertThat(second).isEqualTo(first);
        assertThat(lab.objects(s)).extracting(ObjectState::nativeId).containsExactly("a", "b", "c");
    }

    @Test
    @DisplayName("Provenance: versions and observations resolve to the stored observation rows")
    void provenance() throws Exception {
        String s = ProjectionLab.key("prov");
        ProjectionLab lab = hr(s);
        Run r1 = lab.run(s).object("source", EMP, "e1", "title", "a");
        r1.publish();
        lab.advance(Duration.ofMinutes(1));
        Run r2 = lab.run(s).object("source", EMP, "e1", "title", "b");
        r2.publish();
        lab.advance(Duration.ofMinutes(1));
        Run r3 = lab.run(s).object("source", EMP, "e1", "title", "b");
        r3.publish();
        ObjectState o = lab.object(s, EMP, "e1");
        assertThat(o.applicableVersion().version()).isEqualTo(2);
        assertThat(o.applicableVersion().runId()).isEqualTo(r2.id.value());
        assertThat(o.applicableVersion().facts()).containsEntry("title", "b");
        assertThat(o.latestObservation().runId()).isEqualTo(r3.id.value());
        assertThat(o.firstRunId()).isEqualTo(r1.id.value());
        try (Connection c = DB.app(); PreparedStatement st = c.prepareStatement(
                "SELECT run_id FROM object_observation WHERE observation_id = ? AND native_id = 'e1'")) {
            st.setObject(1, o.applicableVersion().observationId());
            try (ResultSet r = st.executeQuery()) {
                assertThat(r.next()).isTrue();
                assertThat(r.getObject(1, UUID.class)).isEqualTo(r2.id.value());
            }
            st.setObject(1, o.latestObservation().observationId());
            try (ResultSet r = st.executeQuery()) {
                assertThat(r.next()).isTrue();
                assertThat(r.getObject(1, UUID.class)).isEqualTo(r3.id.value());
            }
        }
    }

    private static long count(String table, String where) {
        return Long.parseLong(DB.superuser("SELECT count(*) FROM identivyr." + table + " WHERE " + where));
    }
    // --- M1.4b review R03: what the epoch protects between two reads ------------------------------------

    static final String DEPT = "hr.department";

    /** A history whose items depend on an attempt that a bound of 2 listed runs does not list (see S46). */
    private static ProjectionLab deptHistory(String s) {
        ProjectionLab lab = new ProjectionLab(DB).configure(s, "hr-1", "hr-csv", null,
                grant("source", List.of(EMP, DEPT), List.of())).history(2);
        lab.run(s).object("source", EMP, "e1").object("source", EMP, "e2").object("source", DEPT, "d1").publish();
        lab.advance(Duration.ofMinutes(5));
        Run abandoned = lab.run(s);
        abandoned.open();
        lab.abandonExplicitly(abandoned.id);
        lab.advance(Duration.ofMinutes(5));
        lab.run(s).boundary("source " + EMP).object("source", EMP, "e1").object("source", EMP, "e2").publish();
        lab.advance(Duration.ofMinutes(5));
        return lab;
    }

    private record Page(String epoch, List<ObjectState> objects) {
    }

    private static Page page(JdbcCurrentStateProjection projection, java.time.Instant at, String s,
            Optional<io.identivyr.observation.projection.CurrentStateProjection.ObjectKey> after, int limit) {
        return projection.read(at, session -> new Page(session.context().epochs().get(s), session.objects(s, after, limit)));
    }

    private static io.identivyr.observation.projection.CurrentStateProjection.ObjectKey keyOf(ObjectState o) {
        return new io.identivyr.observation.projection.CurrentStateProjection.ObjectKey(o.type(), o.nativeId());
    }

    @Test
    @DisplayName("R03: an open run starting, then reporting activity, between two pages changes neither the epoch nor any item")
    void openRunBetweenPages() {
        String s = ProjectionLab.key("epoch-open");
        ProjectionLab lab = deptHistory(s);
        JdbcCurrentStateProjection projection = lab.projection();
        java.time.Instant at = lab.now;
        Page whole = page(projection, at, s, Optional.empty(), 100);
        Page first = page(projection, at, s, Optional.empty(), 1);

        Run open = lab.run(s).boundary("source " + EMP).object("source", EMP, "e3");
        open.open(); // shifts the two listed runs: before R02 this dropped the abandoned attempt from the evidence
        Page second = page(projection, at, s, Optional.of(keyOf(first.objects().getLast())), 1);
        lab.advance(Duration.ofMinutes(1));
        lab.store.batch(new ObservationBatch(open.id, 0, open.objects, List.of()), ProjectionLab.PEER, ProjectionLab.digest(),
                lab.now, run -> { }); // the open run's activity
        Page third = page(projection, at, s, Optional.of(keyOf(second.objects().getLast())), 100);

        assertThat(List.of(second.epoch(), third.epoch())).containsOnly(first.epoch()).containsOnly(whole.epoch());
        List<ObjectState> paged = new ArrayList<>(first.objects());
        paged.addAll(second.objects());
        paged.addAll(third.objects());
        assertThat(paged).isEqualTo(whole.objects());
        assertThat(paged).filteredOn(o -> o.type().equals(DEPT)).singleElement()
                .satisfies(o -> assertThat(o.findings()).extracting(f -> f.code()).contains("later-attempt-unsuccessful"));

        lab.abandonExplicitly(open.id); // closing it is detected
        assertThat(page(projection, at, s, Optional.empty(), 100).epoch()).isNotEqualTo(whole.epoch());
    }

    @Test
    @DisplayName("R03: a publication, a failure and a configuration change between two reads change the epoch")
    void evidenceChangesChangeTheEpoch() {
        String s = ProjectionLab.key("epoch-change");
        ProjectionLab lab = deptHistory(s);
        java.time.Instant at = lab.now;
        String e0 = page(lab.projection(), at, s, Optional.empty(), 1).epoch();
        lab.run(s).object("source", EMP, "e1").object("source", DEPT, "d1").publish();
        String e1 = page(lab.projection(), at, s, Optional.empty(), 1).epoch();
        lab.advance(Duration.ofMinutes(5));
        assertThat(lab.run(s).fail()).isEqualTo("FAILED");
        String e2 = page(lab.projection(), at, s, Optional.empty(), 1).epoch();
        String e3 = page(lab.projection(new ProjectionProperties(new ProjectionProperties.Freshness(null,
                java.util.Map.of("hr-csv", Duration.ofHours(2)), null), null, 2)), at, s, Optional.empty(), 1).epoch();
        assertThat(List.of(e0, e1, e2, e3)).doesNotHaveDuplicates();
    }

    @Test
    @DisplayName("R03: a fixed evaluation time re-evaluates the latest evidence; it never reconstructs the database as of that time")
    void fixedEvaluationTimeIsNotAHistoricalReconstruction() {
        String s = ProjectionLab.key("epoch-time");
        ProjectionLab lab = hr(s);
        lab.run(s).object("source", EMP, "e1").publish();
        java.time.Instant at = lab.now;
        Page before = page(lab.projection(), at, s, Optional.empty(), 100);
        lab.advance(Duration.ofMinutes(5));
        lab.run(s).object("source", EMP, "e1").object("source", EMP, "e2").publish();
        Page later = page(lab.projection(), at, s, Optional.empty(), 100);
        assertThat(later.epoch()).as("detected: a cursor would be refused with 409").isNotEqualTo(before.epoch());
        ObjectState e2 = later.objects().stream().filter(o -> o.nativeId().equals("e2")).findFirst().orElseThrow();
        // The run after the evaluation time is read, not hidden: its evidence is dated after the evaluation time.
        assertThat(e2.evidence().positiveFreshness().state())
                .isEqualTo(io.identivyr.observation.projection.Projection.FreshnessState.UNDETERMINED);
        // The same evidence at the same evaluation time gives the same items.
        assertThat(page(lab.projection(), at, s, Optional.empty(), 100)).isEqualTo(later);
    }
}
