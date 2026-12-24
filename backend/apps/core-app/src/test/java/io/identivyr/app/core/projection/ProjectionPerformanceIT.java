package io.identivyr.app.core.projection;

import static io.identivyr.app.core.projection.ProjectionLab.grant;
import static org.assertj.core.api.Assertions.assertThat;

import io.identivyr.app.core.access.SourceLoader;
import io.identivyr.app.core.persistence.PlatformTestDatabase;
import io.identivyr.app.core.projection.ProjectionLab.Run;
import io.identivyr.observation.ConsistencyClass;
import io.identivyr.observation.projection.CurrentStateProjection.ObjectKey;
import io.identivyr.observation.projection.CurrentStateProjection.RelationshipKey;
import io.identivyr.observation.projection.Projection.Applicability;
import io.identivyr.observation.projection.Projection.ObjectState;
import io.identivyr.observation.projection.Projection.RelationshipState;
import java.nio.file.Files;
import java.nio.file.Path;
import java.sql.Connection;
import java.sql.ResultSet;
import java.sql.Statement;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Collections;
import java.util.EnumMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.Test;

/**
 * Opt-in measurements of the projection (M1.4b): {@code -Didentivyr.projection.performance=small,medium,large}.
 * Datasets follow the shape of the ADR-036 synthetic profiles (small: 1,250 objects and 5,000
 * relationships; medium ×10; large ×100) in one Kubernetes-type source with ten namespaces, published
 * through the real store twice (the second run drops 2% of the objects, so that negative observations,
 * unknown relationships and fact versions exist). Each profile uses a dedicated database. The results
 * are written to {@code target/projection-performance.md}; they are indicative for this host only.
 */
class ProjectionPerformanceIT {

    record Profile(String name, int multiplier) {
    }

    @Test
    void measure() throws Exception {
        String requested = System.getProperty("identivyr.projection.performance", "");
        Assumptions.assumeFalse(requested.isBlank(), "opt-in: -Didentivyr.projection.performance=small,medium,large");
        StringBuilder report = new StringBuilder("# Projection performance (M1.4b)\n\n")
                .append("Host: ").append(Runtime.getRuntime().availableProcessors()).append(" logical CPUs, JVM max heap ")
                .append(Runtime.getRuntime().maxMemory() >> 20).append(" MiB, ").append(System.getProperty("java.version"))
                .append("; PostgreSQL in a Testcontainers container (")
                .append(PlatformTestDatabase.shared().superuser("SHOW server_version")).append(").\n\n")
                .append("Measurement configuration (M1.4b review R05):\n\n")
                .append("- **Projection reads**: the unmodified runtime role (`")
                .append(PlatformTestDatabase.shared().superuser("SELECT string_agg(c, ', ' ORDER BY c) FROM pg_db_role_setting d, "
                        + "unnest(d.setconfig) c WHERE d.setrole = 'identivyr_app'::regrole"))
                .append("`), the projection's defaults (page size 500, 200 listed runs per source), one source.\n")
                .append("- **Fixture loading**: through the real observation store. When its publication does not fit in the runtime ")
                .append("role's statement_timeout, the dataset is loaded on the loader's own connections with `SET statement_timeout = 0`; ")
                .append("this is fixture loading, not the normal ingestion configuration, and its times are not ingestion ")
                .append("performance.\n")
                .append("- **Not measured**: normal ingestion at these sizes (it does not complete within the runtime limit: R-1), ")
                .append("end-to-end discovery, publication and projection, and E-01.\n\n");
        for (String name : requested.split(",")) {
            Profile p = switch (name.strip()) {
                case "small" -> new Profile("small", 1);
                case "medium" -> new Profile("medium", 10);
                case "large" -> new Profile("large", 100);
                default -> throw new IllegalArgumentException(name);
            };
            report.append(measure(p));
            Files.writeString(Path.of("target", "projection-performance.md"), report.toString());
        }
        System.out.println(report);
    }

    private static String measure(Profile p) throws Exception {
        StringBuilder out = new StringBuilder("## ").append(p.name()).append("\n\n");
        try (PlatformTestDatabase db = PlatformTestDatabase.dedicated()) {
            String s = "perf-" + p.name();
            String[] namespaces = new String[10];
            List<io.identivyr.app.core.observation.ObservationIngestProperties.Grant> grants = new ArrayList<>();
            for (int n = 0; n < 10; n++) {
                namespaces[n] = "namespace:ns" + n;
                grants.add(grant(namespaces[n], List.of("k8s.role", "k8s.service-account", "k8s.group", "k8s.user"),
                        List.of("k8s.binds-role")));
            }
            var grantArray = grants.toArray(io.identivyr.app.core.observation.ObservationIngestProperties.Grant[]::new);
            ProjectionLab lab = new ProjectionLab(db).configure(s, "k8s-1", "kubernetes", "uid-a", grantArray);
            int roles = 500 * p.multiplier();
            int accounts = 500 * p.multiplier();
            int humans = 100 * p.multiplier();
            int nhi = 100 * p.multiplier();
            int groups = 50 * p.multiplier();
            int relationships = 5000 * p.multiplier();
            long objects = (long) roles + accounts + humans + nhi + groups;
            out.append("Dataset: ").append(objects).append(" objects (").append(roles).append(" roles, ").append(accounts)
                    .append(" accounts, ").append(humans + nhi).append(" users, ").append(groups).append(" groups), ")
                    .append(relationships).append(" relationships, 10 namespaces, 2 published runs.\n\n");

            // The store first, as the runtime role (statement_timeout 10 s). If its publication does not fit in that
            // limit, the dataset is loaded with the limit lifted on the loader's own connections only, and the finding
            // is recorded; the projection below always reads as the unmodified runtime role.
            String storeLimit = "none";
            long publish1;
            ProjectionLab loader = lab;
            try {
                publish1 = timed(() -> publish(lab, s, namespaces, p, 0));
            } catch (IllegalStateException e) {
                storeLimit = e.getMessage();
                lab.store.rejectExhausted(lab.now, 1).orElseThrow(); // one attempt was enough to know
                loader = new ProjectionLab(db, new ProjectionLab.AppDataSource(db) {
                    @Override
                    public Connection getConnection() throws java.sql.SQLException {
                        Connection c = super.getConnection();
                        try (Statement st = c.createStatement()) {
                            st.execute("SET statement_timeout = 0");
                        }
                        return c;
                    }
                }).configure(s, "k8s-1", "kubernetes", "uid-a", grantArray);
                loader.now = lab.now.plusSeconds(60);
                ProjectionLab l = loader;
                publish1 = timed(() -> publish(l, s, namespaces, p, 0));
            }
            loader.advance(Duration.ofMinutes(5));
            ProjectionLab l2 = loader;
            long publish2 = timed(() -> publish(l2, s, namespaces, p, 50));
            loader.advance(Duration.ofMinutes(1));
            lab.now = loader.now;
            out.append("Store publication within the runtime role's limit: ").append(storeLimit.equals("none") ? "yes"
                    : "**no**: " + storeLimit + " (loaded with the limit lifted for the loader only)").append(".\n\n");
            out.append("| Step | ms |\n| --- | --- |\n")
                    .append("| Publication 1 (store, not the projection) | ").append(publish1).append(" |\n")
                    .append("| Publication 2 (store) | ").append(publish2).append(" |\n");

            JdbcCurrentStateProjection projection = lab.projection();
            Instant at = lab.now;
            List<Long> sourceTimes = new ArrayList<>();
            List<Long> objectTimes = new ArrayList<>();
            List<Long> relationshipTimes = new ArrayList<>();
            long[] counts = new long[2];
            Map<Applicability, Long> objectStates = new EnumMap<>(Applicability.class);
            Map<Applicability, Long> relationshipStates = new EnumMap<>(Applicability.class);
            for (int i = 0; i < 5; i++) {
                sourceTimes.add(timed(() -> projection.read(at, session -> {
                    session.source(s).orElseThrow();
                    return session.coverage(s).size();
                })));
                objectTimes.add(timed(() -> {
                    objectStates.clear();
                    counts[0] = projection.read(at, session -> scanObjects(session, s, objectStates));
                }));
                relationshipTimes.add(timed(() -> {
                    relationshipStates.clear();
                    counts[1] = projection.read(at, session -> scanRelationships(session, s, relationshipStates));
                }));
            }
            assertThat(counts[0]).isEqualTo(objects);
            assertThat(counts[1]).isEqualTo(relationships);
            out.append("| Source state and coverage (one session) | ").append(stats(sourceTimes)).append(" |\n")
                    .append("| All objects, pages of 500 (one session) | ").append(stats(objectTimes)).append(" |\n")
                    .append("| All relationships, pages of 500 (one session) | ").append(stats(relationshipTimes)).append(" |\n");

            // M2-1: the whole source through the bounded loader, one session, and the heap its result holds.
            SourceLoader sourceLoader = new SourceLoader(projection, new SourceLoader.Bounds(1, 10_000_000, 10_000, 500,
                    Duration.ofMinutes(10)));
            List<Long> loadTimes = new ArrayList<>();
            long heap = 0;
            for (int i = 0; i < 5; i++) {
                long before = usedHeap();
                SourceLoader.Load[] load = new SourceLoader.Load[1];
                loadTimes.add(timed(() -> load[0] = sourceLoader.load(List.of(s))));
                heap = usedHeap() - before;
                SourceLoader.SourceFacts facts = ((SourceLoader.Loaded) load[0]).sources().get(s);
                assertThat(facts.objects()).hasSize((int) objects);
                assertThat(facts.relationships()).hasSize(relationships);
            }
            out.append("| Whole source through SourceLoader (one session, M2-1) | ").append(stats(loadTimes)).append(" |\n")
                    .append("| Heap held by the loaded source (MiB, not ms) | ").append(heap >> 20).append(" |\n");

            ExecutorService pool = Executors.newFixedThreadPool(4);
            long concurrent;
            try {
                long start = System.nanoTime();
                List<Future<Long>> scans = new ArrayList<>();
                for (int t = 0; t < 4; t++) {
                    scans.add(pool.submit(() -> projection.read(at, session -> scanObjects(session, s, new EnumMap<>(
                            Applicability.class)))));
                }
                for (Future<Long> f : scans) {
                    assertThat(f.get()).isEqualTo(objects);
                }
                concurrent = (System.nanoTime() - start) / 1_000_000;
            } finally {
                pool.shutdownNow();
            }
            out.append("| 4 concurrent full object scans (wall time) | ").append(concurrent).append(" |\n\n");
            out.append("Objects by applicability: ").append(objectStates).append("; relationships: ").append(relationshipStates)
                    .append(".\n\n");
            out.append("Sizes: ").append(db.superuser("SELECT string_agg(relname || ' ' || pg_size_pretty(pg_total_relation_size("
                    + "c.oid)), ', ' ORDER BY relname) FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace "
                    + "WHERE n.nspname = 'identivyr' AND relkind = 'r' AND relname IN ('observation_run', 'object_observation', "
                    + "'relationship_observation', 'observation_coverage', 'source_object', 'source_object_version', "
                    + "'source_relationship')")).append(".\n\n");
            out.append("Plans (EXPLAIN ANALYZE, one page of 500):\n\n```\n").append(plans(db, s)).append("```\n\n");
        }
        return out.toString();
    }

    static void publish(ProjectionLab lab, String s, String[] namespaces, Profile p, int dropEvery) {
        Run run = lab.run(s);
        for (String ns : namespaces) {
            run.consistency(ns, "k8s.binds-role", ConsistencyClass.FUZZY);
        }
        int m = p.multiplier();
        add(run, namespaces, "k8s.role", "role", 500 * m, dropEvery, Map.of("verbs", "get,list"));
        add(run, namespaces, "k8s.service-account", "sa", 500 * m, dropEvery, Map.of());
        add(run, namespaces, "k8s.user", "user", 200 * m, dropEvery, Map.of());
        add(run, namespaces, "k8s.group", "group", 50 * m, dropEvery, Map.of());
        int relationships = 5000 * m;
        int perNamespace = relationships / namespaces.length;
        for (int n = 0; n < namespaces.length; n++) {
            for (int i = 0; i < perNamespace; i++) {
                // Distinct (account, role) pairs: each account binds ten roles, 37 apart.
                int idx = n * perNamespace + i;
                int r = 500 * m;
                int sa = idx % r;
                int role = (sa + (idx / r) * 37 + 1) % r;
                run.relationship(namespaces[n], "k8s.binds-role", "k8s.service-account", "sa-" + sa, "k8s.role",
                        "role-" + role);
            }
        }
        assertThat(run.publish()).isEqualTo("PUBLISHED");
    }

    /** Objects spread over the namespaces; with {@code dropEvery} &gt; 0, every nth is left out (and facts change). */
    private static void add(Run run, String[] namespaces, String type, String prefix, int count, int dropEvery,
            Map<String, String> facts) {
        for (int i = 0; i < count; i++) {
            if (dropEvery > 0 && i % dropEvery == 0) {
                continue;
            }
            String id = prefix + "-" + i;
            List<String> f = new ArrayList<>();
            facts.forEach((k, v) -> {
                f.add(k);
                f.add(v);
            });
            if (dropEvery > 0 && i % 7 == 0) {
                f.add("revision");
                f.add("2");
            }
            run.object(namespaces[i % namespaces.length], type, id, f.toArray(String[]::new));
        }
    }

    private static long scanObjects(io.identivyr.observation.projection.CurrentStateProjection.ProjectionSession session,
            String s, Map<Applicability, Long> states) {
        long n = 0;
        Optional<ObjectKey> after = Optional.empty();
        while (true) {
            List<ObjectState> page = session.objects(s, after, 500);
            for (ObjectState o : page) {
                states.merge(o.applicability(), 1L, Long::sum);
            }
            n += page.size();
            if (page.size() < 500) {
                return n;
            }
            after = Optional.of(new ObjectKey(page.getLast().type(), page.getLast().nativeId()));
        }
    }

    private static long scanRelationships(io.identivyr.observation.projection.CurrentStateProjection.ProjectionSession session,
            String s, Map<Applicability, Long> states) {
        long n = 0;
        Optional<RelationshipKey> after = Optional.empty();
        while (true) {
            List<RelationshipState> page = session.relationships(s, after, 500);
            for (RelationshipState r : page) {
                states.merge(r.applicability(), 1L, Long::sum);
            }
            n += page.size();
            if (page.size() < 500) {
                return n;
            }
            RelationshipState last = page.getLast();
            after = Optional.of(new RelationshipKey(last.type(), last.from().type(), last.from().nativeId(), last.to().type(),
                    last.to().nativeId()));
        }
    }

    private static String plans(PlatformTestDatabase db, String s) throws Exception {
        StringBuilder out = new StringBuilder();
        try (Connection c = db.app(); Statement st = c.createStatement()) {
            for (String q : List.of(
                    "SELECT o.object_id, lc.status, pr.received_at FROM source_object o JOIN source_object_version v "
                            + "ON v.object_id = o.object_id AND "
                            + "v.version = o.current_version LEFT JOIN object_observation lo ON lo.run_id = o.last_run_id AND "
                            + "lo.source_system = o.source_system AND lo.object_type = o.object_type AND lo.native_id = o.native_id "
                            + "LEFT JOIN observation_run lr ON lr.run_id = o.last_run_id "
                            + "LEFT JOIN observation_coverage lc ON lc.run_id = o.last_run_id AND lc.kind = 'object' "
                            + "AND lc.observed_type = o.object_type AND lc.partition = o.partition "
                            + "LEFT JOIN observation_run pr ON pr.run_id = o.presence_run_id WHERE o.source_system = '" + s
                            + "' AND (o.object_type, o.native_id) > ('k8s.role', 'role-100') ORDER BY o.object_type, o.native_id "
                            + "LIMIT 500",
                    "SELECT DISTINCT ON (c.partition, c.kind, c.observed_type) c.partition FROM observation_coverage c JOIN "
                            + "observation_run r ON r.run_id = c.run_id WHERE r.source_system = '" + s + "' AND r.status IN "
                            + "('PUBLISHED', 'FAILED') ORDER BY c.partition, c.kind, c.observed_type, r.received_at DESC, "
                            + "r.closed_at DESC NULLS FIRST, (r.status = 'PUBLISHED') ASC, r.run_id DESC",
                    "SELECT r.run_id FROM observation_run r WHERE r.source_system = '" + s + "' ORDER BY r.received_at DESC, "
                            + "r.closed_at DESC NULLS FIRST, (r.status = 'PUBLISHED') ASC, r.run_id DESC LIMIT 201")) {
                try (ResultSet r = st.executeQuery("EXPLAIN (ANALYZE, COSTS OFF, TIMING OFF, SUMMARY ON) " + q)) {
                    while (r.next()) {
                        String line = r.getString(1);
                        if (line.contains("Scan") || line.contains("Execution Time") || line.contains("Sort Method")) {
                            out.append(line).append('\n');
                        }
                    }
                }
                out.append("--\n");
            }
        }
        return out.toString();
    }

    private static long usedHeap() {
        for (int i = 0; i < 3; i++) {
            System.gc();
        }
        return Runtime.getRuntime().totalMemory() - Runtime.getRuntime().freeMemory();
    }

    @FunctionalInterface
    interface Step {
        void run() throws Exception;
    }

    private static long timed(Step step) throws Exception {
        long start = System.nanoTime();
        step.run();
        return (System.nanoTime() - start) / 1_000_000;
    }

    private static String stats(List<Long> times) {
        List<Long> sorted = new ArrayList<>(times);
        Collections.sort(sorted);
        return "median " + sorted.get(sorted.size() / 2) + " (min " + sorted.getFirst() + ", max " + sorted.getLast() + ", n="
                + sorted.size() + ")";
    }
}
