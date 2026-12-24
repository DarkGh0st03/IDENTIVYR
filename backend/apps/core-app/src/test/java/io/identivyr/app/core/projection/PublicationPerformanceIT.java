package io.identivyr.app.core.projection;

import static io.identivyr.app.core.projection.ProjectionLab.grant;

import io.identivyr.app.core.observation.JdbcObservationStore;
import io.identivyr.app.core.observation.ObservationIngestProperties.Grant;
import io.identivyr.app.core.persistence.PlatformTestDatabase;
import java.lang.reflect.InvocationHandler;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Proxy;
import java.nio.file.Files;
import java.nio.file.Path;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.SQLException;
import java.time.Duration;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.Test;

/**
 * R-1: publication of a run through the real store, as the runtime role with its own {@code statement_timeout}
 * (never lifted here), on the real migrations, time by phase. Opt-in measurement, no assertion on times:
 * {@code -Didentivyr.publication.performance=medium:one,medium:sliced,medium:sliced,medium:one}. {@code one}
 * publishes in one statement of each kind, as before R-1's correction; {@code sliced} is the store's default.
 * Each item uses a new database and publishes twice (new knowledge, then again with some facts changed).
 */
class PublicationPerformanceIT {

    private static final Map<String, String> PHASES = new LinkedHashMap<>();

    static {
        PHASES.put("INSERT INTO object_observation", "delivery: objects");
        PHASES.put("INSERT INTO relationship_observation", "delivery: relationships");
        PHASES.put("AS so (", "publish: objects");
        PHASES.put("INSERT INTO source_object_version", "publish: versions");
        PHASES.put("UPDATE source_object so SET current_version", "publish: current version");
        PHASES.put("AS sr (", "publish: relationships");
        PHASES.put("NOT_OBSERVED_IN_COMPLETE_RUN", "publish: absence");
        PHASES.put("commit", "commit");
    }

    @Test
    void measure() throws Exception {
        String requested = System.getProperty("identivyr.publication.performance", "");
        Assumptions.assumeFalse(requested.isBlank(), "opt-in: -Didentivyr.publication.performance=medium:sliced");
        StringBuilder report = new StringBuilder();
        for (String item : requested.split(",")) {
            String[] parts = item.strip().split(":");
            int multiplier = switch (parts[0]) {
                case "small" -> 1;
                case "medium" -> 10;
                case "large" -> 100;
                default -> throw new IllegalArgumentException(item);
            };
            report.append(measure(new ProjectionPerformanceIT.Profile(parts[0], multiplier), parts[1].equals("one")));
            Files.writeString(Path.of("target", "publication-performance.md"), report.toString());
        }
        System.out.println(report);
    }

    private static String measure(ProjectionPerformanceIT.Profile p, boolean one) throws Exception {
        StringBuilder out = new StringBuilder("## ").append(p.name()).append(one ? ", one statement" : ", sliced").append("\n\n");
        try (PlatformTestDatabase db = PlatformTestDatabase.dedicated()) {
            String s = "perf-" + p.name();
            String[] namespaces = new String[10];
            List<Grant> grants = new ArrayList<>();
            for (int n = 0; n < 10; n++) {
                namespaces[n] = "namespace:ns" + n;
                grants.add(grant(namespaces[n], List.of("k8s.role", "k8s.service-account", "k8s.group", "k8s.user"),
                        List.of("k8s.binds-role")));
            }
            Timings timings = new Timings(db);
            ProjectionLab lab = new ProjectionLab(db, one ? new JdbcObservationStore(timings, Integer.MAX_VALUE)
                    : new JdbcObservationStore(timings)).configure(s, "k8s-1", "kubernetes", "uid-a", grants.toArray(Grant[]::new));
            for (int publication = 1; publication <= 2; publication++) {
                timings.phases.clear();
                timings.transaction = 0;
                String outcome = "published";
                try {
                    ProjectionPerformanceIT.publish(lab, s, namespaces, p, publication == 1 ? 0 : 50);
                } catch (IllegalStateException e) {
                    outcome = "**failed**: " + e.getMessage().replaceAll(".*\\(SQL state", "(SQL state") + " in " + timings.failed;
                }
                out.append("Publication ").append(publication).append(": ").append(outcome).append("; completion, start to end: ")
                        .append(timings.transaction).append(" ms\n\n| Phase | Statements | Longest, ms | Total, ms |\n| --- | --- | --- | --- |\n");
                timings.phases.forEach((k, v) -> out.append("| ").append(k).append(" | ").append(v[0]).append(" | ").append(v[1] / 1_000_000)
                        .append(" | ").append(v[2] / 1_000_000).append(" |\n"));
                out.append('\n');
                if (!outcome.equals("published")) {
                    break;
                }
                lab.advance(Duration.ofMinutes(5));
            }
            out.append("Database memory, peak of the container (cache included): ")
                    .append(db.container().execInContainer("cat", "/sys/fs/cgroup/memory.peak").getStdout().strip().replaceAll("\\d{6}$", " MB"))
                    .append("\n\n");
        }
        return out.toString();
    }

    /** Runtime-role connections that time the store's statements by phase, and each transaction as a whole. */
    private static final class Timings extends ProjectionLab.AppDataSource {

        final Map<String, long[]> phases = new LinkedHashMap<>();
        volatile long transaction;
        volatile String failed;

        Timings(PlatformTestDatabase db) {
            super(db);
        }

        @Override
        public Connection getConnection() throws SQLException {
            Connection real = super.getConnection();
            long opened = System.nanoTime();
            return proxy(Connection.class, (self, method, args) -> {
                if (method.getName().equals("prepareStatement")) {
                    PreparedStatement statement = (PreparedStatement) call(real, method, args);
                    String phase = PHASES.entrySet().stream().filter(e -> ((String) args[0]).contains(e.getKey()))
                            .map(Map.Entry::getValue).findFirst().orElse("other");
                    return proxy(PreparedStatement.class, (ps, m, a) ->
                            m.getName().startsWith("execute") ? timed(phase, () -> call(statement, m, a)) : call(statement, m, a));
                }
                if (method.getName().equals("commit")) {
                    return timed("commit", () -> call(real, method, args));
                }
                if (method.getName().equals("close")) {
                    transaction = (System.nanoTime() - opened) / 1_000_000; // the last one is the completion
                }
                return call(real, method, args);
            });
        }

        private Object timed(String phase, Call call) throws Throwable {
            long start = System.nanoTime();
            try {
                return call.run();
            } catch (SQLException e) {
                failed = phase;
                throw e;
            } finally {
                long took = System.nanoTime() - start;
                long[] t = phases.computeIfAbsent(phase, k -> new long[3]);
                t[0]++;
                t[1] = Math.max(t[1], took);
                t[2] += took;
            }
        }

        private interface Call {
            Object run() throws Throwable;
        }

        private static Object call(Object target, java.lang.reflect.Method method, Object[] args) throws Throwable {
            try {
                return method.invoke(target, args);
            } catch (InvocationTargetException e) {
                throw e.getCause();
            }
        }

        private static <T> T proxy(Class<T> type, InvocationHandler handler) {
            return type.cast(Proxy.newProxyInstance(PublicationPerformanceIT.class.getClassLoader(), new Class<?>[] {type}, handler));
        }
    }
}
