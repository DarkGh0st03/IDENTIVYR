package io.identivyr.app.core.projection;

import static io.identivyr.app.core.projection.ProjectionLab.grant;
import static org.assertj.core.api.Assertions.assertThat;

import io.identivyr.app.core.access.SourceLoader;
import io.identivyr.app.core.access.SourceLoader.Bounds;
import io.identivyr.app.core.access.SourceLoader.Loaded;
import io.identivyr.app.core.observation.ObservationIngestProperties.Grant;
import io.identivyr.app.core.persistence.PlatformTestDatabase;
import io.identivyr.app.core.projection.ProjectionLab.Run;
import io.identivyr.observation.projection.CurrentStateProjection.ObjectKey;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.lang.reflect.Proxy;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.time.Clock;
import java.time.Duration;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.stream.IntStream;
import javax.sql.DataSource;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

/**
 * The cost of a scan does not depend on the statistics of the database (ADR-042, amendment of 2026-12-23). Measured in rows that
 * PostgreSQL read, which are the same on every machine, and not in time. Automatic statistics are off, so that the tests
 * decide when there are some.
 */
class ProjectionPlanIT {

    private static final int PAIRS = 1_500;
    private static final List<String> TABLES = List.of("source_object", "source_object_version", "source_relationship", "object_observation",
            "relationship_observation", "observation_coverage", "observation_run");
    private static PlatformTestDatabase db;

    @BeforeAll
    static void start() {
        db = PlatformTestDatabase.dedicated();
        TABLES.forEach(t -> db.superuser("ALTER TABLE identivyr." + t + " SET (autovacuum_enabled = false)"));
    }

    @AfterAll
    static void stop() {
        db.close();
    }

    @Test
    @DisplayName("Without statistics, with those of before the publication and with new ones, a scan looks each observation up once")
    void rowsRead() throws Exception {
        ProjectionLab lab = new ProjectionLab(db);
        publish(lab, "first", PAIRS);
        Map<String, Map<String, Long>> read = new LinkedHashMap<>();
        read.put("no statistics", scan(lab, "first"));
        db.superuser("ANALYZE");
        // The case that took 97 s instead of 1 s: the statistics know the other source, and not this one.
        publish(lab, "second", PAIRS);
        read.put("statistics of before", scan(lab, "second"));
        db.superuser("ANALYZE");
        read.put("statistics", scan(lab, "second"));
        read.forEach((when, rows) -> {
            // Each object once: as an end of its relationship it was read before. With some margin for the pages.
            // These two tables PostgreSQL may also read whole for every page of 500: its choice, and never once for every row.
            long perPage = 2L * PAIRS / 500 + 1;
            assertThat(rows.get("source_object")).as(when).isBetween(2L * PAIRS, 2L * PAIRS * perPage + 2L * PAIRS);
            assertThat(rows.get("source_relationship")).as(when).isBetween((long) PAIRS, PAIRS * perPage + PAIRS);
            assertThat(rows.get("object_observation")).as("%s: it was 9,003,000 rows with the statistics of before", when).isBetween(2L * PAIRS, 3L * PAIRS);
            assertThat(rows.get("relationship_observation")).as(when).isBetween((long) PAIRS, 2L * PAIRS);
        });
    }

    /**
     * The members of a group are found by going through the relationships of the source, because no index begins with the end that is
     * named (UIR-005). So a page may go through them once to count and once to choose, and looks up the rest only for the rows it shows.
     */
    @Test
    @DisplayName("A page of the members of a group goes through the source twice and no more, whatever the statistics")
    void members() throws Exception {
        ProjectionLab lab = new ProjectionLab(db);
        int page = 50;
        members(lab, "group-first", PAIRS);
        Map<String, Map<String, Long>> read = new LinkedHashMap<>();
        read.put("no statistics", page(lab, "group-first", page));
        db.superuser("ANALYZE");
        members(lab, "group-second", PAIRS);
        read.put("statistics of before", page(lab, "group-second", page));
        db.superuser("ANALYZE");
        read.put("statistics", page(lab, "group-second", page));
        long all = Long.parseLong(db.superuser("SELECT count(*) FROM identivyr.source_relationship").strip());
        read.forEach((when, rows) -> {
            assertThat(rows.get("source_relationship")).as(when).isBetween((long) page, 2 * all + 2L * page);
            assertThat(rows.get("relationship_observation")).as(when).isBetween((long) page, 2L * page);
            assertThat(rows.get("object_observation")).as(when).isBetween((long) page, 2L * page + 4);
        });
    }

    private static void members(ProjectionLab lab, String source, int members) {
        lab.configure(source, source + "-1", "active-directory", "domain-" + source, grant("subtree:dc=lab", List.of("ad.group", "ad.user"), List.of("ad.member-of")));
        Run run = lab.run(source).object("subtree:dc=lab", "ad.group", "g");
        for (int i = 0; i < members; i++) {
            run.object("subtree:dc=lab", "ad.user", "u" + i).relationship("subtree:dc=lab", "ad.member-of", "ad.user", "u" + i, "ad.group", "g");
        }
        assertThat(run.publish()).isEqualTo("PUBLISHED");
    }

    /** The rows read from each table by one page of the members, with everything the route asks for. */
    private static Map<String, Long> page(ProjectionLab lab, String source, int limit) throws InterruptedException {
        Map<String, Long> before = counters(db);
        ObjectKey group = new ObjectKey("ad.group", "g");
        lab.projection().readNeighbours(lab.now, session -> {
            assertThat(session.object(source, group)).isPresent();
            assertThat(session.neighbourCounts(source, group)).hasSize(1);
            return assertThat(session.neighbours(source, group, NeighbourSession.Filter.ALL, Optional.empty(), limit)).hasSize(limit);
        });
        Map<String, Long> after = counters(db);
        after.replaceAll((t, n) -> n - before.get(t));
        return after;
    }

    /**
     * A source keeps every collection it ever had, and the boundary of each is long. What is read again and again is only what
     * decides which collection is the latest. Counted in the plans that PostgreSQL really ran, on every machine the same.
     */
    @Test
    @DisplayName("After many more collections a page reads as many boundaries as after few")
    void collectionsBefore() throws Exception {
        ProjectionLab lab = new ProjectionLab(db).history(2); // the runs that are listed do carry their boundary, up to this many
        int namespaces = 40;
        List<Grant> grants = IntStream.range(0, namespaces).mapToObj(n -> grant("namespace:n" + n, List.of("k8s.role", "k8s.policy-rule"),
                List.of("k8s.has-rule"))).toList();
        lab.configure("often", "often-1", "kubernetes", "uid-often", grants.toArray(Grant[]::new));
        collections(lab, 3);
        long few = boundaries(lab);
        collections(lab, 30);
        long many = boundaries(lab);
        db.superuser("ANALYZE");
        assertThat(few).as("the plans are read: a boundary is there").isPositive();
        assertThat(many).as("rows with a boundary, with 60 more runs: it was 32,440 after 3,400").isEqualTo(few);
        assertThat(boundaries(lab)).as("with statistics").isEqualTo(few);
    }

    /** {@code times} published collections, and as many that were given up. */
    private static void collections(ProjectionLab lab, int times) {
        for (int i = 0; i < times; i++) {
            lab.advance(Duration.ofMinutes(5));
            Run given = lab.run("often").open();
            lab.abandonExplicitly(given.id);
            lab.advance(Duration.ofMinutes(5));
            assertThat(lab.run("often").object("namespace:n0", "k8s.role", "r").publish()).isEqualTo("PUBLISHED");
        }
    }

    /** The rows with a boundary as text that the steps of the plans pass on, of all statements of one page. */
    private static long boundaries(ProjectionLab lab) throws Exception {
        List<String> statements = new ArrayList<>();
        DataSource recording = new ProjectionLab.AppDataSource(db) {
            @Override
            public Connection getConnection() throws SQLException {
                Connection c = super.getConnection();
                return (Connection) Proxy.newProxyInstance(ProjectionPlanIT.class.getClassLoader(), new Class<?>[] {Connection.class}, (proxy, method, args) -> {
                    Object result = invoke(c, method, args);
                    if (!method.getName().equals("prepareStatement")) {
                        return result;
                    }
                    return Proxy.newProxyInstance(ProjectionPlanIT.class.getClassLoader(), new Class<?>[] {PreparedStatement.class}, (p, m, a) -> {
                        if (m.getName().equals("executeQuery")) {
                            statements.add(result.toString()); // with the values in it
                        }
                        return invoke(result, m, a);
                    });
                });
            }
        };
        new JdbcCurrentStateProjection(recording, lab.authorization(), lab.properties, Duration.ofMinutes(15), Clock.fixed(lab.now, ZoneOffset.UTC))
                .read(session -> session.objects("often", Optional.empty(), 100));
        assertThat(statements).hasSizeGreaterThan(5);
        long out = 0;
        try (Connection c = db.app(); Statement s = c.createStatement()) {
            for (String sql : statements) {
                try (ResultSet r = s.executeQuery("EXPLAIN (ANALYZE, VERBOSE, TIMING OFF, FORMAT JSON) " + sql)) {
                    r.next();
                    out += boundaries(JsonMapper.shared().readTree(r.getString(1)).get(0).get("Plan"));
                }
            }
        }
        return out;
    }

    private static Object invoke(Object target, Method method, Object[] args) throws Throwable {
        try {
            return method.invoke(target, args);
        } catch (InvocationTargetException e) {
            throw e.getCause();
        }
    }

    private static long boundaries(JsonNode plan) {
        long out = plan.path("Output").toString().contains("boundary)::text")
                ? Math.round(plan.get("Actual Rows").asDouble() * plan.get("Actual Loops").asDouble()) : 0;
        for (JsonNode p : plan.path("Plans")) {
            out += boundaries(p);
        }
        return out;
    }

    /** Opt-in, for the record of the amendment: {@code -Didentivyr.projection.plans=PAIRS}. */
    @Test
    void time() {
        int pairs = Integer.getInteger("identivyr.projection.plans", 0);
        Assumptions.assumeTrue(pairs > 0, "opt-in: -Didentivyr.projection.plans=6000");
        ProjectionLab lab = new ProjectionLab(db);
        publish(lab, "time-first", 500);
        db.superuser("ANALYZE");
        publish(lab, "time-second", pairs);
        List<String> out = new ArrayList<>();
        for (String when : List.of("statistics of before", "statistics")) {
            for (int i = 0; i < 3; i++) {
                long start = System.nanoTime();
                load(lab, "time-second");
                out.add(when + ": " + (System.nanoTime() - start) / 1_000_000 + " ms");
            }
            db.superuser("ANALYZE");
        }
        System.out.println("Load of " + 2 * pairs + " objects and " + pairs + " relationships: " + out);
    }

    private static void publish(ProjectionLab lab, String source, int pairs) {
        lab.configure(source, source + "-1", "kubernetes", "uid-" + source,
                grant("cluster", List.of("k8s.cluster-role", "k8s.policy-rule"), List.of("k8s.has-rule")));
        Run run = lab.run(source);
        for (int i = 0; i < pairs; i++) {
            run.object("cluster", "k8s.cluster-role", "role" + i).object("cluster", "k8s.policy-rule", "rule" + i);
            run.relationship("cluster", "k8s.has-rule", "k8s.cluster-role", "role" + i, "k8s.policy-rule", "rule" + i);
        }
        assertThat(run.publish()).isEqualTo("PUBLISHED");
    }

    private static Loaded load(ProjectionLab lab, String source) {
        return (Loaded) new SourceLoader(lab.projection(), new Bounds(1, 1_000_000, 10_000, 500, Duration.ofMinutes(10))).load(List.of(source));
    }

    /** The rows read from each table by one scan of the whole source. */
    private static Map<String, Long> scan(ProjectionLab lab, String source) throws InterruptedException {
        Map<String, Long> before = counters(db);
        assertThat(load(lab, source).sources().get(source).objects()).hasSize(2 * PAIRS);
        Map<String, Long> after = counters(db);
        after.replaceAll((t, n) -> n - before.get(t));
        return after;
    }

    /** PostgreSQL counts what a connection read when the connection ends, a moment later: waits until nothing changes any more. */
    static Map<String, Long> counters(PlatformTestDatabase db) throws InterruptedException {
        Map<String, Long> last = Map.of();
        for (int same = 0; same < 3;) {
            Thread.sleep(200);
            Map<String, Long> now = new LinkedHashMap<>();
            for (String line : db.superuser("SELECT relname || ' ' || coalesce(seq_tup_read, 0) + coalesce(idx_tup_fetch, 0) FROM pg_stat_user_tables "
                    + "WHERE schemaname = 'identivyr'").strip().split("\n")) {
                now.put(line.split(" ")[0], Long.parseLong(line.split(" ")[1]));
            }
            same = now.equals(last) ? same + 1 : 0;
            last = now;
        }
        return new LinkedHashMap<>(last);
    }
}
