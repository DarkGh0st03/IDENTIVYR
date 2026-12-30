package io.identivyr.app.core.projection;

import static io.identivyr.app.core.projection.ProjectionLab.grant;
import static org.assertj.core.api.Assertions.assertThat;

import io.identivyr.app.core.persistence.PlatformTestDatabase;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Savepoint;
import java.sql.Statement;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

/**
 * V7 changes the cost of the checks of a publication, not what they accept. Each check is compared with the
 * one it replaces: V5's expression, read from its migration, and the decisions of a database left at V6. The
 * databases are prepared first; every case then runs as the runtime role, with nothing changed for the test.
 */
class PublicationCostMigrationIT {

    private static final List<String> TABLES = List.of("observation_coverage", "object_observation",
            "relationship_observation", "source_object", "source_relationship");
    private static final List<String> STATES = List.of("published", "published-too", "open", "failed");
    private static final Map<PlatformTestDatabase, Map<String, UUID>> RUNS = new HashMap<>();
    private static PlatformTestDatabase db;
    private static PlatformTestDatabase v6;

    @BeforeAll
    static void start() throws Exception {
        db = PlatformTestDatabase.dedicated();
        v6 = PlatformTestDatabase.atVersion("6");
        prepare(db);
        v6.copyObservationsFrom(db);
        RUNS.put(v6, RUNS.get(db));
        assertThat(version(db)).isEqualTo("17"); // V8, V9, V10, V12, V13, V14, V15, V16 and V17 change nothing of V7's
        assertThat(version(v6)).isEqualTo("6");
    }

    private static String version(PlatformTestDatabase db) {
        return db.superuser("SELECT version FROM identivyr.flyway_schema_history ORDER BY installed_rank DESC LIMIT 1");
    }

    private static void prepare(PlatformTestDatabase db) throws SQLException {
        Map<String, UUID> runs = new HashMap<>();
        RUNS.put(db, runs);
        for (String run : STATES) {
            ProjectionLab lab = new ProjectionLab(db).configure(run, "k8s-1", "kubernetes", "uid-a",
                    grant("namespace:a", List.of("k8s.role"), List.of("k8s.binds-role")));
            ProjectionLab.Run r = lab.run(run).object("namespace:a", "k8s.role", "r").relationship("namespace:a",
                    "k8s.binds-role", "k8s.role", "r", "k8s.role", "s");
            switch (run) {
                case "open" -> r.open();
                case "failed" -> r.fail();
                default -> r.publish();
            }
            runs.put(run, r.id.value());
        }
        try (Connection c = db.app(); Statement s = c.createStatement();
                ResultSet r = s.executeQuery("SELECT string_agg(status, ',' ORDER BY source_system) FROM identivyr.observation_run")) {
            r.next();
            assertThat(r.getString(1)).isEqualTo("FAILED,OPEN,PUBLISHED,PUBLISHED");
        }
    }

    @AfterAll
    static void stop() {
        db.close();
        v6.close();
    }

    // --- Partition names ----------------------------------------------------------------------------

    @Test
    void acceptsExactlyThePartitionNamesOfV5() throws Exception {
        String v5 = v5Expression();
        List<String> names = List.copyOf(names());
        try (Connection c = db.app()) {
            for (String table : TABLES) {
                String v7 = deployed(c, table);
                assertThat(v7).contains("split_part");
                try (PreparedStatement compare = c.prepareStatement("SELECT count(*), count(*) FILTER (WHERE old),"
                        + " array_agg(partition) FILTER (WHERE old IS DISTINCT FROM new) FROM (SELECT partition, (" + v5
                        + ") AS old, (" + v7 + ") AS new FROM unnest(?) AS n(partition)) AS both_rules")) {
                    int compared = 0;
                    int accepted = 0;
                    // In parts: V5's expression over all the names at once comes close to the role's statement_timeout.
                    for (int from = 0; from < names.size(); from += 500) {
                        compare.setArray(1, c.createArrayOf("text", names.subList(from, Math.min(names.size(), from + 500)).toArray()));
                        try (ResultSet r = compare.executeQuery()) {
                            r.next();
                            assertThat(r.getArray(3)).as("names on which %s differs", table).isNull();
                            compared += r.getInt(1);
                            accepted += r.getInt(2);
                        }
                    }
                    assertThat(compared).isEqualTo(names.size()).isGreaterThan(5_000);
                    assertThat(accepted).as("accepted").isBetween(500, names.size() - 500);
                }
            }
        }
    }

    @Test
    void refusesAMalformedPartitionOnInsertUpdateAndConflict() throws Exception {
        try (Connection c = db.app()) {
            c.setAutoCommit(false);
            for (String partition : new String[] {"namespace:b", null, "namespace:B", "namespace:-a", "namespace:", "cluster:x",
                "other:a", "", "namespace:" + "a".repeat(64)}) {
                String expected = partition == null || partition.equals("namespace:b") ? "accepted" : "23514";
                for (String table : List.of("source_object", "source_relationship")) {
                    String update = "UPDATE identivyr." + table + " SET partition = ? WHERE source_system = 'published'";
                    assertThat(attempt(c, update, partition)).as("update %s %s", table, partition).isEqualTo(expected);
                }
                assertThat(attempt(c, relationship(RUNS.get(db), "new", "published", "published", "published", ""), partition))
                        .as("insert %s", partition).isEqualTo(expected);
                assertThat(attempt(c, relationship(RUNS.get(db), "r", "published", "published", "published",
                        " ON CONFLICT (source_system, relationship_type, from_type, from_native_id, to_type, to_native_id)"
                                + " DO UPDATE SET partition = EXCLUDED.partition"), partition))
                        .as("conflict %s", partition).isEqualTo(expected);
            }
            c.rollback();
        }
    }

    // --- Only a published run publishes -------------------------------------------------------------

    /** Every combination of run states, on V7 and on V6, as the runtime role of each database. */
    @Test
    void acceptsExactlyTheRunsOfV6() throws Exception {
        Map<String, String> after = outcomes(db);
        Map<String, String> before = outcomes(v6);
        assertThat(after).isEqualTo(before);
        assertThat(after).hasSize(2 * (4 * 4 * 4 + 4 * 4));
        after.forEach((k, v) -> assertThat(v).as(k)
                .isEqualTo(k.contains("open") || k.contains("failed") ? "42501" : "accepted"));
    }

    @Test
    void theNewFunctionIsNotExecutableByTheRuntimeRole() {
        assertThat(db.superuser("SELECT has_function_privilege('identivyr_app',"
                + " 'identivyr.observation_item_published_by_published_run()', 'EXECUTE')")).isEqualTo("f");
        assertThat(db.superuser("SELECT string_agg(tgname || ' ' || tgdeferrable || ' ' || tginitdeferred || ' ' || tgenabled::text, ', '"
                + " ORDER BY tgname) FROM pg_trigger WHERE tgfoid = 'identivyr.observation_item_published_by_published_run'::regproc"))
                .isEqualTo("source_object_published_by_published_run true true O, "
                        + "source_relationship_published_by_published_run true true O");
    }

    // --- Helpers ------------------------------------------------------------------------------------

    private static Map<String, String> outcomes(PlatformTestDatabase db) throws SQLException {
        try (Connection c = db.app()) {
            assertThat(role(c)).isEqualTo("identivyr_app identivyr_app");
            return outcomes(c, RUNS.get(db));
        }
    }

    private static String role(Connection c) throws SQLException {
        try (Statement s = c.createStatement(); ResultSet r = s.executeQuery("SELECT session_user || ' ' || current_user")) {
            r.next();
            return r.getString(1);
        }
    }

    private static Map<String, String> outcomes(Connection c, Map<String, UUID> runs) throws SQLException {
        c.setAutoCommit(false);
        Map<String, String> out = new LinkedHashMap<>();
        for (String last : STATES) {
            for (String presence : STATES) {
                for (String table : List.of("source_object", "source_relationship")) {
                    out.put("update " + table + " last=" + last + " presence=" + presence, attempt(c, "UPDATE identivyr." + table
                            + " SET last_run_id = '" + runs.get(last) + "', presence_run_id = '" + runs.get(presence)
                            + "', partition = ? WHERE source_system = 'published'", "cluster"));
                }
                for (String first : STATES) {
                    String key = " first=" + first + " last=" + last + " presence=" + presence;
                    out.put("insert relationship" + key, attempt(c, relationship(runs, "new", first, last, presence, ""), "cluster"));
                    out.put("insert object" + key, attempt(c, "WITH o AS (INSERT INTO identivyr.source_object (source_system,"
                            + " object_type, native_id, first_run_id, first_observed_at, last_run_id, last_observed_at, presence,"
                            + " presence_run_id, current_version, partition) VALUES ('published', 'k8s.role', 'new', '" + runs.get(first)
                            + "', now(), '" + runs.get(last) + "', now(), 'OBSERVED', '" + runs.get(presence) + "', 1, ?)"
                            + " RETURNING object_id) INSERT INTO identivyr.source_object_version (object_id, version, facts,"
                            + " facts_digest, run_id, observation_id, observed_at, recorded_at) SELECT o.object_id, 1, v.facts,"
                            + " v.facts_digest, v.run_id, v.observation_id, now(), now() FROM o, (SELECT * FROM"
                            + " identivyr.source_object_version WHERE run_id = '" + runs.get("published") + "' LIMIT 1) AS v", "cluster"));
                }
            }
        }
        c.rollback();
        return out;
    }

    private static String relationship(Map<String, UUID> runs, String from, String first, String last, String presence, String conflict) {
        return "INSERT INTO identivyr.source_relationship (source_system, relationship_type, from_type, from_native_id, to_type,"
                + " to_native_id, first_run_id, first_observed_at, last_run_id, last_observed_at, presence, presence_run_id, partition)"
                + " VALUES ('published', 'k8s.binds-role', 'k8s.role', '" + from + "', 'k8s.role', 's', '" + runs.get(first)
                + "', now(), '" + runs.get(last) + "', now(), 'OBSERVED', '" + runs.get(presence) + "', ?)" + conflict;
    }

    /** Runs one statement and the deferred checks it queued, undoes both, and returns the SQL state or "accepted". */
    private static String attempt(Connection c, String sql, String partition) throws SQLException {
        Savepoint before = c.setSavepoint();
        try (PreparedStatement p = c.prepareStatement(sql); Statement s = c.createStatement()) {
            p.setString(1, partition);
            assertThat(p.executeUpdate()).isEqualTo(1);
            s.execute("SET CONSTRAINTS ALL IMMEDIATE");
            return "accepted";
        } catch (SQLException e) {
            return e.getSQLState();
        } finally {
            c.rollback(before);
            try (Statement s = c.createStatement()) {
                s.execute("SET CONSTRAINTS ALL DEFERRED");
            }
        }
    }

    private static String v5Expression() throws IOException {
        try (InputStream in = PublicationCostMigrationIT.class.getResourceAsStream(
                "/db/migration/V5__database_and_directory_partitions.sql")) {
            Matcher m = Pattern.compile("partition IS NULL OR partition ~ '[^']+'")
                    .matcher(new String(in.readAllBytes(), StandardCharsets.UTF_8));
            Set<String> found = new LinkedHashSet<>();
            while (m.find()) {
                found.add(m.group());
            }
            assertThat(found).hasSize(1);
            return found.iterator().next();
        }
    }

    private static String deployed(Connection c, String table) throws SQLException {
        try (PreparedStatement p = c.prepareStatement("SELECT pg_get_constraintdef(oid) FROM pg_constraint WHERE conname = ?"
                + " AND convalidated")) {
            p.setString(1, table + "_partition_ck");
            try (ResultSet r = p.executeQuery()) {
                assertThat(r.next()).as(table).isTrue();
                return r.getString(1).replaceFirst("^CHECK ", "");
            }
        }
    }

    /** Names of every kind at and around each limit, and every edit of one character of some of them. */
    private static Set<String> names() {
        Set<String> names = new LinkedHashSet<>();
        for (int n : new int[] {0, 1, 2, 61, 62, 63, 64, 65}) {
            String a = "a".repeat(n);
            for (String kind : List.of("source", "cluster", "namespace", "database", "schema", "subtree", "other", "")) {
                names.addAll(List.of(kind, kind + ":" + a, kind + ":" + a + ".b", kind + ":b." + a, kind + ":" + a + "." + a,
                        kind + ":dc=" + a, kind + ":dc=b,ou=" + a, kind + ":cn=" + a + ",dc=" + a));
            }
        }
        for (int n : new int[] {14, 15, 16, 17}) {
            names.add("subtree:" + "dc=a,".repeat(n) + "dc=b");
        }
        List<String> edited = new ArrayList<>(List.of("source", "cluster", "namespace:a-0", "namespace:ab", "database:a_0", "schema:a_0.b1",
                "subtree:dc=a b,ou=c-d", "subtree:cn=x_y", "namespace:" + "a".repeat(63), "database:" + "a".repeat(63),
                "schema:" + "a".repeat(63) + ".b", "subtree:dc=" + "a".repeat(64)));
        for (String name : edited) {
            for (int i = 0; i <= name.length(); i++) {
                for (char ch : "a0-_.:,= A\n\u00e9".toCharArray()) {
                    names.add(name.substring(0, i) + ch + name.substring(i));
                    if (i < name.length()) {
                        names.add(name.substring(0, i) + ch + name.substring(i + 1));
                    }
                }
                if (i < name.length()) {
                    names.add(name.substring(0, i) + name.substring(i + 1));
                }
            }
        }
        return names;
    }
}
