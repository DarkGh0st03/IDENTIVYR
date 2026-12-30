package io.identivyr.app.core.projection;

import static io.identivyr.app.core.projection.ProjectionLab.grant;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.identivyr.app.core.persistence.PlatformTestDatabase;
import io.identivyr.observation.CoverageStatus;
import java.sql.Connection;
import java.sql.SQLException;
import java.sql.Statement;
import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.TreeMap;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.Test;

/**
 * The upgrade from V6 to V7 of a database with a history: published runs with several versions, absences,
 * failed, partial and open runs, every kind of partition. The history is written by the real store on V6 and
 * the upgrade is the ordinary migration. Data are synthetic.
 */
class PublicationCostUpgradeIT {

    private static final List<String> SOURCES = List.of("k8s", "pg", "ad", "hr");
    private static final String OU = "subtree:ou=a,dc=lab";

    static ProjectionLab lab(PlatformTestDatabase db) {
        return new ProjectionLab(db)
                .configure("k8s", "k8s-1", "kubernetes", "uid-a",
                        grant("namespace:a", List.of("k8s.role", "k8s.service-account"), List.of("k8s.binds-role")),
                        grant("cluster", List.of("k8s.cluster-role"), List.of()))
                .configure("pg", "pg-1", "postgresql", "pg-a", grant("cluster", List.of("pg.role"), List.of()),
                        grant("database:app", List.of("pg.schema"), List.of()), grant("schema:app.public", List.of("pg.table"), List.of()))
                .configure("ad", "ad-1", "active-directory", "S-1-5-21-1-2-3",
                        grant(OU, List.of("ad.user", "ad.group"), List.of("ad.member-of")))
                .configure("hr", "hr-1", "hr-csv", null, grant("source", List.of("hr.employee"), List.of()));
    }

    static ProjectionLab.Run k8s(ProjectionLab lab, int from, int n, String revision) {
        ProjectionLab.Run r = lab.run("k8s").object("namespace:a", "k8s.role", "role", "revision", revision)
                .object("cluster", "k8s.cluster-role", "view");
        for (int i = from; i < from + n; i++) {
            r.object("namespace:a", "k8s.service-account", "sa-" + i, "revision", i % 2 == 0 ? revision : "1");
            r.relationship("namespace:a", "k8s.binds-role", "k8s.service-account", "sa-" + i, "k8s.role", "role");
        }
        return r;
    }

    /** Returns the run left open, with everything delivered. */
    static ProjectionLab.Run history(ProjectionLab lab) {
        assertThat(k8s(lab, 0, 12, "1").publish()).isEqualTo("PUBLISHED");
        lab.advance(Duration.ofMinutes(1));
        assertThat(k8s(lab, 4, 12, "2").publish()).isEqualTo("PUBLISHED"); // four gone, new versions, four new
        lab.advance(Duration.ofMinutes(1));
        assertThat(k8s(lab, 6, 10, "3").status("namespace:a", "k8s.service-account", CoverageStatus.PARTIAL).publish()).isEqualTo("PUBLISHED");
        lab.advance(Duration.ofMinutes(1));
        assertThat(k8s(lab, 0, 2, "4").fail()).isEqualTo("FAILED");
        assertThat(lab.run("pg").object("cluster", "pg.role", "owner").object("database:app", "pg.schema", "public")
                .object("schema:app.public", "pg.table", "t1").object("schema:app.public", "pg.table", "t2").publish()).isEqualTo("PUBLISHED");
        assertThat(lab.run("ad").object(OU, "ad.user", "u1").object(OU, "ad.group", "g1")
                .relationship(OU, "ad.member-of", "ad.user", "u1", "ad.group", "g1").publish()).isEqualTo("PUBLISHED");
        assertThat(lab.run("hr").object("source", "hr.employee", "e1").publish()).isEqualTo("PUBLISHED");
        lab.advance(Duration.ofMinutes(1));
        assertThat(lab.run("hr").publish()).isEqualTo("PUBLISHED"); // everybody gone
        lab.advance(Duration.ofMinutes(1));
        return k8s(lab, 2, 12, "5").delivered();
    }

    /** Everything the projection says, compared as values. */
    static Map<String, Object> projection(ProjectionLab lab) {
        return lab.read(s -> {
            Map<String, Object> out = new TreeMap<>();
            for (String source : SOURCES) {
                out.put(source, List.of(s.source(source).orElseThrow(), s.coverage(source),
                        s.objects(source, Optional.empty(), 500), s.relationships(source, Optional.empty(), 500)));
            }
            out.put("(context)", s.context());
            return out;
        });
    }

    /** Every row of every table, migration history excluded. */
    static Map<String, String> rows(PlatformTestDatabase db) {
        Map<String, String> out = new TreeMap<>();
        for (String table : db.superuser("SELECT relname FROM pg_class WHERE relnamespace = 'identivyr'::regnamespace AND relkind = 'r'"
                + " AND relname <> 'flyway_schema_history'").split("\\R")) {
            out.put(table, db.superuser("SELECT t::text FROM identivyr." + table + " t ORDER BY 1"));
        }
        return out;
    }

    /** Owner, privileges and definition of every table, function, constraint and trigger of the schema. */
    static Map<String, String> catalog(PlatformTestDatabase db) {
        Map<String, String> out = new TreeMap<>();
        for (String line : db.superuser("SELECT 'relation ' || relname || E'\\t' || relowner::regrole || ' ' || relkind::text || ' ' ||"
                + " coalesce(relacl::text, '-') FROM pg_class WHERE relnamespace = 'identivyr'::regnamespace AND relname NOT LIKE 'flyway%'"
                + " UNION ALL SELECT 'column ' || attrelid::regclass || '.' || attname || E'\\t' || attacl::text FROM pg_attribute"
                + " JOIN pg_class c ON c.oid = attrelid WHERE relnamespace = 'identivyr'::regnamespace AND attacl IS NOT NULL"
                + " UNION ALL SELECT 'function ' || proname || E'\\t' || proowner::regrole || ' definer=' || prosecdef || ' ' ||"
                + " coalesce(proconfig::text, '-') || ' ' || coalesce(proacl::text, '-') || ' ' || md5(prosrc) FROM pg_proc"
                + " WHERE pronamespace = 'identivyr'::regnamespace"
                + " UNION ALL SELECT 'constraint ' || conrelid::regclass || ' ' || conname || E'\\tvalid=' || convalidated || ' ' ||"
                + " translate(pg_get_constraintdef(oid), E'\\n', ' ') FROM pg_constraint WHERE connamespace = 'identivyr'::regnamespace AND contype <> 't'"
                + " UNION ALL SELECT 'trigger ' || tgrelid::regclass || ' ' || tgname || E'\\t' || tgenabled::text || ' ' || pg_get_triggerdef(t.oid)"
                + " FROM pg_trigger t JOIN pg_class c ON c.oid = tgrelid WHERE relnamespace = 'identivyr'::regnamespace AND NOT tgisinternal")
                .split("\\R")) {
            out.put(line.substring(0, line.indexOf('\t')), line.substring(line.indexOf('\t') + 1));
        }
        return out;
    }

    static String version(PlatformTestDatabase db) {
        return db.superuser("SELECT version FROM identivyr.flyway_schema_history WHERE success ORDER BY installed_rank DESC LIMIT 1");
    }

    @Test
    void anUpgradeKeepsTheDataTheProjectionAndThePrivileges() {
        try (PlatformTestDatabase db = PlatformTestDatabase.atVersion("6"); PlatformTestDatabase current = PlatformTestDatabase.dedicated()) {
            ProjectionLab lab = lab(db);
            ProjectionLab writer = lab(current);
            ProjectionLab.Run open = history(writer);
            lab.now = writer.now;
            db.copyObservationsFrom(current);
            Map<String, String> rows = rows(db);
            assertThat(db.superuser("SELECT string_agg(DISTINCT split_part(partition, ':', 1), ',' ORDER BY split_part(partition, ':', 1))"
                    + " FROM identivyr.source_object")).isEqualTo("cluster,database,namespace,schema,source,subtree");
            assertThat(db.superuser("SELECT string_agg(DISTINCT status, ',' ORDER BY status) FROM identivyr.observation_run"))
                    .isEqualTo("FAILED,OPEN,PUBLISHED");
            assertThat(db.superuser("SELECT count(*) > 1 AND max(version) > 1 FROM identivyr.source_object_version")).isEqualTo("t");
            Map<String, Object> projection = projection(lab);
            assertThat(projection.toString()).contains("NOT_OBSERVED_IN_COMPLETE_RUN", "UNKNOWN", "PARTIAL");
            Map<String, String> catalog = catalog(db);

            var result = db.migrateTo("7");

            assertThat(result.migrationsExecuted).isEqualTo(1);
            assertThat(version(db)).isEqualTo("7");
            assertThat(rows(db)).isEqualTo(rows);
            assertThat(projection(lab)).isEqualTo(projection);

            // Exactly the announced differences: five constraints, two triggers, one function.
            Map<String, String> after = catalog(db);
            Map<String, String> changed = new TreeMap<>(after);
            changed.entrySet().removeIf(e -> e.getValue().equals(catalog.get(e.getKey())));
            String function = "function observation_item_published_by_published_run";
            assertThat(changed.keySet()).containsExactlyInAnyOrder(function,
                    "constraint identivyr.observation_coverage observation_coverage_partition_ck",
                    "constraint identivyr.object_observation object_observation_partition_ck",
                    "constraint identivyr.relationship_observation relationship_observation_partition_ck",
                    "constraint identivyr.source_object source_object_partition_ck",
                    "constraint identivyr.source_relationship source_relationship_partition_ck",
                    "trigger identivyr.source_object source_object_published_by_published_run",
                    "trigger identivyr.source_relationship source_relationship_published_by_published_run");
            assertThat(after.keySet()).containsAll(catalog.keySet());
            assertThat(changed.values().stream().filter(v -> v.startsWith("valid="))).hasSize(5).allMatch(v -> v.startsWith("valid=true"));
            assertThat(changed.get(function)).startsWith("identivyr_owner definer=false {\"search_path=pg_catalog, pg_temp\"}"
                    + " {identivyr_owner=X/identivyr_owner} ");

            // The run opened before the upgrade is completed after it, by the runtime role; then the next one.
            assertThat(db.migrate().migrationsExecuted).isEqualTo(9); // the current code needs V8, and V9, V10, V12, V13, V14, V15, V16 and V17 follow it
            assertThat(projection(lab)).isEqualTo(projection);
            assertThat(open.complete(lab.store).status()).isEqualTo("PUBLISHED");
            assertThat(open.complete(lab.store).duplicate()).isTrue();
            lab.advance(Duration.ofMinutes(1));
            assertThat(k8s(lab, 0, 14, "6").publish()).isEqualTo("PUBLISHED");
            assertThat(lab.object("k8s", "k8s.service-account", "sa-0").applicability().name()).isEqualTo("CONTEMPORARY");
        }
    }

    /** The core must be stopped: the migration waits for any session and locks out every other; an interrupted one leaves V6. */
    @Test
    void theMigrationLocksItsTablesAndAnInterruptedOneChangesNothing() throws Exception {
        try (PlatformTestDatabase db = PlatformTestDatabase.atVersion("6"); PlatformTestDatabase current = PlatformTestDatabase.dedicated();
                Connection reader = db.app();
                Connection other = db.app(); Statement st = other.createStatement()) {
            history(lab(current));
            db.copyObservationsFrom(current);
            Map<String, String> catalog = catalog(db);
            Map<String, String> rows = rows(db);
            reader.setAutoCommit(false);
            try (Statement s = reader.createStatement()) {
                s.execute("SELECT count(*) FROM identivyr.source_relationship"); // a reader of the last table it changes
            }
            CompletableFuture<?> migration = CompletableFuture.supplyAsync(() -> db.migrateTo("7"));
            String held = "SELECT string_agg(DISTINCT relation::regclass::text, ',' ORDER BY relation::regclass::text) FROM pg_locks l"
                    + " JOIN pg_stat_activity a USING (pid) JOIN pg_class c ON c.oid = relation WHERE usename = 'identivyr_migrator'"
                    + " AND mode = 'AccessExclusiveLock' AND relkind = 'r' AND relname NOT LIKE 'flyway%' AND granted = ";
            for (int i = 0; i < 200 && !db.superuser(held + "false").equals("identivyr.source_relationship"); i++) {
                Thread.sleep(50);
            }
            assertThat(db.superuser(held + "false")).isEqualTo("identivyr.source_relationship");
            assertThat(db.superuser(held + "true").split(",")).containsExactlyInAnyOrder("identivyr.observation_coverage",
                    "identivyr.object_observation", "identivyr.relationship_observation", "identivyr.source_object");
            assertThat(migration).isNotDone();
            st.execute("SET lock_timeout = '300ms'");
            assertThatThrownBy(() -> st.execute("SELECT count(*) FROM identivyr.source_object")).isInstanceOf(SQLException.class)
                    .satisfies(e -> assertThat(((SQLException) e).getSQLState()).isEqualTo("55P03"));

            db.superuser("SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE usename = 'identivyr_migrator'");
            assertThatThrownBy(() -> migration.get(60, TimeUnit.SECONDS)).hasMessageContaining("Flyway");
            reader.rollback();
            assertThat(version(db)).isEqualTo("6");
            assertThat(catalog(db)).isEqualTo(catalog);
            assertThat(rows(db)).isEqualTo(rows);

            assertThat(db.migrateTo("7").migrationsExecuted).isEqualTo(1); // and it can simply be run again
            assertThat(rows(db)).isEqualTo(rows);
        }
    }

    /** Duration on a Medium history: opt-in, {@code -Didentivyr.publication.upgrade=medium}. */
    @Test
    void howLongItTakesOnAMediumHistory() {
        Assumptions.assumeTrue("medium".equals(System.getProperty("identivyr.publication.upgrade")), "opt-in");
        try (PlatformTestDatabase db = PlatformTestDatabase.atVersion("6"); PlatformTestDatabase current = PlatformTestDatabase.dedicated()) {
            ProjectionLab lab = new ProjectionLab(current).configure("m", "k8s-1", "kubernetes", "uid-a",
                    grant("namespace:a", List.of("k8s.role", "k8s.service-account"), List.of("k8s.binds-role")));
            for (int run = 0; run < 2; run++) {
                ProjectionLab.Run r = lab.run("m");
                for (int i = 0; i < 12_500; i++) {
                    r.object("namespace:a", i < 5_000 ? "k8s.role" : "k8s.service-account", "o-" + i);
                }
                for (int i = 0; i < 50_000; i++) {
                    r.relationship("namespace:a", "k8s.binds-role", "k8s.service-account", "o-" + (5_000 + i % 7_500), "k8s.role", "o-" + i / 7_500 * 100 );
                }
                assertThat(r.publish()).isEqualTo("PUBLISHED");
                lab.advance(Duration.ofMinutes(1));
            }
            db.copyObservationsFrom(current);
            long start = System.nanoTime();
            db.migrateTo("7");
            System.out.println("UPGRADE medium ms " + (System.nanoTime() - start) / 1_000_000 + " rows " + db.superuser(
                    "SELECT (SELECT count(*) FROM identivyr.object_observation) || ' ' || (SELECT count(*) FROM"
                            + " identivyr.relationship_observation) || ' ' || (SELECT count(*) FROM identivyr.source_object) || ' ' ||"
                            + " (SELECT count(*) FROM identivyr.source_relationship)"));
        }
    }
}
