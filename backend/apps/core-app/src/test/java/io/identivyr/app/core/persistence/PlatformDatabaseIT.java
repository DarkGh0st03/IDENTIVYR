package io.identivyr.app.core.persistence;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.identivyr.app.core.CoreApplication;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.SQLException;
import java.sql.Statement;
import org.flywaydb.core.Flyway;
import org.flywaydb.core.api.exception.FlywayValidateException;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.boot.builder.SpringApplicationBuilder;

/**
 * Platform database: migrations, role separation and the database-level append-only rules, on a
 * real PostgreSQL initialized like the lab's platform-db (ADR-035; SR-030, ST24).
 */
class PlatformDatabaseIT {

    private static final PlatformTestDatabase DB = PlatformTestDatabase.dedicated();

    @AfterAll
    static void stop() {
        DB.close();
    }

    private static String sqlState(ThrowingSql sql) {
        try {
            sql.run();
        } catch (SQLException e) {
            return e.getSQLState();
        }
        throw new AssertionError("statement was accepted");
    }

    @FunctionalInterface
    interface ThrowingSql {
        void run() throws SQLException;
    }

    private static void execute(Connection connection, String sql) throws SQLException {
        try (Statement statement = connection.createStatement()) {
            statement.execute(sql);
        }
    }

    // --- Migrations ---------------------------------------------------------------------------

    @Test
    @DisplayName("V5, V7: the five partition constraints are one rule, and it accepts exactly the names Partition accepts")
    void partitionConstraintsMirrorThePartitionPattern() {
        // The same rule on every table that stores a partition.
        assertThat(DB.superuser("SELECT count(DISTINCT pg_get_constraintdef(oid)) || ' '"
                + " || count(*) FROM pg_constraint WHERE conname IN ('observation_coverage_partition_ck',"
                + " 'object_observation_partition_ck', 'relationship_observation_partition_ck', 'source_object_partition_ck',"
                + " 'source_relationship_partition_ck')")).isEqualTo("1 5");
        java.util.List<String> samples = java.util.List.of("source", "cluster", "namespace:payments", "database:app",
                "database:_x9", "schema:app.public", "schema:finance_db.ledger", "subtree:dc=lab,dc=identivyr,dc=test",
                "subtree:ou=domain controllers,dc=lab,dc=test", "subtree:cn=users,dc=lab", "subtree:ou=a_b-c,dc=x",
                "", "Source", "namespace:Payments", "database:App", "database:a-b", "database:" + "a".repeat(64),
                "schema:app", "schema:app.Public", "schema:app.public.x", "subtree:DC=lab", "subtree:dc=lab, dc=test",
                "subtree:o=lab", "subtree:ou= x,dc=lab", "subtree:ou=x ,dc=lab", "subtree:ou=a\\,b", "subtree:dc=lab,",
                "subtree:" + "dc=a,".repeat(15) + "dc=b", "subtree:" + "dc=a,".repeat(16) + "dc=b", "cluster:x");
        StringBuilder expected = new StringBuilder();
        // The deployed rule itself, evaluated on each sample.
        String rule = DB.superuser("SELECT pg_get_expr(conbin, conrelid) FROM pg_constraint"
                + " WHERE conname = 'source_object_partition_ck'");
        StringBuilder sql = new StringBuilder("SELECT string_agg((" + rule + ")::text, ',' ORDER BY n) FROM (VALUES ");
        for (int i = 0; i < samples.size(); i++) {
            boolean valid;
            try {
                new io.identivyr.observation.Partition(samples.get(i));
                valid = true;
            } catch (io.identivyr.observation.InvalidObservationException e) {
                valid = false;
            }
            expected.append(i == 0 ? "" : ",").append(valid);
            sql.append(i == 0 ? "" : ", ").append("(").append(i).append(", '").append(samples.get(i).replace("'", "''")).append("')");
        }
        sql.append(") AS s(n, partition)");
        assertThat(DB.superuser(sql.toString())).isEqualTo(expected.toString());
        assertThat(expected.toString()).contains("true").contains("false");
    }

    @Test
    @DisplayName("V6, V8: the runtime role may set the run lifecycle and publication columns, never the run's identity, never delete; publication triggers exist")
    void runLifecyclePrivileges() {
        String updatable = DB.superuser("SELECT string_agg(column_name, ',' ORDER BY column_name COLLATE \"C\") FROM information_schema.columns"
                + " WHERE table_schema = 'identivyr' AND table_name = 'observation_run'"
                + " AND has_column_privilege('identivyr_app', 'identivyr.observation_run', column_name, 'UPDATE')");
        assertThat(updatable).isEqualTo("batch_count,claimed_source_identity,close_event_id,close_reason,closed_at,closed_by,"
                + "completion_digest,completion_document,completion_received_at,consistency,expected_source_identity,finished_at,last_activity_at,next_cursor,object_count,"
                + "outcome,publication_attempts,publication_due_at,rejection_basis,relationship_count,source_identity,source_version,status");
        assertThat(DB.superuser("SELECT has_table_privilege('identivyr_app', 'identivyr.observation_run', 'DELETE')"
                + " OR has_table_privilege('identivyr_app', 'identivyr.observation_run', 'TRUNCATE')"
                + " OR has_table_privilege('identivyr_app', 'identivyr.ledger_event', 'UPDATE')")).isEqualTo("f");
        assertThat(DB.superuser("SELECT string_agg(tgname, ',' ORDER BY tgname COLLATE \"C\") FROM pg_trigger WHERE tgname LIKE '%published_by_%'"
                + " AND tgdeferrable AND tginitdeferred")).isEqualTo("observation_coverage_published_by_closed_run,"
                + "source_object_published_by_published_run,source_object_version_published_by_published_run,"
                + "source_relationship_published_by_published_run");
    }

    @Test
    @DisplayName("V9: the runtime role reads and appends governance evaluations and finding events, and nothing else; the view is read only")
    void governancePrivileges() {
        for (String table : java.util.List.of("governance_evaluation", "governance_finding_event", "governance_finding")) {
            String granted = DB.superuser("SELECT string_agg(p, ',' ORDER BY p) FROM unnest(ARRAY['SELECT','INSERT','UPDATE','DELETE','TRUNCATE',"
                    + "'REFERENCES','TRIGGER']) p WHERE has_table_privilege('identivyr_app', 'identivyr." + table + "', p)");
            assertThat(granted).as(table).isEqualTo(table.equals("governance_finding") ? "SELECT" : "INSERT,SELECT");
            assertThat(DB.superuser("SELECT count(*) FROM information_schema.role_table_grants WHERE table_schema = 'identivyr' AND table_name = '"
                    + table + "' AND grantee NOT IN ('identivyr_owner', 'identivyr_app')")).as(table).isEqualTo("0");
        }
    }

    @Test
    @DisplayName("V14: the runtime role reads and appends collections and comparisons, and nothing else")
    void administrationPrivileges() {
        for (String table : java.util.List.of("idp_collection", "ledger_comparison")) {
            assertThat(DB.superuser("SELECT string_agg(p, ',' ORDER BY p) FROM unnest(ARRAY['SELECT','INSERT','UPDATE','DELETE','TRUNCATE',"
                    + "'REFERENCES','TRIGGER']) p WHERE has_table_privilege('identivyr_app', 'identivyr." + table + "', p)")).as(table).isEqualTo("INSERT,SELECT");
            assertThat(DB.superuser("SELECT count(*) FROM information_schema.role_table_grants WHERE table_schema = 'identivyr' AND table_name = '"
                    + table + "' AND grantee NOT IN ('identivyr_owner', 'identivyr_app')")).as(table).isEqualTo("0");
        }
    }

    @Test
    @DisplayName("V17: the runtime role reads and writes the register of owners, and deletes only the register, with its entries")
    void ownerRegisterPrivileges() {
        for (String table : java.util.List.of("governance_owner_register", "governance_owner_entry")) {
            assertThat(DB.superuser("SELECT string_agg(p, ',' ORDER BY p) FROM unnest(ARRAY['SELECT','INSERT','UPDATE','DELETE','TRUNCATE',"
                    + "'REFERENCES','TRIGGER']) p WHERE has_table_privilege('identivyr_app', 'identivyr." + table + "', p)")).as(table)
                    .isEqualTo(table.endsWith("register") ? "DELETE,INSERT,SELECT" : "INSERT,SELECT");
            assertThat(DB.superuser("SELECT count(*) FROM information_schema.role_table_grants WHERE table_schema = 'identivyr' AND table_name = '"
                    + table + "' AND grantee NOT IN ('identivyr_owner', 'identivyr_app')")).as(table).isEqualTo("0");
        }
        assertThat(DB.superuser("SELECT string_agg(relname, ',') FROM pg_class WHERE relnamespace = 'identivyr'::regnamespace "
                + "AND relkind = 'r' AND has_table_privilege('identivyr_app', oid, 'DELETE')")).as("nothing else is deleted")
                .isEqualTo("governance_owner_register");
    }

    @Test
    @DisplayName("V10: the runtime role reads and appends remediations, their events and the cluster's answers; it only closes")
    void remediationPrivileges() {
        for (String table : java.util.List.of("remediation", "remediation_event", "remediation_access_review")) {
            assertThat(DB.superuser("SELECT string_agg(p, ',' ORDER BY p) FROM unnest(ARRAY['SELECT','INSERT','UPDATE','DELETE','TRUNCATE',"
                    + "'REFERENCES','TRIGGER']) p WHERE has_table_privilege('identivyr_app', 'identivyr." + table + "', p)")).as(table).isEqualTo("INSERT,SELECT");
            assertThat(DB.superuser("SELECT count(*) FROM information_schema.role_table_grants WHERE table_schema = 'identivyr' AND table_name = '"
                    + table + "' AND grantee NOT IN ('identivyr_owner', 'identivyr_app')")).as(table).isEqualTo("0");
        }
        assertThat(DB.superuser("SELECT string_agg(table_name || '.' || column_name, ',') FROM information_schema.columns WHERE table_schema = 'identivyr' "
                + "AND table_name LIKE 'remediation%' AND has_column_privilege('identivyr_app', 'identivyr.' || table_name, column_name, 'UPDATE')"))
                .isEqualTo("remediation.closed_at");
    }

    @Test
    @DisplayName("Migrations are versioned, applied once, and owned by the owner role, not the login roles")
    void migrationsAreAppliedAndOwned() {
        assertThat(DB.superuser("SELECT string_agg(version || ':' || success::int, ',' ORDER BY installed_rank) FROM identivyr.flyway_schema_history"))
                .isEqualTo("1:1,2:1,3:1,4:1,5:1,6:1,7:1,8:1,9:1,10:1,12:1,13:1,14:1,15:1,16:1,17:1");
        assertThat(DB.superuser("SELECT string_agg(DISTINCT pg_get_userbyid(relowner), ',') FROM pg_class WHERE relnamespace = 'identivyr'::regnamespace"))
                .isEqualTo("identivyr_owner");
        assertThat(DB.superuser("SELECT string_agg(DISTINCT pg_get_userbyid(proowner), ',') FROM pg_proc WHERE pronamespace = 'identivyr'::regnamespace"))
                .isEqualTo("identivyr_owner");
        assertThat(PlatformDatabaseMigration.migrate(DB.jdbcUrl(), DB.migratorPassword(), PlatformTestDatabase.CERTIFICATE.file()).migrationsExecuted)
                .as("re-running migrate is a no-op").isZero();
    }

    @Test
    @DisplayName("The runtime role validates the schema, and refuses one with pending migrations")
    void runtimeValidationRejectsPendingMigrations() {
        Flyway current = Flyway.configure().dataSource(DB.jdbcUrl(), "identivyr_app", DB.appPassword())
                .schemas("identivyr").defaultSchema("identivyr").createSchemas(false)
                .locations(PlatformDatabaseMigration.LOCATION).load();
        current.validate();

        Flyway newer = Flyway.configure().dataSource(DB.jdbcUrl(), "identivyr_app", DB.appPassword())
                .schemas("identivyr").defaultSchema("identivyr").createSchemas(false)
                .locations(PlatformDatabaseMigration.LOCATION, "classpath:db/pending").load();
        assertThatThrownBy(newer::validate).isInstanceOf(FlywayValidateException.class);
    }

    /** The whole program, which would otherwise start. */
    @Test
    @DisplayName("A database of a later version stops the program at the start")
    void laterSchemaIsRefusedAtTheStart() {
        DB.superuser("INSERT INTO identivyr.flyway_schema_history SELECT 1000, '99', description, type, script, checksum, installed_by, installed_on, "
                + "execution_time, success FROM identivyr.flyway_schema_history WHERE version = '1'");
        try {
            assertThatThrownBy(() -> new SpringApplicationBuilder(CoreApplication.class).run("--spring.datasource.url=" + DB.jdbcUrl(),
                    "--identivyr_app_db_password=" + DB.appPassword(), "--spring.datasource.hikari.data-source-properties.sslrootcert=" + PlatformTestDatabase.CERTIFICATE.file(),
                    "--identivyr.viewed-objects.keys-file=" + PlatformTestDatabase.VIEWED_OBJECT_KEYS, "--server.port=0").close())
                    .hasRootCauseInstanceOf(FlywayValidateException.class).rootCause().hasMessageContaining("99");
        } finally {
            DB.superuser("DELETE FROM identivyr.flyway_schema_history WHERE version = '99'");
        }
    }

    @Test
    @DisplayName("The runtime role cannot migrate: it cannot create objects in the schema")
    void runtimeRoleCannotChangeTheSchema() throws SQLException {
        try (Connection app = DB.app()) {
            assertThat(sqlState(() -> execute(app, "CREATE TABLE identivyr.intruder (id int)"))).isEqualTo("42501");
            assertThat(sqlState(() -> execute(app, "CREATE SCHEMA intruder"))).isEqualTo("42501");
            assertThat(sqlState(() -> execute(app, "ALTER TABLE identivyr.ledger_event DISABLE TRIGGER ALL"))).isEqualTo("42501");
            assertThat(sqlState(() -> execute(app, "SET ROLE identivyr_owner"))).isEqualTo("42501");
        }
    }

    // --- Roles and client authentication -------------------------------------------------------

    @Test
    @DisplayName("No application role is a superuser or can create roles or databases; the owner cannot log in")
    void rolesHaveNoAdministrativeRights() {
        assertThat(DB.superuser("SELECT string_agg(rolname || ':' || concat(rolsuper::int, rolcreaterole::int, rolcreatedb::int, rolreplication::int, rolbypassrls::int, rolcanlogin::int), ',' ORDER BY rolname) "
                + "FROM pg_roles WHERE rolname LIKE 'identivyr%'"))
                .isEqualTo("identivyr_app:000001,identivyr_migrator:000001,identivyr_owner:000000");
    }

    @Test
    @DisplayName("Over TCP, the superuser is rejected and the application roles reach the identivyr database only")
    void clientAuthenticationIsRestricted() {
        assertThatThrownBy(() -> DriverManager.getConnection(DB.jdbcUrl("postgres"), "postgres", DB.superuserPassword()).close())
                .isInstanceOf(SQLException.class).hasMessageContaining("pg_hba.conf rejects");
        assertThatThrownBy(() -> DriverManager.getConnection(DB.jdbcUrl(), "postgres", DB.superuserPassword()).close())
                .isInstanceOf(SQLException.class).hasMessageContaining("pg_hba.conf rejects");
        assertThatThrownBy(() -> DriverManager.getConnection(DB.jdbcUrl("postgres"), "identivyr_app", DB.appPassword()).close())
                .isInstanceOf(SQLException.class).hasMessageContaining("pg_hba.conf rejects");
        // Without TLS (SR-014).
        assertThatThrownBy(() -> DriverManager.getConnection(DB.jdbcUrl() + "?sslmode=disable", "identivyr_app", DB.appPassword()).close())
                .isInstanceOfSatisfying(SQLException.class, e -> assertThat(e.getSQLState()).isEqualTo("28000"));
        assertThatThrownBy(() -> DriverManager.getConnection(DB.jdbcUrl(), "identivyr_app", "wrong-password").close())
                .isInstanceOf(SQLException.class).hasMessageContaining("password authentication failed");
    }

    // --- Append-only rules (SR-030, ST24) ------------------------------------------------------

    @ParameterizedTest(name = "{0}")
    @ValueSource(strings = {
        "UPDATE identivyr.ledger_event SET outcome = 'SUCCESS'",
        "DELETE FROM identivyr.ledger_event",
        "TRUNCATE identivyr.ledger_event",
        "UPDATE identivyr.ledger_head SET last_sequence = 0",
        "DELETE FROM identivyr.ledger_head",
        "TRUNCATE identivyr.ledger_head",
        "INSERT INTO identivyr.ledger_head VALUES (2, 0, decode(repeat('00', 32), 'hex'))"})
    @DisplayName("ST24: the runtime role has no privilege to modify, delete or truncate the ledger")
    void runtimeRoleCannotModifyTheLedger(String sql) throws SQLException {
        try (Connection app = DB.app()) {
            assertThat(sqlState(() -> execute(app, sql))).isEqualTo("42501");
            assertThat(DB.superuser("SELECT has_table_privilege('identivyr_app', 'identivyr.ledger_event', 'UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER')"))
                    .isEqualTo("f");
        }
    }

    @ParameterizedTest(name = "{0}")
    @ValueSource(strings = {
        "UPDATE identivyr.ledger_event SET outcome = 'SUCCESS'",
        "DELETE FROM identivyr.ledger_event",
        "TRUNCATE identivyr.ledger_event",
        "UPDATE identivyr.ledger_head SET last_sequence = 0",
        "DELETE FROM identivyr.ledger_head",
        "TRUNCATE identivyr.ledger_head"})
    @DisplayName("The append-only triggers reject modification even for the owner role")
    void ownerCannotModifyTheLedgerThroughNormalStatements(String sql) throws SQLException {
        seedOneEvent();
        try (Connection migrator = DB.migrator()) {
            execute(migrator, "SET ROLE identivyr_owner");
            assertThatThrownBy(() -> execute(migrator, sql))
                    .isInstanceOf(SQLException.class)
                    .hasMessageContaining("not allowed")
                    .satisfies(e -> assertThat(((SQLException) e).getSQLState()).isEqualTo("42501"));
        }
    }

    @Test
    @DisplayName("Direct inserts must continue the chain: wrong sequence or previous hash are rejected")
    void insertsMustContinueTheChain() throws SQLException {
        seedOneEvent();
        String head = DB.superuser("SELECT last_sequence || ':' || encode(last_hash, 'hex') FROM identivyr.ledger_head");
        long next = Long.parseLong(head.substring(0, head.indexOf(':'))) + 1;
        String goodPrev = "decode('" + head.substring(head.indexOf(':') + 1) + "', 'hex')";
        try (Connection app = DB.app()) {
            assertThat(sqlState(() -> execute(app, insert(next + 1, goodPrev, "'{}'")))).isEqualTo("23000");
            assertThat(sqlState(() -> execute(app, insert(next, "decode(repeat('ab', 32), 'hex')", "'{}'")))).isEqualTo("23000");
            assertThat(sqlState(() -> execute(app, insert(next, goodPrev,
                    "'{}'", "ARRAY['00000000-0000-4000-8000-00000000dead']::uuid[]")))).isEqualTo("23503");
            assertThat(sqlState(() -> execute(app, insert(next, goodPrev, "'not json'")))).isEqualTo("23514");
        }
        assertThat(DB.superuser("SELECT last_sequence FROM identivyr.ledger_head")).isEqualTo(String.valueOf(next - 1));
    }

    private static void seedOneEvent() {
        if ("0".equals(DB.superuser("SELECT count(*) FROM identivyr.ledger_event"))) {
            new JdbcLedger(new SingleConnectionDataSource(DB)).append(LedgerTestEvents.draft(1));
        }
    }

    private static String insert(long sequence, String prevHash, String payload) {
        return insert(sequence, prevHash, payload, "'{}'::uuid[]");
    }

    private static String insert(long sequence, String prevHash, String payload, String related) {
        return "INSERT INTO identivyr.ledger_event (sequence, event_id, record_class, event_type, schema_version, occurred_at, "
                + "actor_type, actor_id, correlation_id, source_component, source_channel, outcome, payload, related_event_ids, "
                + "hash_version, prev_hash, hash) VALUES (" + sequence + ", gen_random_uuid(), 'AUDIT', 'test.direct', 1, now(), "
                + "'SYSTEM', 'test', 'c1', 'identivyr-core', 'test', 'SUCCESS', " + payload + ", " + related + ", 1, " + prevHash
                + ", decode(repeat('cd', 32), 'hex'))";
    }
}
