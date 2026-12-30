package io.identivyr.app.approvalauthority.persistence;

import static io.identivyr.app.approvalauthority.support.Authority.APPROVER;
import static io.identivyr.app.approvalauthority.support.Authority.REQUESTER;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.assertj.core.api.Assertions.catchThrowableOfType;

import io.identivyr.app.approvalauthority.ApprovalAuthorityApplication;
import io.identivyr.app.approvalauthority.support.Authority;
import io.identivyr.app.approvalauthority.support.AuthorityTestDatabase;
import io.identivyr.approval.RoleBindingDeletion;
import io.identivyr.testsupport.CommandOutput;
import io.identivyr.testsupport.CommandStreams;
import java.nio.file.Files;
import java.nio.file.Path;
import java.sql.Connection;
import java.sql.SQLException;
import java.time.Clock;
import java.util.HexFormat;
import java.util.Map;
import java.util.function.IntSupplier;
import org.flywaydb.core.api.exception.FlywayValidateException;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.boot.builder.SpringApplicationBuilder;

/** What the database refuses to the authority's own runtime role, whatever the application does. */
class DatabaseGuardIT {

    private static final AuthorityTestDatabase DATABASE = AuthorityTestDatabase.shared();
    private static final String HASH = "decode(repeat('ab', 32), 'hex')";

    private final RoleBindingDeletion operation = Authority.operation(Clock.systemUTC());
    private final String id = "'" + operation.operationId() + "'";
    private Connection connection;

    @BeforeEach
    void submitted() throws SQLException {
        DATABASE.reset();
        connection = DATABASE.app();
        run("INSERT INTO core_checkpoint VALUES (5, " + HASH + ", now())");
        run(insert("AWAITING_REQUESTER", operation.digest()));
    }

    @AfterEach
    void close() throws SQLException {
        connection.close();
    }

    @Test
    void anApprovalNeedsBothPeople() throws SQLException {
        refused("23000", "UPDATE operation SET state = 'PENDING_APPROVAL'");
        refused("23000", decision("CONFIRMED", APPROVER));
        run(decision("CONFIRMED", REQUESTER));
        run("UPDATE operation SET state = 'PENDING_APPROVAL'");
        refused("23000", decision("APPROVED", REQUESTER));
        refused("23000", "UPDATE operation SET state = 'APPROVED', approval_expires_at = now() + interval '1 hour'");
        run(decision("APPROVED", APPROVER));
        refused("23514", "UPDATE operation SET state = 'APPROVED', approval_expires_at = expires_at + interval '1 second'");
        refused("23514", "UPDATE operation SET state = 'APPROVED'");
        run("UPDATE operation SET state = 'APPROVED', approval_expires_at = now() + interval '1 hour'");
        refused("23000", "UPDATE operation SET state = 'REVOKED', approval_expires_at = now() + interval '2 hours'");
    }

    @Test
    void anOperationStartsUndecidedWithTheDigestOfItsBytes() {
        refused("23000", insert("APPROVED", operation.digest()));
        refused("23514", insert("AWAITING_REQUESTER", "0".repeat(64)));
        refused("23000", "UPDATE operation SET state = 'APPROVED', approval_expires_at = now()");
        refused("23000", "UPDATE operation SET state = 'CONCLUDED', approval_expires_at = now()");
    }

    @Test
    void aDecisionNamesTheOperationAndARecordedCheckpoint() {
        refused("23000", decision("CONFIRMED", REQUESTER).replace(operation.digest(), "0".repeat(64)));
        refused("23000", decision("CONFIRMED", REQUESTER).replace("'ab'", "'ac'"));
        refused("23000", decision("CONFIRMED", REQUESTER).replace(", 5, ", ", 6, "));
    }

    @Test
    void anAttemptNeedsAValidApprovalAndNoOther() throws SQLException {
        refused("23000", attempt(1, 60));
        approve();
        refused("23514", attempt(1, 61));
        refused("23000", attempt(2, 60));
        run("UPDATE control SET halted = true");
        refused("23000", attempt(1, 60));
        run("UPDATE control SET halted = false");
        refused("23000", attempt(1, 60).replace("now()", "(now() + interval '59 minutes 30 seconds')"));
        run(attempt(1, 60));
        refused("23505", attempt(2, 60));
        refused("23000", "UPDATE attempt SET outcome = NULL, reported_at = NULL");
        run("UPDATE attempt SET outcome = 'UNKNOWN', reported_at = now()");
        refused("23505", attempt(2, 60));
        run("UPDATE attempt SET outcome = 'NOT_APPLIED', reported_at = now()");
        refused("23000", "UPDATE attempt SET outcome = 'APPLIED', reported_at = now()");
        refused("23000", "UPDATE attempt SET outcome = 'UNKNOWN', reported_at = now()");
        run(attempt(2, 60));
        run("UPDATE attempt SET outcome = 'NOT_APPLIED', reported_at = now() WHERE number = 2");
        refused("23000", attempt(3, 60));
    }

    @Test
    void aRevokedOrConcludedOperationHasNoOtherAttempt() throws SQLException {
        approve();
        refused("23000", "UPDATE operation SET state = 'REVOKED'");
        run(decision("REVOKED", APPROVER));
        run("UPDATE operation SET state = 'REVOKED'");
        refused("23000", attempt(1, 60));
        refused("23000", "UPDATE operation SET state = 'APPROVED'");
        run("UPDATE operation SET state = 'CONCLUDED'");
        refused("23000", attempt(1, 60));
    }

    @ParameterizedTest
    @ValueSource(strings = {"document", "digest", "requester", "executor", "expires_at", "max_attempts", "impact", "submitted_at", "operation_id"})
    void aSubmittedOperationNeverChanges(String column) {
        refused("42501", "UPDATE operation SET " + column + " = " + column);
    }

    @ParameterizedTest
    @CsvSource({"decision,actor_id", "core_checkpoint,hash", "attempt,grant_id", "attempt,expires_at", "ledger_event,payload"})
    void historyIsNotUpdated(String table, String column) {
        refused("42501", "UPDATE " + table + " SET " + column + " = " + column);
    }

    @ParameterizedTest
    @ValueSource(strings = {"operation", "decision", "attempt", "core_checkpoint", "control", "ledger_event", "ledger_head"})
    void nothingIsDeleted(String table) {
        refused("42501", "DELETE FROM " + table);
        refused("42501", "TRUNCATE " + table + " CASCADE");
        refused("42501", "ALTER TABLE " + table + " DISABLE TRIGGER ALL");
    }

    /** The guards also hold for the owner of the tables, which the runtime role is not. */
    @Test
    void theOwnerIsStoppedByTheTriggers() {
        for (String sql : new String[] {"UPDATE approval.operation SET impact = 'x'", "DELETE FROM approval.operation",
            "UPDATE approval.core_checkpoint SET sequence = 6", "DELETE FROM approval.core_checkpoint"}) {
            assertThat(catchThrowableOfType(IllegalStateException.class, () -> DATABASE.superuser("SET ROLE approval_owner; " + sql)))
                    .as(sql).isNotNull();
        }
    }

    @Test
    void checkpointsOnlyGoForwardAndTheHaltIsOneRow() {
        refused("23000", "INSERT INTO core_checkpoint VALUES (4, " + HASH + ", now())");
        refused("23514", "INSERT INTO core_checkpoint VALUES (9007199254740992, " + HASH + ", now())");
        refused("42501", "INSERT INTO control VALUES (2, false, 'x', now())");
    }

    @Test
    void aConnectionWithoutTlsIsRefused() {
        SQLException e = catchThrowableOfType(SQLException.class, () -> java.sql.DriverManager.getConnection(
                DATABASE.url() + "?sslmode=disable", "approval_app", DATABASE.appPassword()).close());
        assertThat(e.getSQLState()).isEqualTo("28000");
    }

    @Test
    void theLedgerCommandFindsAChange(@TempDir Path secrets) throws Exception {
        Files.writeString(secrets.resolve(LedgerVerification.PASSWORD_FILE), DATABASE.appPassword());
        Files.copy(AuthorityTestDatabase.CERTIFICATE.file(), secrets.resolve("database_certificate.pem"));
        Map<String, String> environment = Map.of("IDENTIVYR_APPROVAL_DB_URL", DATABASE.url(), "IDENTIVYR_APPROVAL_SECRETS_DIR", secrets.toString());
        try (var source = new com.zaxxer.hikari.HikariDataSource()) {
            source.setJdbcUrl(DATABASE.url());
            source.setUsername("approval_app");
            source.setPassword(DATABASE.appPassword());
            var o = Authority.operation(Clock.systemUTC());
            Authority.service(source, Authority.properties(), Clock.systemUTC())
                    .submit(Authority.CORE, o.operationId(), o.canonicalBytes(), "", new io.identivyr.app.approvalauthority.operation.OperationService.Checkpoint(6, new byte[32]));
        }
        assertThat(command("verify-ledger", () -> LedgerVerification.run(environment))).isZero();
        DATABASE.superuser("SET session_replication_role = replica; UPDATE approval.ledger_event SET actor_id = 'someone'");
        assertThat(command("verify-ledger", () -> LedgerVerification.run(environment))).isEqualTo(1);
        assertThat(command("verify-ledger", () -> LedgerVerification.run(Map.of("IDENTIVYR_APPROVAL_SECRETS_DIR", secrets.resolve("none").toString())))).isEqualTo(2);
        assertThat(command("verify-ledger", () -> LedgerVerification.run(Map.of("IDENTIVYR_APPROVAL_DB_URL", "jdbc:postgresql://127.0.0.1:1/approval",
                "IDENTIVYR_APPROVAL_SECRETS_DIR", secrets.toString())))).isEqualTo(2);
    }

    @Test
    void thePositionsOfTheCoreAreWrittenWhole(@TempDir Path secrets) throws Exception {
        Files.writeString(secrets.resolve(LedgerVerification.PASSWORD_FILE), DATABASE.appPassword());
        Files.copy(AuthorityTestDatabase.CERTIFICATE.file(), secrets.resolve("database_certificate.pem"));
        Map<String, String> environment = Map.of("IDENTIVYR_APPROVAL_DB_URL", DATABASE.url(), "IDENTIVYR_APPROVAL_SECRETS_DIR", secrets.toString());
        DATABASE.superuser("INSERT INTO approval.core_checkpoint SELECT n * 7 + 1000, decode(lpad(to_hex(n), 64, '0'), 'hex'), now() FROM generate_series(1, 2500) n");
        String before = DATABASE.superuser("SELECT count(*) FROM approval.ledger_event");
        var written = new java.io.ByteArrayOutputStream();
        assertThat(CommandStreams.run(written, System.err, () -> CorePositions.run(environment))).isZero();
        java.io.OutputStream full = new java.io.OutputStream() {
            @Override
            public void write(int b) throws java.io.IOException {
                throw new java.io.IOException("full");
            }
        };
        assertThat(CommandStreams.run(full, System.err, () -> CorePositions.run(environment))).isEqualTo(1);
        String stored = DATABASE.superuser("SELECT string_agg(sequence || ' ' || encode(hash, 'hex'), E'\\n' ORDER BY sequence) FROM approval.core_checkpoint");
        assertThat(written.toString()).isEqualTo("identivyr-core-positions/1\n" + stored + "\nend " + stored.lines().count() + "\n");
        assertThat(DATABASE.superuser("SELECT count(*) FROM approval.ledger_event")).as("it reads only").isEqualTo(before);
        assertThat(command("core-positions", () -> CorePositions.run(Map.of("IDENTIVYR_APPROVAL_SECRETS_DIR", secrets.resolve("none").toString())))).isEqualTo(2);
        assertThat(command("core-positions", () -> CorePositions.run(Map.of("IDENTIVYR_APPROVAL_DB_URL", "jdbc:postgresql://127.0.0.1:1/approval",
                "IDENTIVYR_APPROVAL_SECRETS_DIR", secrets.toString())))).isEqualTo(2);
    }

    @Test
    void theMigrateCommandNeedsItsOwnCredential(@TempDir Path secrets) throws Exception {
        Path file = secrets.resolve(AuthorityDatabaseMigration.PASSWORD_FILE);
        Map<String, String> environment = Map.of("IDENTIVYR_APPROVAL_DB_URL", DATABASE.url(), "IDENTIVYR_APPROVAL_MIGRATION_SECRETS_DIR",
                secrets.toString());
        assertThat(command("migrate", () -> AuthorityDatabaseMigration.run(environment))).isEqualTo(2);
        Files.writeString(file, DATABASE.migratorPassword());
        assertThat(command("migrate", () -> AuthorityDatabaseMigration.run(environment))).as("no certificate").isEqualTo(1);
        Files.copy(AuthorityTestDatabase.CERTIFICATE.file(), secrets.resolve("database_certificate.pem"));
        assertThat(command("migrate", () -> AuthorityDatabaseMigration.run(environment))).isZero();
        Files.writeString(file, DATABASE.appPassword());
        assertThat(command("migrate", () -> AuthorityDatabaseMigration.run(environment))).isEqualTo(1);
    }

    /** The status, after the event was held to its rules. */
    private static int command(String name, IntSupplier command) {
        CommandOutput output = CommandOutput.capture(command);
        assertThat(output.event()).containsEntry("event.action", name).containsEntry("service.name", "identivyr-approval-authority");
        assertThat(output.line()).doesNotContain(DATABASE.appPassword(), DATABASE.migratorPassword(), "someone", "jdbc:", "127.0.0.1");
        if (output.status() == 0) {
            assertThat(output.counts()).containsKey(name.equals("migrate") ? "migrations" : "events");
        } else if (name.equals("migrate") || output.status() == 2) {
            assertThat(output.get("event.reason")).isIn("credential-missing", "database-unavailable", "migration-failed");
        }
        return output.status();
    }

    /** The whole program, which would otherwise start. */
    @Test
    @DisplayName("A database of a later version stops the program at the start")
    void laterSchemaIsRefusedAtTheStart(@TempDir Path directory) throws Exception {
        Path key = Authority.keyFile(directory);
        DATABASE.superuser("INSERT INTO approval.flyway_schema_history SELECT 1000, '99', description, type, script, checksum, installed_by, installed_on, "
                + "execution_time, success FROM approval.flyway_schema_history WHERE version = '1'");
        try {
            assertThatThrownBy(() -> new SpringApplicationBuilder(ApprovalAuthorityApplication.class).run("--spring.datasource.url=" + DATABASE.url(),
                    "--approval_app_db_password=" + DATABASE.appPassword(), "--spring.datasource.hikari.data-source-properties.sslrootcert=" + AuthorityTestDatabase.CERTIFICATE.file(),
                    "--server.port=0", "--identivyr.authority.signing-key-id=" + Authority.KEY_ID, "--identivyr.authority.signing-key-file=" + key,
                    "--approval_oidc_client_secret=not-used").close())
                    .hasRootCauseInstanceOf(FlywayValidateException.class).rootCause().hasMessageContaining("99");
        } finally {
            DATABASE.superuser("DELETE FROM approval.flyway_schema_history WHERE version = '99'");
        }
    }

    private void approve() throws SQLException {
        run(decision("CONFIRMED", REQUESTER));
        run("UPDATE operation SET state = 'PENDING_APPROVAL'");
        run(decision("APPROVED", APPROVER));
        run("UPDATE operation SET state = 'APPROVED', approval_expires_at = now() + interval '1 hour'");
    }

    private String insert(String state, String digest) {
        return "INSERT INTO operation (operation_id, document, digest, requester, executor, expires_at, max_attempts, impact, submitted_at, state) "
                + "VALUES (" + (state.equals("AWAITING_REQUESTER") && digest.equals(operation.digest()) ? id : "gen_random_uuid()") + ", decode('"
                + HexFormat.of().formatHex(operation.canonicalBytes()) + "', 'hex'), '" + digest + "', '" + REQUESTER + "', 'e', now() + interval '2 hours', 2, '', now(), '"
                + state + "')";
    }

    private String decision(String kind, String actor) {
        return "INSERT INTO decision (operation_id, kind, actor_id, actor_name, auth_time, digest, core_sequence, core_hash, decided_at) VALUES ("
                + id + ", '" + kind + "', '" + actor + "', 'name', now(), '" + operation.digest() + "', 5, " + HASH + ", now())";
    }

    private String attempt(int number, int seconds) {
        return "INSERT INTO attempt (operation_id, number, grant_id, issued_at, expires_at) VALUES (" + id + ", " + number
                + ", gen_random_uuid(), now(), now() + interval '" + seconds + " seconds')";
    }

    private void run(String sql) throws SQLException {
        try (var statement = connection.createStatement()) {
            statement.execute(sql);
        }
    }

    private void refused(String state, String sql) {
        SQLException e = catchThrowableOfType(SQLException.class, () -> run(sql));
        assertThat((Throwable) e).as(sql).isNotNull();
        assertThat(e.getSQLState()).as(sql + ": " + e.getMessage()).isEqualTo(state);
    }
}
