package io.identivyr.app.executor;

import static io.identivyr.app.executor.ExecutorHarness.operation;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatIllegalStateException;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.identivyr.app.executor.ledger.JdbcExecutionLedger;
import io.identivyr.app.executor.ledger.LedgerUnavailableException;
import io.identivyr.approval.ExecutionGrant;
import io.identivyr.approval.RoleBindingDeletion;
import io.identivyr.remediation.ExecutionLedger.Entry;
import io.identivyr.remediation.ExecutionState;
import java.sql.Connection;
import java.sql.SQLException;
import java.time.Clock;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.UUID;
import java.util.concurrent.CompletableFuture;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/** The ledger's own guarantees, through its adapter and, as a compromised executor would, directly in SQL. */
class ExecutionLedgerIT {

    private final ExecutorTestDatabase database = ExecutorTestDatabase.shared();
    private final RoleBindingDeletion operation = operation();
    private JdbcExecutionLedger ledger;

    @BeforeEach
    void open() {
        database.clear();
        ledger = JdbcExecutionLedger.open(database.url(), database.password, ExecutorTestDatabase.CERTIFICATE.file(), Clock.systemUTC());
    }

    @AfterEach
    void close() {
        ledger.close();
    }

    private static ExecutionGrant grant(RoleBindingDeletion operation) {
        Instant now = Instant.now().truncatedTo(ChronoUnit.SECONDS);
        return new ExecutionGrant(UUID.randomUUID(), FakeAuthority.IDENTITY, operation.executor(), operation.operationId(),
                operation.digest(), operation.requester(), "person-2", 1, now, now.plusSeconds(60));
    }

    @Test
    @DisplayName("ST07: a grant is used once, and a new one only after the last attempt is known to have changed nothing")
    void claims() {
        ExecutionGrant first = grant(operation);
        Entry claimed = ledger.claim(first, operation);
        assertThat(claimed).isEqualTo(new Entry(operation, first.grantId(), 1, ExecutionState.CLAIMED, claimed.changedAt()));
        assertThat(ledger.used(first.grantId())).isTrue();
        assertThat(ledger.used(UUID.randomUUID())).isFalse();
        assertThatIllegalStateException().isThrownBy(() -> ledger.claim(first, operation));
        assertThatIllegalStateException().isThrownBy(() -> ledger.claim(grant(operation), operation));
        assertThatIllegalStateException().isThrownBy(() -> ledger.refuse(grant(operation), operation));
        ledger.move(operation.operationId(), first.grantId(), ExecutionState.CLAIMED, ExecutionState.NOT_APPLIED);
        assertThatIllegalStateException().isThrownBy(() -> ledger.claim(first, operation));
        assertThat(ledger.claim(grant(operation), operation).attempts()).isEqualTo(2);
        // The earlier attempt is closed for good.
        assertThatIllegalStateException().isThrownBy(() -> ledger.move(operation.operationId(), first.grantId(),
                ExecutionState.NOT_APPLIED, ExecutionState.ABANDONED));
    }

    @Test
    @DisplayName("SR-020: the operation keeps the document of its first claim, and a grant claims only its own operation")
    void digest() {
        ExecutionGrant first = grant(operation);
        ledger.claim(first, operation);
        ledger.move(operation.operationId(), first.grantId(), ExecutionState.CLAIMED, ExecutionState.NOT_APPLIED);
        RoleBindingDeletion altered = new RoleBindingDeletion(operation.operationId(), operation.requester(), operation.executor(),
                operation.finding(), operation.source(), operation.clusterUid(), operation.namespace(), "another", operation.uid(),
                operation.roleKind(), operation.roleName(), operation.serviceAccountNamespace(), operation.serviceAccountName(),
                operation.createdAt(), operation.expiresAt());
        assertThatIllegalStateException().isThrownBy(() -> ledger.claim(grant(altered), altered));
        assertThatIllegalStateException().isThrownBy(() -> ledger.claim(grant(operation), altered));
        RoleBindingDeletion other = operation();
        assertThatIllegalStateException().isThrownBy(() -> ledger.claim(grant(operation), other));
        assertThat(ledger.find(operation.operationId()).orElseThrow().operation()).isEqualTo(operation);
        assertThat(ledger.find(other.operationId())).isEmpty();
    }

    @Test
    @DisplayName("The database allows exactly the steps of ExecutionState")
    void steps() throws SQLException {
        try (Connection sql = database.connect("identivyr_executor", database.password)) {
            for (ExecutionState from : ExecutionState.values()) {
                for (ExecutionState to : ExecutionState.values()) {
                    if (from == to) {
                        continue;
                    }
                    RoleBindingDeletion next = operation();
                    ledger.claim(grant(next), next);
                    // Put the attempt in the state to test without passing through the rules.
                    database.superuser("SET session_replication_role = replica; UPDATE executor.attempt SET state = '" + from
                            + "' WHERE operation_id = '" + next.operationId() + "'");
                    String step = "UPDATE attempt SET state = '" + to + "' WHERE operation_id = '" + next.operationId() + "'";
                    // A new attempt is a new row, never a step back of the old one.
                    if (from.mayBecome(to) && to != ExecutionState.CLAIMED) {
                        execute(sql, step);
                    } else {
                        assertThatThrownBy(() -> execute(sql, step)).as("%s -> %s", from, to).isInstanceOf(SQLException.class)
                                .extracting(e -> ((SQLException) e).getSQLState()).isEqualTo("23514");
                    }
                }
            }
        }
    }

    @Test
    @DisplayName("ST07: the database itself allows a new attempt only after NOT_APPLIED")
    void nextAttempt() throws SQLException {
        try (Connection sql = database.connect("identivyr_executor", database.password)) {
            for (ExecutionState last : ExecutionState.values()) {
                RoleBindingDeletion next = operation();
                ledger.claim(grant(next), next);
                database.superuser("SET session_replication_role = replica; UPDATE executor.attempt SET state = '" + last
                        + "' WHERE operation_id = '" + next.operationId() + "'");
                String attempt = "INSERT INTO attempt (grant_id, operation_id, ordinal, state, changed_at) VALUES ('" + UUID.randomUUID()
                        + "', '" + next.operationId() + "', 2, 'CLAIMED', now())";
                if (last == ExecutionState.NOT_APPLIED) {
                    execute(sql, attempt);
                } else {
                    assertThatThrownBy(() -> execute(sql, attempt)).as("after %s", last).isInstanceOf(SQLException.class)
                            .extracting(e -> ((SQLException) e).getSQLState()).isEqualTo("23514");
                }
            }
        }
    }

    @Test
    @DisplayName("SR-021: with the executor's own credential the past cannot be erased or rewritten")
    void privileges() throws SQLException {
        ledger.claim(grant(operation), operation);
        try (Connection sql = database.connect("identivyr_executor", database.password)) {
            for (String statement : new String[] {"DELETE FROM attempt", "DELETE FROM operation", "DELETE FROM attempt_history",
                "TRUNCATE attempt CASCADE", "UPDATE operation SET digest = digest", "UPDATE attempt SET ordinal = 2",
                "UPDATE attempt SET grant_id = gen_random_uuid()", "UPDATE attempt_history SET state = 'APPLIED'",
                "INSERT INTO attempt_history (grant_id, state, changed_at) SELECT grant_id, 'APPLIED', now() FROM attempt",
                "INSERT INTO attempt_step VALUES ('CLAIMED', 'APPLIED')", "DROP TRIGGER attempt_change ON attempt",
                "ALTER TABLE attempt DISABLE TRIGGER ALL", "SET ROLE executor_owner", "CREATE TABLE executor.x (a int)"}) {
                assertThatThrownBy(() -> execute(sql, statement)).as(statement).isInstanceOf(SQLException.class)
                        .extracting(e -> ((SQLException) e).getSQLState()).isEqualTo("42501");
            }
            for (String statement : new String[] {"UPDATE attempt SET acknowledged = 'APPLIED'",
                "UPDATE attempt SET changed_at = now() + interval '1 hour', acknowledged = state",
                "UPDATE attempt SET state = 'APPLYING', acknowledged = 'APPLYING'",
                "INSERT INTO attempt (grant_id, operation_id, ordinal, state, changed_at) SELECT gen_random_uuid(), operation_id, 2, 'CLAIMED', now() FROM operation",
                "INSERT INTO operation VALUES (gen_random_uuid(), repeat('0', 64), '{}', now())"}) {
                assertThatThrownBy(() -> execute(sql, statement)).as(statement).isInstanceOf(SQLException.class)
                        .extracting(e -> ((SQLException) e).getSQLState()).isEqualTo("23514");
            }
        }
        assertThat(database.history(operation.operationId())).containsExactly("CLAIMED");
    }

    @Test
    @DisplayName("Gate 5: without the executor's lock, two claims of one operation still cannot both succeed")
    void concurrentClaims() throws Exception {
        ledger.claim(grant(operation), operation);
        ledger.move(operation.operationId(), ledger.find(operation.operationId()).orElseThrow().grantId(),
                ExecutionState.CLAIMED, ExecutionState.NOT_APPLIED);
        String claim = "INSERT INTO attempt (grant_id, operation_id, ordinal, state, changed_at)"
                + " SELECT gen_random_uuid(), operation_id, 2, 'CLAIMED', now() FROM operation";
        try (Connection a = database.connect("identivyr_executor", database.password);
                Connection b = database.connect("identivyr_executor", database.password)) {
            a.setAutoCommit(false);
            execute(a, claim);
            var second = CompletableFuture.supplyAsync(() -> {
                try {
                    execute(b, claim);
                    return "stored";
                } catch (SQLException e) {
                    return e.getSQLState();
                }
            });
            Thread.sleep(300);
            assertThat(second).isNotDone();
            a.commit();
            assertThat(second.get()).startsWith("23");
        }
    }

    @Test
    @DisplayName("One executor at a time; the lock ends with its session, and a lost session is never replaced")
    void lock() {
        assertThatThrownBy(() -> JdbcExecutionLedger.open(database.url(), database.password, ExecutorTestDatabase.CERTIFICATE.file(), Clock.systemUTC()))
                .isInstanceOf(LedgerUnavailableException.class).hasMessage("another executor is active");
        database.superuser("SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE usename = 'identivyr_executor'");
        try (var next = JdbcExecutionLedger.open(database.url(), database.password, ExecutorTestDatabase.CERTIFICATE.file(), Clock.systemUTC())) {
            assertThatThrownBy(() -> ledger.claim(grant(operation), operation)).isInstanceOf(LedgerUnavailableException.class);
            assertThat(next.unsettled()).isEmpty();
        }
    }

    @Test
    @DisplayName("The database refuses a connection without TLS")
    void withoutTls() {
        assertThatThrownBy(() -> java.sql.DriverManager.getConnection(database.url() + "?sslmode=disable", "identivyr_executor",
                database.password).close()).isInstanceOfSatisfying(SQLException.class, e -> assertThat(e.getSQLState()).isEqualTo("28000"));
    }

    @Test
    @DisplayName("A step and an acknowledgement count only for the state they were made for")
    void staleState() {
        ExecutionGrant grant = grant(operation);
        ledger.claim(grant, operation);
        ledger.move(operation.operationId(), grant.grantId(), ExecutionState.CLAIMED, ExecutionState.UNKNOWN);
        // UNKNOWN may become NOT_APPLIED too, but not for a caller that still believes CLAIMED.
        assertThatIllegalStateException().isThrownBy(() -> ledger.move(operation.operationId(), grant.grantId(),
                ExecutionState.CLAIMED, ExecutionState.NOT_APPLIED));
        ledger.move(operation.operationId(), grant.grantId(), ExecutionState.UNKNOWN, ExecutionState.NOT_APPLIED);
        ledger.acknowledged(grant.grantId(), ExecutionState.UNKNOWN);
        assertThat(ledger.unreported()).hasSize(1);
        ledger.acknowledged(grant.grantId(), ExecutionState.NOT_APPLIED);
        assertThat(ledger.unreported()).isEmpty();
    }

    @Test
    @DisplayName("Every step waits for the disk, even if the database's default is not to")
    void durable() {
        ledger.close();
        database.superuser("ALTER ROLE identivyr_executor SET synchronous_commit = off;"
                + " CREATE FUNCTION executor.test_durable() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN"
                + " IF current_setting('synchronous_commit') <> 'on' THEN RAISE EXCEPTION 'not durable'; END IF; RETURN NULL; END $$;"
                + " CREATE TRIGGER test_durable AFTER INSERT ON executor.attempt EXECUTE FUNCTION executor.test_durable()");
        try (var next = JdbcExecutionLedger.open(database.url(), database.password, ExecutorTestDatabase.CERTIFICATE.file(), Clock.systemUTC())) {
            assertThat(next.claim(grant(operation), operation).state()).isEqualTo(ExecutionState.CLAIMED);
        } finally {
            database.superuser("DROP TRIGGER test_durable ON executor.attempt; DROP FUNCTION executor.test_durable();"
                    + " ALTER ROLE identivyr_executor RESET synchronous_commit");
        }
    }

    @Test
    @DisplayName("A schema that is not the one the executor was built for stops it")
    void schema() {
        database.superuser("UPDATE executor.flyway_schema_history SET checksum = checksum + 1");
        try {
            assertThatThrownBy(() -> JdbcExecutionLedger.open(database.url(), database.password, ExecutorTestDatabase.CERTIFICATE.file(), Clock.systemUTC()))
                    .isInstanceOf(LedgerUnavailableException.class).hasMessageContaining("expected version");
        } finally {
            database.superuser("UPDATE executor.flyway_schema_history SET checksum = checksum - 1");
        }
    }

    @Test
    @DisplayName("A database of a later version stops the executor")
    void laterSchema() {
        database.superuser("INSERT INTO executor.flyway_schema_history SELECT 1000, '99', description, type, script, checksum, installed_by, installed_on, "
                + "execution_time, success FROM executor.flyway_schema_history WHERE version = '1'");
        try {
            assertThatThrownBy(() -> JdbcExecutionLedger.open(database.url(), database.password, ExecutorTestDatabase.CERTIFICATE.file(), Clock.systemUTC()))
                    .isInstanceOf(LedgerUnavailableException.class).hasMessageContaining("expected version");
        } finally {
            database.superuser("DELETE FROM executor.flyway_schema_history WHERE version = '99'");
        }
    }

    private static void execute(Connection connection, String sql) throws SQLException {
        try (var s = connection.createStatement()) {
            s.execute(sql);
        }
    }
}
