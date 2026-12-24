package io.identivyr.app.executor.ledger;

import io.identivyr.approval.ExecutionGrant;
import io.identivyr.approval.RoleBindingDeletion;
import io.identivyr.platform.security.DatabaseChannel;
import io.identivyr.remediation.ExecutionLedger;
import io.identivyr.remediation.ExecutionState;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.time.Clock;
import java.time.Instant;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.Properties;
import java.util.UUID;

/**
 * The ledger in the executor's own PostgreSQL database (ADR-053).
 *
 * <p>One connection for the executor's whole life. It holds a session advisory lock, so a second executor is
 * refused; and because every write uses the same connection, an executor that has lost the lock cannot write
 * either, and so cannot start a deletion. It is never reopened: if it fails, the executor stops.
 */
public final class JdbcExecutionLedger implements ExecutionLedger, AutoCloseable {

    /** "IDVEXEC1". */
    private static final long LOCK = 0x4944564558454331L;
    private static final String LATEST = """
            SELECT o.document, a.grant_id, a.ordinal, a.state, a.changed_at
            FROM attempt a JOIN operation o USING (operation_id)
            WHERE a.ordinal = (SELECT max(l.ordinal) FROM attempt l WHERE l.operation_id = a.operation_id)""";

    private final Connection connection;
    private final Clock clock;

    private JdbcExecutionLedger(Connection connection, Clock clock) {
        this.connection = connection;
        this.clock = clock;
    }

    /** Connects as the runtime role, checks the schema and takes the lock. */
    public static JdbcExecutionLedger open(String url, String password, Path certificate, Clock clock) {
        ExecutorDatabase.requireCurrentSchema(url, password, certificate);
        Connection connection = null;
        try {
            connection = connect(url, password, certificate);
            try (Statement s = connection.createStatement()) {
                // A commit returns only after it is on disk: the whole protocol rests on it.
                s.execute("SET synchronous_commit = on");
                try (ResultSet r = s.executeQuery("SELECT pg_try_advisory_lock(" + LOCK + ")")) {
                    if (!r.next() || !r.getBoolean(1)) {
                        throw new LedgerUnavailableException("another executor is active");
                    }
                }
            }
            return new JdbcExecutionLedger(connection, clock);
        } catch (SQLException | LedgerUnavailableException e) {
            close(connection);
            throw e instanceof LedgerUnavailableException l ? l : unavailable((SQLException) e);
        }
    }

    static Connection connect(String url, String password, Path certificate) throws SQLException {
        Properties properties = new Properties();
        properties.setProperty("user", ExecutorDatabase.RUNTIME_ROLE);
        properties.setProperty("password", password);
        properties.setProperty("connectTimeout", "10");
        properties.setProperty("socketTimeout", "20");
        return DriverManager.getConnection(DatabaseChannel.url(url, certificate), properties);
    }

    @Override
    public Optional<Entry> find(UUID operationId) {
        return query(LATEST + " AND a.operation_id = ?", operationId).stream().findFirst();
    }

    @Override
    public boolean used(UUID grantId) {
        try (PreparedStatement s = connection.prepareStatement("SELECT 1 FROM attempt WHERE grant_id = ?")) {
            s.setObject(1, grantId);
            try (ResultSet r = s.executeQuery()) {
                return r.next();
            }
        } catch (SQLException e) {
            throw unavailable(e);
        }
    }

    @Override
    public Entry claim(ExecutionGrant grant, RoleBindingDeletion operation) {
        return claim(grant, operation, false);
    }

    @Override
    public Entry refuse(ExecutionGrant grant, RoleBindingDeletion operation) {
        return claim(grant, operation, true);
    }

    private Entry claim(ExecutionGrant grant, RoleBindingDeletion operation, boolean refuse) {
        if (!grant.operationId().equals(operation.operationId()) || !grant.operationDigest().equals(operation.digest())) {
            throw new IllegalStateException("the grant is not for this operation");
        }
        OffsetDateTime now = now();
        try {
            connection.setAutoCommit(false);
            try {
                update("INSERT INTO operation (operation_id, digest, document, first_claimed_at) VALUES (?, ?, ?, ?)"
                        + " ON CONFLICT (operation_id) DO NOTHING", operation.operationId(), operation.digest(),
                        new String(operation.canonicalBytes(), StandardCharsets.US_ASCII), now);
                int inserted = update("INSERT INTO attempt (grant_id, operation_id, ordinal, state, changed_at)"
                        + " SELECT ?, o.operation_id, 1 + (SELECT count(*) FROM attempt a WHERE a.operation_id = o.operation_id),"
                        + " 'CLAIMED', ? FROM operation o WHERE o.operation_id = ? AND o.digest = ?",
                        grant.grantId(), now, operation.operationId(), operation.digest());
                if (inserted != 1) {
                    throw new IllegalStateException("the operation is known with another digest");
                }
                if (refuse) {
                    update("UPDATE attempt SET state = 'REFUSED' WHERE grant_id = ?", grant.grantId());
                }
                connection.commit();
            } catch (SQLException | RuntimeException e) {
                connection.rollback();
                throw e;
            } finally {
                connection.setAutoCommit(true);
            }
        } catch (SQLException e) {
            throw classify(e);
        }
        return find(operation.operationId()).orElseThrow();
    }

    @Override
    public Entry move(UUID operationId, UUID grantId, ExecutionState from, ExecutionState to) {
        if (!from.mayBecome(to)) {
            throw new IllegalStateException(from + " may not become " + to);
        }
        try {
            if (update("UPDATE attempt SET state = ?, changed_at = ? WHERE grant_id = ? AND operation_id = ? AND state = ?",
                    to.name(), now(), grantId, operationId, from.name()) != 1) {
                throw new IllegalStateException("the attempt is not " + from);
            }
        } catch (SQLException e) {
            throw classify(e);
        }
        return find(operationId).orElseThrow();
    }

    @Override
    public List<Entry> unsettled() {
        return query(LATEST + " AND a.state IN ('CLAIMED', 'APPLYING', 'UNKNOWN') ORDER BY a.changed_at, a.grant_id");
    }

    @Override
    public List<Entry> unreported() {
        return query(LATEST + " AND a.state NOT IN ('CLAIMED', 'APPLYING', 'ABANDONED') AND a.acknowledged IS DISTINCT FROM a.state"
                + " ORDER BY a.changed_at, a.grant_id");
    }

    @Override
    public void acknowledged(UUID grantId, ExecutionState state) {
        try {
            update("UPDATE attempt SET acknowledged = state WHERE grant_id = ? AND state = ?", grantId, state.name());
        } catch (SQLException e) {
            throw classify(e);
        }
    }

    /** Releases the lock. */
    @Override
    public void close() {
        close(connection);
    }

    private static void close(Connection connection) {
        try {
            if (connection != null) {
                connection.close();
            }
        } catch (SQLException e) {
            // The server releases the lock when it notices that the session is gone.
        }
    }

    private List<Entry> query(String sql, Object... values) {
        try (PreparedStatement s = connection.prepareStatement(sql)) {
            for (int i = 0; i < values.length; i++) {
                s.setObject(i + 1, values[i]);
            }
            List<Entry> entries = new ArrayList<>();
            try (ResultSet r = s.executeQuery()) {
                while (r.next()) {
                    entries.add(new Entry(RoleBindingDeletion.parse(r.getString(1).getBytes(StandardCharsets.UTF_8)),
                            r.getObject(2, UUID.class), r.getInt(3), ExecutionState.valueOf(r.getString(4)),
                            r.getObject(5, OffsetDateTime.class).toInstant()));
                }
            }
            return entries;
        } catch (SQLException e) {
            throw unavailable(e);
        } catch (IllegalArgumentException e) {
            throw new LedgerUnavailableException("the ledger holds a record that cannot be read");
        }
    }

    private int update(String sql, Object... values) throws SQLException {
        try (PreparedStatement s = connection.prepareStatement(sql)) {
            for (int i = 0; i < values.length; i++) {
                s.setObject(i + 1, values[i]);
            }
            return s.executeUpdate();
        }
    }

    private OffsetDateTime now() {
        Instant now = clock.instant().truncatedTo(ChronoUnit.MICROS);
        return OffsetDateTime.ofInstant(now, ZoneOffset.UTC);
    }

    /** A refusal by a constraint is an answer; anything else leaves unknown what was written. */
    private static RuntimeException classify(SQLException e) {
        return e.getSQLState() != null && e.getSQLState().startsWith("23")
                ? new IllegalStateException("the ledger does not allow this step") : unavailable(e);
    }

    private static LedgerUnavailableException unavailable(SQLException e) {
        return new LedgerUnavailableException("the ledger is not available (SQL state " + e.getSQLState() + ")");
    }
}
