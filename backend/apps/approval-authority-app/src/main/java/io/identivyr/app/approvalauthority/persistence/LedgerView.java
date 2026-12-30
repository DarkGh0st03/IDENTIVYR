package io.identivyr.app.approvalauthority.persistence;

import io.identivyr.evidence.Checkpoint;
import io.identivyr.evidence.IntegrityReport;
import io.identivyr.evidence.LedgerEvent;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.Semaphore;
import javax.sql.DataSource;
import org.springframework.dao.DataAccessResourceFailureException;

/**
 * The authority's ledger as its pages show it (UIR-013), read-only. What a person may not see is taken away here, so that the
 * page never has it.
 */
public final class LedgerView {

    /** Records of a page, those that are withheld included. */
    public static final int PAGE = 50;
    /** What the pages of the operations show to both roles. A type that is not here is withheld, also one of tomorrow. */
    private static final Set<String> OF_THE_OPERATIONS = Set.of("approval.operation.submitted", "approval.operation.confirmed",
            "approval.operation.approved", "approval.operation.rejected", "approval.operation.withdrawn", "approval.operation.revoked",
            "approval.grant.issued", "approval.attempt.reported");
    /** Both roles see that grants are halted. Who did it is not on the pages. */
    private static final Set<String> OF_THE_HALT = Set.of("approval.halt.set", "approval.halt.lifted");

    private final DataSource dataSource;
    private final Semaphore verification = new Semaphore(1);

    public LedgerView(DataSource dataSource) {
        this.dataSource = dataSource;
    }

    /**
     * One record.
     *
     * @param actor who, by identifier, unless this person may not know it
     * @param operation the operation it is about, if any
     * @param recorded what else the record holds, only for a person who approves
     */
    public record Entry(long sequence, Instant occurredAt, String eventType, String outcome, Optional<String> actor,
            Optional<String> operation, Optional<Recorded> recorded) {
    }

    /** The content as canonical JSON, and the hash of the record. */
    public record Recorded(String content, String hash) {
    }

    /**
     * @param entries newest first
     * @param first the lowest number that was read, 0 when there was none
     * @param last the highest
     * @param end the newest record of the ledger when this was read
     * @param withheld how many of the records that were read are not in {@code entries}
     * @param missing whether numbers are missing between them
     */
    public record Records(List<Entry> entries, long first, long last, long end, int withheld, boolean missing) {
    }

    /** What is stored cannot be shown as it is. Only the verification says why. */
    public static final class UnreadableException extends RuntimeException {
        UnreadableException() {
            super("the authority's ledger cannot be read; verify it", null, false, false);
        }
    }

    /** Another verification is running. */
    public static final class BusyException extends RuntimeException {
        BusyException() {
            super("the authority's ledger is being verified", null, false, false);
        }
    }

    /** The {@value #PAGE} records before {@code before}. {@code approver} says whether this person approves. */
    public Records before(long before, boolean approver) {
        try (Connection connection = dataSource.getConnection()) {
            snapshot(connection);
            long end = end(connection);
            List<LedgerEvent> events = new ArrayList<>();
            try (PreparedStatement s = connection.prepareStatement(
                    "SELECT " + AuthorityLedger.COLUMNS + " FROM ledger_event WHERE sequence < ? ORDER BY sequence DESC LIMIT " + PAGE)) {
                s.setLong(1, before);
                try (ResultSet row = s.executeQuery()) {
                    while (row.next()) {
                        events.add(decoded(row));
                    }
                }
            }
            connection.rollback();
            List<Entry> entries = events.stream().map(e -> entry(e, approver)).flatMap(Optional::stream).toList();
            long first = events.isEmpty() ? 0 : events.getLast().sequence();
            long last = events.isEmpty() ? 0 : events.getFirst().sequence();
            long newest = Math.min(end, before - 1);
            boolean missing = last != newest || events.size() != Math.min(PAGE, newest) || !events.isEmpty() && last - first + 1 != events.size();
            return new Records(entries, first, last, end, events.size() - entries.size(), missing);
        } catch (SQLException e) {
            throw unavailable(e);
        }
    }

    /** Verifies the whole chain. It takes one of the few connections, so there is one at a time. */
    public IntegrityReport verify(Checkpoint checkpoint) {
        if (!verification.tryAcquire()) {
            throw new BusyException();
        }
        try (Connection connection = dataSource.getConnection()) {
            return LedgerVerification.verify(connection, checkpoint);
        } catch (SQLException e) {
            throw unavailable(e);
        } finally {
            verification.release();
        }
    }

    private static Optional<Entry> entry(LedgerEvent e, boolean approver) {
        boolean halt = OF_THE_HALT.contains(e.eventType());
        if (!approver && !halt && !OF_THE_OPERATIONS.contains(e.eventType())) {
            return Optional.empty();
        }
        return Optional.of(new Entry(e.sequence(), e.occurredAt(), e.eventType(), e.outcome().name(),
                approver || !halt ? Optional.of(e.actor().id()) : Optional.empty(),
                Optional.ofNullable(e.target()).filter(t -> t.type().equals("operation")).map(t -> t.id()),
                approver ? Optional.of(new Recorded(e.payloadJson(), e.hash().hex())) : Optional.empty()));
    }

    /** The number of the newest record: that of the recorded end, or a deleted end would look like nothing recorded. */
    private static long end(Connection connection) throws SQLException {
        try (PreparedStatement s = connection.prepareStatement("SELECT coalesce(max(sequence), 0), "
                + "(SELECT last_sequence FROM ledger_head WHERE id = 1) FROM ledger_event"); ResultSet row = s.executeQuery()) {
            row.next();
            long end = row.getLong(1);
            if (row.getLong(2) != end || row.wasNull()) {
                throw new UnreadableException();
            }
            return end;
        }
    }

    private static LedgerEvent decoded(ResultSet row) throws SQLException {
        try {
            return AuthorityLedger.decode(row);
        } catch (RuntimeException e) {
            throw new UnreadableException(); // the cause can quote what is stored
        }
    }

    /** One picture for everything that is read. The pool restores the connection's settings. */
    private static void snapshot(Connection connection) throws SQLException {
        connection.setReadOnly(true);
        connection.setTransactionIsolation(Connection.TRANSACTION_REPEATABLE_READ);
        connection.setAutoCommit(false);
    }

    private static DataAccessResourceFailureException unavailable(SQLException e) {
        return new DataAccessResourceFailureException("the authority's database refused or failed (SQL state " + e.getSQLState() + ")", e);
    }
}
