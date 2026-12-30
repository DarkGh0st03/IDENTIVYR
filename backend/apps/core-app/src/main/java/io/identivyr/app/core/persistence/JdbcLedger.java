package io.identivyr.app.core.persistence;

import io.identivyr.evidence.Actor;
import io.identivyr.evidence.ActorType;
import io.identivyr.evidence.LedgerAppender;
import io.identivyr.evidence.LedgerEvent;
import io.identivyr.evidence.LedgerEventDraft;
import io.identivyr.evidence.LedgerHash;
import io.identivyr.evidence.LedgerHead;
import io.identivyr.evidence.LedgerReader;
import io.identivyr.evidence.LedgerRecordConsumer;
import io.identivyr.evidence.LedgerSearch;
import io.identivyr.evidence.LedgerStretch;
import io.identivyr.evidence.LedgerUnavailableException;
import io.identivyr.evidence.Outcome;
import io.identivyr.evidence.Provenance;
import io.identivyr.evidence.RecordClass;
import io.identivyr.evidence.Target;
import java.sql.Array;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.UUID;
import javax.sql.DataSource;

/**
 * PostgreSQL adapter of the ledger ports (ADR-035). Plain JDBC: every statement is visible here.
 *
 * <p>Append: one transaction takes a transaction-scoped advisory lock (serializing appenders of
 * this and any other core instance), reads the head, computes the event's hash, and inserts it, one
 * event per statement. The database's BEFORE INSERT trigger checks the sequence and the link again;
 * its AFTER INSERT trigger advances the head, only for a stored row, in the same transaction.
 * Either the event and the new head are both committed, or neither is. The database does not
 * check the hash itself; the verifier does. Any
 * failure is reported as {@link LedgerUnavailableException}; nothing is retried here, so the
 * caller can fail closed.
 *
 * <p>Reading decodes each stored row completely or not at all (review correction R02): a field
 * that cannot be decoded, or a target with only one of its two fields, makes the row malformed.
 * {@link #scan} reports such a row to the verifier, which fails the integrity report;
 * {@link #readAfter} and {@link #search} refuse to return a page containing it ({@link LedgerUnavailableException},
 * naming only the sequence), so that the read API never shows a partially decoded event.
 */
public final class JdbcLedger implements LedgerAppender, LedgerReader {

    /** Advisory lock key of ledger appends: "IDVLEDGR" in ASCII. */
    static final long APPEND_LOCK = 0x4944564C45444752L;
    static final int SCAN_BATCH = 500;

    private static final String COLUMNS = "sequence, event_id, record_class, event_type, schema_version, occurred_at, "
            + "actor_type, actor_id, correlation_id, source_component, source_channel, target_type, target_id, "
            + "outcome, payload, related_event_ids, hash_version, prev_hash, hash";

    private final DataSource dataSource;

    public JdbcLedger(DataSource dataSource) {
        this.dataSource = dataSource;
    }

    @Override
    public LedgerEvent append(LedgerEventDraft draft) {
        try (Connection connection = dataSource.getConnection()) {
            connection.setAutoCommit(false);
            try {
                LedgerEvent event = appendWithin(connection, draft);
                connection.commit();
                return event;
            } catch (SQLException | RuntimeException e) {
                rollback(connection, e);
                throw e;
            }
        } catch (SQLException e) {
            throw unavailable("append", e);
        }
    }

    /**
     * Appends an event inside the caller's open transaction (M1.4a, ADR-041): the event commits or rolls
     * back with whatever else the transaction does, so an operation and the event recording it can never
     * diverge. Takes the same append lock as {@link #append}; the caller commits or rolls back. A caller
     * that also locks other rows must take those first and must not hold this lock while waiting on a
     * lock another appender holds.
     */
    public LedgerEvent appendWithin(Connection connection, LedgerEventDraft draft) throws SQLException {
        try (PreparedStatement lock = connection.prepareStatement("SELECT pg_advisory_xact_lock(?)")) {
            lock.setLong(1, APPEND_LOCK);
            lock.execute();
        }
        LedgerHead head = readHead(connection);
        LedgerEvent event = LedgerEvent.seal(head.lastSequence() + 1, head.lastHash(), draft);
        insert(connection, event);
        return event;
    }

    @Override
    public List<LedgerEvent> readAfter(long afterSequence, int limit, RecordClass recordClass) {
        if (limit < 1) {
            throw new IllegalArgumentException("limit must be at least 1");
        }
        String sql = "SELECT " + COLUMNS + " FROM ledger_event WHERE sequence > ?"
                + (recordClass == null ? "" : " AND record_class = ?") + " ORDER BY sequence LIMIT ?";
        try (Connection connection = dataSource.getConnection();
                PreparedStatement statement = connection.prepareStatement(sql)) {
            int i = 1;
            statement.setLong(i++, afterSequence);
            if (recordClass != null) {
                statement.setString(i++, recordClass.name());
            }
            statement.setInt(i, limit);
            return events(statement);
        } catch (SQLException e) {
            throw unavailable("read", e);
        }
    }

    /** Reads by the primary key, a bounded part at a time: the other columns have no index, and none is needed. */
    @Override
    public LedgerStretch search(long afterSequence, int stretch, int limit, LedgerSearch search) {
        if (afterSequence < 0 || stretch < 1 || limit < 1) {
            throw new IllegalArgumentException("a search starts from 0 or later, and stretch and limit are at least 1");
        }
        StringBuilder sql = new StringBuilder("SELECT " + COLUMNS + " FROM ledger_event WHERE sequence > ? AND sequence <= ?");
        List<Object> values = new ArrayList<>();
        otherThanTarget(sql, values, search);
        filter(sql, values, "target_type = ?", search.targetType());
        filter(sql, values, "target_id = ?", search.targetId());
        if (!search.targets().isEmpty()) {
            sql.append(" AND (").append(String.join(" OR ", Collections.nCopies(search.targets().size(), "target_type = ? AND target_id = ?"))).append(")");
            search.targets().forEach(t -> values.addAll(List.of(t.type(), t.id())));
        }
        sql.append(" ORDER BY sequence LIMIT ?");
        try (Connection connection = dataSource.getConnection()) {
            // One snapshot for the end of the ledger and the events. The pool restores the connection's settings.
            connection.setAutoCommit(false);
            connection.setTransactionIsolation(Connection.TRANSACTION_REPEATABLE_READ);
            connection.setReadOnly(true);
            try (PreparedStatement statement = connection.prepareStatement(sql.toString())) {
                long last = readHead(connection).lastSequence();
                requireEnd(connection, last);
                long end = last - afterSequence <= stretch ? Math.max(last, afterSequence) : afterSequence + stretch;
                int i = 1;
                statement.setLong(i++, afterSequence);
                statement.setLong(i++, end);
                for (Object value : values) {
                    statement.setObject(i++, value);
                }
                statement.setInt(i, limit);
                List<LedgerEvent> events = events(statement);
                connection.commit();
                return new LedgerStretch(events, events.size() == limit ? events.getLast().sequence() : end, last);
            }
        } catch (SQLException e) {
            throw unavailable("search", e);
        }
    }

    private static void otherThanTarget(StringBuilder sql, List<Object> values, LedgerSearch search) {
        filter(sql, values, "record_class = ?", search.recordClass().name());
        filter(sql, values, "event_type = ?", search.eventType());
        filter(sql, values, "outcome = ?", search.outcome() == null ? null : search.outcome().name());
        filter(sql, values, "actor_id = ?", search.actorId());
        filter(sql, values, "correlation_id = ?", search.correlationId());
        filter(sql, values, "occurred_at >= ?", search.from() == null ? null : OffsetDateTime.ofInstant(search.from(), ZoneOffset.UTC));
        filter(sql, values, "occurred_at < ?", search.before() == null ? null : OffsetDateTime.ofInstant(search.before(), ZoneOffset.UTC));
    }

    @Override
    public long countOtherTargets(long afterSequence, long through, LedgerSearch search, String targetType, List<String> prefixes,
            String member) {
        return count(afterSequence, through, search, targetType, null, member, "NOT coalesce(starts_with(target_id, ?), false)", " AND ", prefixes);
    }

    @Override
    public long countWithPayload(long afterSequence, long through, LedgerSearch search, Target target, List<String> members) {
        return count(afterSequence, through, search, target.type(), target.id(), null, "strpos(payload, ?) > 0", " OR ", members);
    }

    /** The ledger only grows, so the count is of the records that the search examined, though it is another transaction. */
    private long count(long afterSequence, long through, LedgerSearch search, String targetType, String targetId, String member,
            String condition, String joined, List<String> each) {
        StringBuilder sql = new StringBuilder("SELECT count(*) FROM ledger_event WHERE sequence > ? AND sequence <= ?");
        List<Object> values = new ArrayList<>(List.of(afterSequence, through));
        otherThanTarget(sql, values, search);
        filter(sql, values, "target_type = ?", targetType);
        filter(sql, values, "target_id = ?", targetId);
        filter(sql, values, "0 < strpos(payload, ?)", member);
        sql.append(" AND (").append(String.join(joined, Collections.nCopies(each.size(), condition))).append(")");
        values.addAll(each);
        try (Connection connection = dataSource.getConnection();
                PreparedStatement statement = connection.prepareStatement(sql.toString())) {
            for (int i = 0; i < values.size(); i++) {
                statement.setObject(i + 1, values.get(i));
            }
            try (ResultSet row = statement.executeQuery()) {
                row.next();
                return row.getLong(1);
            }
        } catch (SQLException e) {
            throw unavailable("search", e);
        }
    }

    /** Without its last events a ledger has nothing to show there, and a search would report that nothing matches. */
    private static void requireEnd(Connection connection, long last) throws SQLException {
        try (PreparedStatement statement = connection.prepareStatement("SELECT coalesce(max(sequence), 0) FROM ledger_event");
                ResultSet row = statement.executeQuery()) {
            row.next();
            if (row.getLong(1) != last) {
                throw new LedgerUnavailableException("ledger search failed: the last event is not the recorded end; run the ledger verification", null);
            }
        }
    }

    private static void filter(StringBuilder sql, List<Object> values, String condition, Object value) {
        if (value != null) {
            sql.append(" AND ").append(condition);
            values.add(value);
        }
    }

    @Override
    public LedgerHead head() {
        try (Connection connection = dataSource.getConnection()) {
            return readHead(connection);
        } catch (SQLException e) {
            throw unavailable("read", e);
        }
    }

    @Override
    public LedgerHead scan(LedgerRecordConsumer consumer) {
        try (Connection connection = dataSource.getConnection()) {
            // One snapshot for the head and every batch: appends that commit meanwhile are not seen.
            connection.setAutoCommit(false);
            connection.setTransactionIsolation(Connection.TRANSACTION_REPEATABLE_READ);
            connection.setReadOnly(true);
            try {
                LedgerHead head = readHead(connection);
                long after = 0;
                try (PreparedStatement statement = connection.prepareStatement(
                        "SELECT " + COLUMNS + " FROM ledger_event WHERE sequence > ? ORDER BY sequence LIMIT " + SCAN_BATCH)) {
                    while (true) {
                        statement.setLong(1, after);
                        int read = 0;
                        try (ResultSet rows = statement.executeQuery()) {
                            while (rows.next()) {
                                long sequence = rows.getLong("sequence");
                                try {
                                    consumer.event(map(rows));
                                } catch (MalformedRecordException e) {
                                    consumer.malformed(sequence, storedHash(rows), e.getMessage());
                                }
                                after = sequence;
                                read++;
                            }
                        }
                        if (read < SCAN_BATCH) {
                            break;
                        }
                    }
                }
                connection.commit();
                return head;
            } finally {
                connection.setReadOnly(false);
            }
        } catch (SQLException e) {
            throw unavailable("verification read", e);
        }
    }

    /** The rows of a page, all of them or none. */
    private static List<LedgerEvent> events(PreparedStatement statement) throws SQLException {
        List<LedgerEvent> events = new ArrayList<>();
        try (ResultSet rows = statement.executeQuery()) {
            while (rows.next()) {
                try {
                    events.add(map(rows));
                } catch (MalformedRecordException e) {
                    throw new LedgerUnavailableException("ledger read failed: the stored record at sequence "
                            + rows.getLong("sequence") + " is malformed (" + e.getMessage() + "); run the ledger verification", e);
                }
            }
        }
        return events;
    }

    private static LedgerHead readHead(Connection connection) throws SQLException {
        try (PreparedStatement statement = connection.prepareStatement(
                "SELECT last_sequence, last_hash FROM ledger_head WHERE id = 1");
                ResultSet row = statement.executeQuery()) {
            if (!row.next()) {
                throw new SQLException("the ledger head is missing", "XX001");
            }
            return new LedgerHead(row.getLong(1), LedgerHash.of(row.getBytes(2)));
        }
    }

    private static void insert(Connection connection, LedgerEvent e) throws SQLException {
        try (PreparedStatement statement = connection.prepareStatement("INSERT INTO ledger_event (" + COLUMNS
                + ") VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)")) {
            int i = 1;
            statement.setLong(i++, e.sequence());
            statement.setObject(i++, e.eventId());
            statement.setString(i++, e.recordClass().name());
            statement.setString(i++, e.eventType());
            statement.setInt(i++, e.schemaVersion());
            statement.setObject(i++, OffsetDateTime.ofInstant(e.occurredAt(), ZoneOffset.UTC));
            statement.setString(i++, e.actor().type().name());
            statement.setString(i++, e.actor().id());
            statement.setString(i++, e.correlationId());
            statement.setString(i++, e.provenance().component());
            statement.setString(i++, e.provenance().channel());
            statement.setString(i++, e.target() == null ? null : e.target().type());
            statement.setString(i++, e.target() == null ? null : e.target().id());
            statement.setString(i++, e.outcome().name());
            statement.setString(i++, e.payloadJson());
            Array related = connection.createArrayOf("uuid", e.relatedEventIds().toArray());
            statement.setArray(i++, related);
            statement.setShort(i++, (short) e.hashVersion());
            statement.setBytes(i++, e.prevHash().toBytes());
            statement.setBytes(i, e.hash().toBytes());
            statement.executeUpdate();
            related.free();
        }
    }

    /**
     * Decodes one stored row completely, or throws {@link MalformedRecordException}. Never drops a
     * stored field: a target with only one of its fields is malformed, not "no target".
     */
    static LedgerEvent map(ResultSet row) throws SQLException {
        String targetType = row.getString("target_type");
        String targetId = row.getString("target_id");
        if ((targetType == null) != (targetId == null)) {
            throw new MalformedRecordException("target type and target id must be both present or both absent");
        }
        try {
            return decode(row, targetType, targetId);
        } catch (RuntimeException e) {
            // Unknown enum value, invalid identifier, wrong hash length, NULL where a value is required, ...
            // The message is fixed: the cause may quote stored content.
            throw new MalformedRecordException("a stored field cannot be decoded (" + e.getClass().getSimpleName() + ")");
        }
    }

    private static LedgerEvent decode(ResultSet row, String targetType, String targetId) throws SQLException {
        Object[] related = (Object[]) row.getArray("related_event_ids").getArray();
        return new LedgerEvent(
                row.getLong("sequence"),
                row.getObject("event_id", UUID.class),
                RecordClass.valueOf(row.getString("record_class")),
                row.getString("event_type"),
                row.getInt("schema_version"),
                row.getObject("occurred_at", OffsetDateTime.class).toInstant(),
                new Actor(ActorType.valueOf(row.getString("actor_type")), row.getString("actor_id")),
                row.getString("correlation_id"),
                new Provenance(row.getString("source_component"), row.getString("source_channel")),
                targetType == null ? null : new Target(targetType, targetId),
                Outcome.valueOf(row.getString("outcome")),
                row.getString("payload"),
                Arrays.stream(related).map(UUID.class::cast).toList(),
                row.getShort("hash_version"),
                LedgerHash.of(row.getBytes("prev_hash")),
                LedgerHash.of(row.getBytes("hash")));
    }

    private static LedgerHash storedHash(ResultSet row) throws SQLException {
        try {
            return LedgerHash.of(row.getBytes("hash"));
        } catch (RuntimeException e) {
            return null;
        }
    }

    /** A stored row that cannot be decoded completely; the message never contains stored content. */
    static final class MalformedRecordException extends RuntimeException {
        MalformedRecordException(String reason) {
            super(reason, null, false, false);
        }
    }

    private static void rollback(Connection connection, Exception cause) {
        try {
            connection.rollback();
        } catch (SQLException e) {
            cause.addSuppressed(e);
        }
    }

    private static LedgerUnavailableException unavailable(String operation, SQLException e) {
        // The SQL state classifies the failure without echoing statement parameters (event content).
        return new LedgerUnavailableException("ledger " + operation + " failed (SQL state " + e.getSQLState() + ")", e);
    }
}
