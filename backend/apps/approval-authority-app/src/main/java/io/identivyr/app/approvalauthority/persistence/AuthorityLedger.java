package io.identivyr.app.approvalauthority.persistence;

import io.identivyr.evidence.Actor;
import io.identivyr.evidence.ActorType;
import io.identivyr.evidence.LedgerEvent;
import io.identivyr.evidence.LedgerEventDraft;
import io.identivyr.evidence.LedgerHash;
import io.identivyr.evidence.LedgerHead;
import io.identivyr.evidence.LedgerRecordConsumer;
import io.identivyr.evidence.Outcome;
import io.identivyr.evidence.Provenance;
import io.identivyr.evidence.RecordClass;
import io.identivyr.evidence.Target;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.util.List;
import java.util.UUID;

/**
 * The authority's own evidence ledger (ADR-052 §7): the encoding, the hash chain and the verifier of the module
 * {@code evidence}, in the authority's database. Every event is written in the transaction of the change it records:
 * without the event there is no decision and no grant.
 */
public final class AuthorityLedger {

    /** Advisory lock of appends, "IDVAUTHL" in ASCII: always the last lock a transaction takes. */
    private static final long APPEND_LOCK = 0x494456415554484CL;

    private static final String COLUMNS = "sequence, event_id, record_class, event_type, schema_version, occurred_at, "
            + "actor_type, actor_id, correlation_id, source_component, source_channel, target_type, target_id, "
            + "outcome, payload, hash_version, prev_hash, hash";

    private AuthorityLedger() {
    }

    /** Appends within the caller's transaction, which commits or rolls back. */
    public static LedgerEvent append(Connection connection, LedgerEventDraft draft) throws SQLException {
        try (PreparedStatement lock = connection.prepareStatement("SELECT pg_advisory_xact_lock(?)")) {
            lock.setLong(1, APPEND_LOCK);
            lock.execute();
        }
        LedgerHead head = head(connection);
        LedgerEvent e = LedgerEvent.seal(head.lastSequence() + 1, head.lastHash(), draft);
        try (PreparedStatement s = connection.prepareStatement("INSERT INTO ledger_event (" + COLUMNS
                + ") VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)")) {
            int i = 1;
            s.setLong(i++, e.sequence());
            s.setObject(i++, e.eventId());
            s.setString(i++, e.recordClass().name());
            s.setString(i++, e.eventType());
            s.setInt(i++, e.schemaVersion());
            s.setObject(i++, OffsetDateTime.ofInstant(e.occurredAt(), ZoneOffset.UTC));
            s.setString(i++, e.actor().type().name());
            s.setString(i++, e.actor().id());
            s.setString(i++, e.correlationId());
            s.setString(i++, e.provenance().component());
            s.setString(i++, e.provenance().channel());
            s.setString(i++, e.target() == null ? null : e.target().type());
            s.setString(i++, e.target() == null ? null : e.target().id());
            s.setString(i++, e.outcome().name());
            s.setString(i++, e.payloadJson());
            s.setShort(i++, (short) e.hashVersion());
            s.setBytes(i++, e.prevHash().toBytes());
            s.setBytes(i, e.hash().toBytes());
            s.executeUpdate();
        }
        return e;
    }

    /** Reads every event in order, for {@code ChainVerifier}; the caller gives a repeatable-read transaction. */
    public static LedgerHead scan(Connection connection, LedgerRecordConsumer consumer) throws SQLException {
        LedgerHead head = head(connection);
        try (PreparedStatement s = connection.prepareStatement("SELECT " + COLUMNS + " FROM ledger_event ORDER BY sequence")) {
            s.setFetchSize(500);
            try (ResultSet row = s.executeQuery()) {
                while (row.next()) {
                    LedgerEvent event;
                    try {
                        event = decode(row);
                    } catch (RuntimeException e) {
                        consumer.malformed(row.getLong("sequence"), null, "a stored field cannot be decoded");
                        continue;
                    }
                    consumer.event(event);
                }
            }
        }
        return head;
    }

    private static LedgerHead head(Connection connection) throws SQLException {
        try (PreparedStatement s = connection.prepareStatement("SELECT last_sequence, last_hash FROM ledger_head WHERE id = 1");
                ResultSet row = s.executeQuery()) {
            if (!row.next()) {
                throw new SQLException("the ledger head is missing", "XX001");
            }
            return new LedgerHead(row.getLong(1), LedgerHash.of(row.getBytes(2)));
        }
    }

    private static LedgerEvent decode(ResultSet row) throws SQLException {
        String targetType = row.getString("target_type");
        return new LedgerEvent(row.getLong("sequence"), row.getObject("event_id", UUID.class),
                RecordClass.valueOf(row.getString("record_class")), row.getString("event_type"), row.getInt("schema_version"),
                row.getObject("occurred_at", OffsetDateTime.class).toInstant(),
                new Actor(ActorType.valueOf(row.getString("actor_type")), row.getString("actor_id")),
                row.getString("correlation_id"), new Provenance(row.getString("source_component"), row.getString("source_channel")),
                targetType == null ? null : new Target(targetType, row.getString("target_id")),
                Outcome.valueOf(row.getString("outcome")), row.getString("payload"), List.of(), row.getShort("hash_version"),
                LedgerHash.of(row.getBytes("prev_hash")), LedgerHash.of(row.getBytes("hash")));
    }
}
