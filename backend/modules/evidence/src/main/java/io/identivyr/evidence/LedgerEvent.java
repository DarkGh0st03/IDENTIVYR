package io.identivyr.evidence;

import java.time.Instant;
import java.util.List;
import java.util.Objects;
import java.util.UUID;

/**
 * An event as stored in the ledger, at its chain position.
 *
 * <p>Instances read from storage are not trusted: apart from null checks, nothing is validated
 * here, so that {@link ChainVerifier} can report tampered content instead of failing to load it.
 * A stored record that cannot be decoded completely is never turned into an instance; readers
 * report it as malformed ({@link LedgerRecordConsumer#malformed}).
 *
 * @param sequence position in the chain, starting at 1, without gaps
 * @param hashVersion version of the hash input encoding ({@link LedgerHashing#VERSION})
 * @param prevHash hash of the previous event; {@link LedgerHash#GENESIS} for the first
 * @param hash hash of this event, covering every other field
 */
public record LedgerEvent(
        long sequence,
        UUID eventId,
        RecordClass recordClass,
        String eventType,
        int schemaVersion,
        Instant occurredAt,
        Actor actor,
        String correlationId,
        Provenance provenance,
        Target target,
        Outcome outcome,
        String payloadJson,
        List<UUID> relatedEventIds,
        int hashVersion,
        LedgerHash prevHash,
        LedgerHash hash) implements LedgerEventContent {

    public LedgerEvent {
        Objects.requireNonNull(eventId, "eventId");
        Objects.requireNonNull(recordClass, "recordClass");
        Objects.requireNonNull(eventType, "eventType");
        Objects.requireNonNull(occurredAt, "occurredAt");
        Objects.requireNonNull(actor, "actor");
        Objects.requireNonNull(correlationId, "correlationId");
        Objects.requireNonNull(provenance, "provenance");
        Objects.requireNonNull(outcome, "outcome");
        Objects.requireNonNull(payloadJson, "payloadJson");
        relatedEventIds = List.copyOf(Objects.requireNonNull(relatedEventIds, "relatedEventIds"));
        Objects.requireNonNull(prevHash, "prevHash");
        Objects.requireNonNull(hash, "hash");
    }

    /** Places a draft at the given chain position and computes its hash. */
    public static LedgerEvent seal(long sequence, LedgerHash prevHash, LedgerEventDraft draft) {
        if (sequence < 1) {
            throw new IllegalArgumentException("sequence starts at 1");
        }
        LedgerHash hash = LedgerHashing.hash(LedgerHashing.VERSION, sequence, prevHash, draft);
        return new LedgerEvent(sequence, draft.eventId(), draft.recordClass(), draft.eventType(),
                draft.schemaVersion(), draft.occurredAt(), draft.actor(), draft.correlationId(),
                draft.provenance(), draft.target(), draft.outcome(), draft.payloadJson(),
                draft.relatedEventIds(), LedgerHashing.VERSION, prevHash, hash);
    }
}
