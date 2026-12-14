package io.identivyr.evidence;

import java.time.Instant;
import java.util.List;
import java.util.UUID;

/**
 * The content of a ledger event: every field the hash covers except the chain position
 * (sequence and previous hash). Shared by new events ({@link LedgerEventDraft}) and stored ones
 * ({@link LedgerEvent}), so that both are hashed by the same code.
 */
public interface LedgerEventContent {

    /** Stable, globally unique event identifier (DR-001). */
    UUID eventId();

    RecordClass recordClass();

    /** Dotted lower-case type, for example {@code admin.audit.read}. */
    String eventType();

    /** Version of the payload schema of this event type. */
    int schemaVersion();

    /** When the recorded action happened, UTC, microsecond precision (DR-005). */
    Instant occurredAt();

    Actor actor();

    /** Identifier shared by the events of one request or operation. */
    String correlationId();

    Provenance provenance();

    /** What the event is about; {@code null} when it has no specific target. */
    Target target();

    Outcome outcome();

    /** The payload in canonical JSON ({@link Payload}); the exact text that is hashed. */
    String payloadJson();

    /** Earlier events this one relates to, for example the audit event an evidence record answers. */
    List<UUID> relatedEventIds();
}
