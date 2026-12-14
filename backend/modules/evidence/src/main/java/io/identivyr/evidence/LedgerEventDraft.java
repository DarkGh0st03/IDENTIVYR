package io.identivyr.evidence;

import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.HashSet;
import java.util.List;
import java.util.Objects;
import java.util.UUID;
import java.util.regex.Pattern;

/**
 * A new, validated ledger event that has no chain position yet. The appender assigns the sequence
 * and previous hash and computes the hash.
 *
 * <p>Every field is validated here, so an event that reaches the ledger is well-formed. The
 * database applies the same constraints again.
 */
public record LedgerEventDraft(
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
        Payload payload,
        List<UUID> relatedEventIds) implements LedgerEventContent {

    public static final Pattern EVENT_TYPE = Pattern.compile("[a-z][a-z0-9_]*(\\.[a-z][a-z0-9_]*)+");
    public static final Pattern CORRELATION_ID = Pattern.compile("[A-Za-z0-9._:-]{1,64}");
    static final int MAX_RELATED = 16;
    static final Instant EARLIEST = Instant.parse("2000-01-01T00:00:00Z");
    static final Instant LATEST = Instant.parse("9999-12-31T23:59:59.999999Z");

    public LedgerEventDraft {
        Objects.requireNonNull(eventId, "eventId");
        Objects.requireNonNull(recordClass, "recordClass");
        Text.requireMatch(eventType, EVENT_TYPE, "event type");
        if (eventType.length() > 128) {
            throw new IllegalArgumentException("event type exceeds 128 characters");
        }
        if (schemaVersion < 1 || schemaVersion > Short.MAX_VALUE) {
            throw new IllegalArgumentException("schema version must be between 1 and " + Short.MAX_VALUE);
        }
        Objects.requireNonNull(occurredAt, "occurredAt");
        if (occurredAt.getNano() % 1_000 != 0) {
            throw new IllegalArgumentException("occurredAt must have microsecond precision");
        }
        if (occurredAt.isBefore(EARLIEST) || occurredAt.isAfter(LATEST)) {
            throw new IllegalArgumentException("occurredAt is out of range");
        }
        Objects.requireNonNull(actor, "actor");
        Text.requireMatch(correlationId, CORRELATION_ID, "correlation id");
        Objects.requireNonNull(provenance, "provenance");
        Objects.requireNonNull(outcome, "outcome");
        Objects.requireNonNull(payload, "payload");
        relatedEventIds = List.copyOf(relatedEventIds == null ? List.of() : relatedEventIds);
        if (relatedEventIds.size() > MAX_RELATED) {
            throw new IllegalArgumentException("at most " + MAX_RELATED + " related events");
        }
        if (new HashSet<>(relatedEventIds).size() != relatedEventIds.size()) {
            throw new IllegalArgumentException("related event ids must be distinct");
        }
        if (relatedEventIds.contains(eventId)) {
            throw new IllegalArgumentException("an event cannot relate to itself");
        }
    }

    @Override
    public String payloadJson() {
        return payload.canonicalJson();
    }

    /** Starts an audit event of the given type, with a new random id, occurring now. */
    public static Builder audit(String eventType) {
        return new Builder(RecordClass.AUDIT, eventType);
    }

    /** Starts a verification evidence record of the given type, with a new random id, occurring now. */
    public static Builder evidence(String eventType) {
        return new Builder(RecordClass.EVIDENCE, eventType);
    }

    /** Builder with defaults: random event id, current time (truncated to microseconds), schema version 1, empty payload. */
    public static final class Builder {

        private final RecordClass recordClass;
        private final String eventType;
        private UUID eventId = UUID.randomUUID();
        private int schemaVersion = 1;
        private Instant occurredAt = Instant.now();
        private Actor actor;
        private String correlationId;
        private Provenance provenance;
        private Target target;
        private Outcome outcome;
        private Payload payload = Payload.empty();
        private List<UUID> relatedEventIds = List.of();

        private Builder(RecordClass recordClass, String eventType) {
            this.recordClass = recordClass;
            this.eventType = eventType;
        }

        public Builder eventId(UUID value) {
            this.eventId = value;
            return this;
        }

        public Builder schemaVersion(int value) {
            this.schemaVersion = value;
            return this;
        }

        public Builder occurredAt(Instant value) {
            this.occurredAt = value;
            return this;
        }

        public Builder actor(Actor value) {
            this.actor = value;
            return this;
        }

        public Builder correlationId(String value) {
            this.correlationId = value;
            return this;
        }

        public Builder provenance(Provenance value) {
            this.provenance = value;
            return this;
        }

        public Builder target(Target value) {
            this.target = value;
            return this;
        }

        public Builder outcome(Outcome value) {
            this.outcome = value;
            return this;
        }

        public Builder payload(Payload value) {
            this.payload = value;
            return this;
        }

        public Builder relatedEventIds(List<UUID> value) {
            this.relatedEventIds = value;
            return this;
        }

        public LedgerEventDraft build() {
            Instant time = occurredAt == null ? null : occurredAt.truncatedTo(ChronoUnit.MICROS);
            return new LedgerEventDraft(eventId, recordClass, eventType, schemaVersion, time, actor,
                    correlationId, provenance, target, outcome, payload, relatedEventIds);
        }
    }
}
