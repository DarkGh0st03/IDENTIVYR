package io.identivyr.evidence;

import java.time.Instant;
import java.util.List;
import java.util.Objects;

/**
 * What a search of the ledger looks for. Every value is compared whole, and an event has to match all of them; {@code null}
 * means that the field is not looked at. The record class is never left open, so the two are not mixed.
 *
 * @param targets the event has to be on one of these; empty means that it is not looked at. An object can have more than one
 *     name, because the key with which it is named changes
 * @param from the earliest {@code occurredAt}, included
 * @param before the first {@code occurredAt} that is too late. It is the time that an event declares: nothing says that a
 *     later event has a later one
 */
public record LedgerSearch(RecordClass recordClass, String eventType, Outcome outcome, String actorId, String targetType,
        String targetId, List<Target> targets, String correlationId, Instant from, Instant before) {

    public LedgerSearch {
        Objects.requireNonNull(recordClass, "recordClass");
        targets = List.copyOf(targets);
        if (eventType != null) {
            Text.requireMatch(eventType, LedgerEventDraft.EVENT_TYPE, "event type");
        }
        if (actorId != null) {
            Text.require(actorId, "actor id", 256);
        }
        if (targetType != null) {
            Text.requireMatch(targetType, Target.TYPE, "target type");
        }
        if (targetId != null) {
            Text.require(targetId, "target id", 256);
        }
        if (correlationId != null) {
            Text.requireMatch(correlationId, LedgerEventDraft.CORRELATION_ID, "correlation id");
        }
        if (from != null && before != null && !from.isBefore(before)) {
            throw new IllegalArgumentException("the period is empty");
        }
    }
}
