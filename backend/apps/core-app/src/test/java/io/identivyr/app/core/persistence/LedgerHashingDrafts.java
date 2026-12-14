package io.identivyr.app.core.persistence;

import io.identivyr.evidence.LedgerEventDraft;
import java.util.List;
import java.util.UUID;

/** Variants of drafts for failure tests. */
final class LedgerHashingDrafts {

    private LedgerHashingDrafts() {
    }

    static LedgerEventDraft withEventId(LedgerEventDraft d, UUID id) {
        return new LedgerEventDraft(id, d.recordClass(), d.eventType(), d.schemaVersion(), d.occurredAt(), d.actor(),
                d.correlationId(), d.provenance(), d.target(), d.outcome(), d.payload(), d.relatedEventIds());
    }

    static LedgerEventDraft withRelated(LedgerEventDraft d, UUID related) {
        return new LedgerEventDraft(d.eventId(), d.recordClass(), d.eventType(), d.schemaVersion(), d.occurredAt(),
                d.actor(), d.correlationId(), d.provenance(), d.target(), d.outcome(), d.payload(), List.of(related));
    }
}
