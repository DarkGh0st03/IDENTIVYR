package io.identivyr.evidence;

import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;

/** Builds events and chains for the ledger tests. */
final class Fixtures {

    static final Instant T0 = Instant.parse("2026-12-07T10:15:30.123456Z");

    private Fixtures() {
    }

    /** A fully specified draft; deterministic for the known-answer test. */
    static LedgerEventDraft fixedDraft() {
        return LedgerEventDraft.audit("admin.audit.read")
                .eventId(UUID.fromString("0b9c2f5e-3f1a-4c6e-9d3b-5a7e8f901234"))
                .occurredAt(T0)
                .actor(Actor.human("8a0c2a1e-7d65-4d0b-9e57-3f6f1d6f2b10"))
                .correlationId("req-42")
                .provenance(new Provenance("identivyr-core", "admin-api"))
                .target(new Target("ledger", "identivyr"))
                .outcome(Outcome.SUCCESS)
                .payload(Payload.builder().put("limit", 50).put("afterSequence", 0).put("note", "café \"x\"").build())
                .relatedEventIds(List.of(UUID.fromString("00000000-0000-4000-8000-000000000001")))
                .build();
    }

    static LedgerEventDraft draft(int n) {
        return LedgerEventDraft.audit("admin.session.read")
                .eventId(UUID.nameUUIDFromBytes(("event-" + n).getBytes()))
                .occurredAt(T0.plusSeconds(n))
                .actor(Actor.human("admin-" + n % 3))
                .correlationId("corr-" + n)
                .provenance(new Provenance("identivyr-core", "admin-api"))
                .outcome(Outcome.SUCCESS)
                .payload(Payload.builder().put("n", n).build())
                .build();
    }

    /** A valid chain of {@code size} events. */
    static List<LedgerEvent> chain(int size) {
        List<LedgerEvent> events = new ArrayList<>();
        LedgerHash prev = LedgerHash.GENESIS;
        for (int i = 1; i <= size; i++) {
            LedgerEvent event = LedgerEvent.seal(i, prev, draft(i));
            events.add(event);
            prev = event.hash();
        }
        return events;
    }

    static LedgerHead headOf(List<LedgerEvent> events) {
        if (events.isEmpty()) {
            return LedgerHead.EMPTY;
        }
        LedgerEvent last = events.getLast();
        return new LedgerHead(last.sequence(), last.hash());
    }

    /** The same event with another payload and its original (now stale) hash: tampering in place. */
    static LedgerEvent withPayload(LedgerEvent e, String payloadJson) {
        return new LedgerEvent(e.sequence(), e.eventId(), e.recordClass(), e.eventType(), e.schemaVersion(),
                e.occurredAt(), e.actor(), e.correlationId(), e.provenance(), e.target(), e.outcome(), payloadJson,
                e.relatedEventIds(), e.hashVersion(), e.prevHash(), e.hash());
    }

    /** The content of {@code content} placed at the position of {@code position}, keeping its hashes. */
    static LedgerEvent atPosition(LedgerEvent content, LedgerEvent position) {
        return new LedgerEvent(position.sequence(), content.eventId(), content.recordClass(), content.eventType(),
                content.schemaVersion(), content.occurredAt(), content.actor(), content.correlationId(),
                content.provenance(), content.target(), content.outcome(), content.payloadJson(),
                content.relatedEventIds(), content.hashVersion(), content.prevHash(), content.hash());
    }
}
