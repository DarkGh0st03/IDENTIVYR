package io.identivyr.app.core.persistence;

import io.identivyr.evidence.Actor;
import io.identivyr.evidence.LedgerEventDraft;
import io.identivyr.evidence.Outcome;
import io.identivyr.evidence.Payload;
import io.identivyr.evidence.Provenance;
import io.identivyr.evidence.Target;

/** Drafts for the persistence tests. */
final class LedgerTestEvents {

    private LedgerTestEvents() {
    }

    static LedgerEventDraft draft(long n) {
        return LedgerEventDraft.audit("test.ledger.append")
                .actor(Actor.system("ledger-test"))
                .correlationId("test-" + n)
                .provenance(new Provenance("identivyr-core", "test"))
                .target(new Target("test_target", "t-" + n))
                .outcome(Outcome.SUCCESS)
                .payload(Payload.builder().put("n", n).put("text", "café \"quoted\" \\ 🙂").build())
                .build();
    }
}
