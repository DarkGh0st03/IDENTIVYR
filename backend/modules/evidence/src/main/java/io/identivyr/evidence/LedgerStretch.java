package io.identivyr.evidence;

import java.util.List;

/**
 * What a search found in one part of the ledger, and which part that was. No event here means that none matches up to
 * {@code through}, and says nothing of the later ones.
 *
 * @param events those that match, in sequence order
 * @param through the last sequence that was examined. The search goes on after it
 * @param lastSequence the end of the ledger when this was read
 */
public record LedgerStretch(List<LedgerEvent> events, long through, long lastSequence) {

    public LedgerStretch {
        events = List.copyOf(events);
    }

    /** Whether the search reached the end that the ledger had. */
    public boolean complete() {
        return through >= lastSequence;
    }
}
