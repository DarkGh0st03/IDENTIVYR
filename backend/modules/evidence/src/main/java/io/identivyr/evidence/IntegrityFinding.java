package io.identivyr.evidence;

/**
 * One integrity violation found by {@link ChainVerifier}.
 *
 * @param kind what is wrong
 * @param sequence the chain position where it was found; for head and checkpoint findings, the
 *     position the head or checkpoint names
 * @param detail short, fixed explanation; never contains event content
 */
public record IntegrityFinding(Kind kind, long sequence, String detail) {

    public enum Kind {
        /** The stored hash differs from the hash recomputed from the event's fields: content was modified. */
        HASH_MISMATCH,
        /** The event's previous hash differs from the stored hash of the event before it. */
        BROKEN_LINK,
        /** A sequence number is missing: events were deleted, or the chain does not start at 1. */
        SEQUENCE_GAP,
        /** The event uses a hash encoding this verifier does not know. */
        UNSUPPORTED_HASH_VERSION,
        /** The head does not name the last event: events were added or deleted at the end without it. */
        HEAD_MISMATCH,
        /** The event at the checkpoint's sequence has a different hash: the ledger was rewritten. */
        CHECKPOINT_MISMATCH,
        /** The checkpoint's sequence is beyond the last event: newest events were deleted. */
        CHECKPOINT_BEYOND_HEAD,
        /** No event has the checkpoint's sequence, although the chain extends beyond it. */
        CHECKPOINT_NOT_FOUND,
        /**
         * A stored record cannot be decoded completely into an event (a field is unreadable, or a
         * combination of fields is not allowed): its content cannot be verified and is not trusted.
         */
        MALFORMED_RECORD
    }
}
