package io.identivyr.evidence;

import java.util.Objects;

/**
 * A chain position recorded outside the database, for example copied from an earlier integrity
 * report into a separate system. Verifying against a checkpoint detects what the chain alone
 * cannot: deletion of the newest events together with the head, and a complete rewrite of the
 * ledger up to the checkpoint.
 *
 * @param sequence sequence of the checkpointed event
 * @param hash that event's hash
 */
public record Checkpoint(long sequence, LedgerHash hash) {

    public Checkpoint {
        if (sequence < 1) {
            throw new IllegalArgumentException("checkpoint sequence starts at 1");
        }
        Objects.requireNonNull(hash, "hash");
    }
}
