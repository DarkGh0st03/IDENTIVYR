package io.identivyr.evidence;

import java.util.Objects;

/**
 * The ledger's own record of its last event, kept in the same transaction as every append.
 *
 * @param lastSequence sequence of the last event; 0 when the ledger is empty
 * @param lastHash hash of the last event; {@link LedgerHash#GENESIS} when the ledger is empty
 */
public record LedgerHead(long lastSequence, LedgerHash lastHash) {

    public static final LedgerHead EMPTY = new LedgerHead(0, LedgerHash.GENESIS);

    public LedgerHead {
        if (lastSequence < 0) {
            throw new IllegalArgumentException("lastSequence must not be negative");
        }
        Objects.requireNonNull(lastHash, "lastHash");
    }
}
