package io.identivyr.evidence;

import java.util.List;

/** Port: reads the ledger. Read access never allows modification. */
public interface LedgerReader {

    /**
     * Events with a sequence greater than {@code afterSequence}, in sequence order.
     *
     * @param recordClass only events of this class; {@code null} for all
     * @param limit maximum number of events, at least 1
     */
    List<LedgerEvent> readAfter(long afterSequence, int limit, RecordClass recordClass);

    /** The current head. */
    LedgerHead head();

    /**
     * Passes every stored record, in sequence order, to {@code consumer}: decoded events, and
     * records that cannot be decoded completely as malformed (never skipped, never decoded
     * partially). Returns the head. Everything is read from one consistent snapshot.
     */
    LedgerHead scan(LedgerRecordConsumer consumer);
}
