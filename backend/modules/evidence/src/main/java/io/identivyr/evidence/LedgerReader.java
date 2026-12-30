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

    /**
     * The events that match, among the next {@code stretch} records after {@code afterSequence}, whatever these are. It stops
     * earlier at {@code limit} events. The end of the ledger and the events are read from one snapshot.
     */
    LedgerStretch search(long afterSequence, int stretch, int limit, LedgerSearch search);

    /**
     * How many records after {@code afterSequence} and up to {@code through} match {@code search}, whatever their target, and are on
     * a target of {@code targetType} whose identifier begins with none of {@code prefixes}. With {@code member}, only those that
     * have it in their payload, as canonical JSON writes it; null for all.
     */
    long countOtherTargets(long afterSequence, long through, LedgerSearch search, String targetType, List<String> prefixes, String member);

    /**
     * How many records after {@code afterSequence} and up to {@code through} match {@code search}, whatever their target, are on
     * {@code target}, and have one of {@code members} in their payload, each as canonical JSON writes it.
     */
    long countWithPayload(long afterSequence, long through, LedgerSearch search, Target target, List<String> members);

    /** The current head. */
    LedgerHead head();

    /**
     * Passes every stored record, in sequence order, to {@code consumer}: decoded events, and
     * records that cannot be decoded completely as malformed (never skipped, never decoded
     * partially). Returns the head. Everything is read from one consistent snapshot.
     */
    LedgerHead scan(LedgerRecordConsumer consumer);
}
