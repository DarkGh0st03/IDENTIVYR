package io.identivyr.evidence;

/**
 * Port: appends events to the ledger.
 *
 * <p>Contract for implementations: the append is atomic (the event and the head are written in
 * one transaction, or nothing is written); appends are serialized, so sequences are gapless and
 * each event links to the one before it; and a failure is reported as
 * {@link LedgerUnavailableException}, never swallowed. Callers fail closed: an action whose audit
 * event cannot be recorded is not reported as completed.
 */
public interface LedgerAppender {

    /** Appends the draft and returns it at its chain position. */
    LedgerEvent append(LedgerEventDraft draft);
}
