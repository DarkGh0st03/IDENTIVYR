package io.identivyr.evidence;

/**
 * Receives the stored records of a ledger scan ({@link LedgerReader#scan}), in sequence order.
 *
 * <p>A stored record is either decoded completely into a {@link LedgerEvent}, or reported as
 * malformed. It is never decoded partially: a field that cannot be read, or a combination of
 * fields the event model does not allow (for example a target id without a target type), makes
 * the whole record malformed, so that no stored field is silently left out of hash verification.
 */
public interface LedgerRecordConsumer {

    /** A record decoded completely. */
    void event(LedgerEvent event);

    /**
     * A record that could not be decoded.
     *
     * @param sequence its chain position, as stored
     * @param storedHash its stored hash, or {@code null} if that cannot be read either
     * @param reason fixed explanation of what could not be decoded; never contains record content
     */
    void malformed(long sequence, LedgerHash storedHash, String reason);
}
