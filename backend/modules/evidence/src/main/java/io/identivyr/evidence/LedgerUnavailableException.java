package io.identivyr.evidence;

/**
 * The ledger could not complete a read or an append, for example because its storage is
 * unreachable or rejected the write. Nothing was recorded. The message names the operation only;
 * it never contains event content or storage credentials.
 */
public class LedgerUnavailableException extends RuntimeException {

    public LedgerUnavailableException(String message, Throwable cause) {
        super(message, cause);
    }
}
