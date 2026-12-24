package io.identivyr.app.executor.ledger;

/** The ledger could not be read or written, or another executor holds it. Nothing may be done to the target. */
public final class LedgerUnavailableException extends RuntimeException {

    private static final long serialVersionUID = 1L;

    LedgerUnavailableException(String message) {
        super(message);
    }
}
