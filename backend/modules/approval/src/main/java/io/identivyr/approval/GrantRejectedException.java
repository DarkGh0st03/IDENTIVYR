package io.identivyr.approval;

/** A grant that must not be used. The message is the reason's name; it never quotes the grant. */
public final class GrantRejectedException extends Exception {

    private static final long serialVersionUID = 1L;

    /** Why, in the order in which the checks are made. */
    public enum Reason {
        /** Not a compact JWS with exactly the expected header and canonical claims. */
        MALFORMED,
        /** The key identifier is not one of the pinned keys. */
        UNKNOWN_KEY,
        BAD_SIGNATURE,
        WRONG_ISSUER,
        /** For another executor, or the operation names another executor. */
        WRONG_EXECUTOR,
        NOT_YET_VALID,
        EXPIRED,
        /** The operation at hand is not, byte for byte, the approved one. */
        OPERATION_MISMATCH,
        OPERATION_EXPIRED
    }

    private final Reason reason;

    GrantRejectedException(Reason reason) {
        super(reason.name());
        this.reason = reason;
    }

    public Reason reason() {
        return reason;
    }
}
