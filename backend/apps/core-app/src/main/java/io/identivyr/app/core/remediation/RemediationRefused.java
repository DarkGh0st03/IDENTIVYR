package io.identivyr.app.core.remediation;

/** A proposal that was not made. Nothing was stored. */
public final class RemediationRefused extends RuntimeException {

    /** Why. The codes are stable. */
    public enum Reason {
        /** The last evaluation shows no such finding that deleting a RoleBinding would correct. */
        NO_REMEDIABLE_FINDING(404), SOURCE_NOT_CONFIGURED(409),
        /** The binding is not in the latest complete, fresh discovery of its source. */
        BINDING_NOT_CURRENT(409),
        /** The binding has another subject than one ServiceAccount, or several. */
        NOT_ONE_SERVICE_ACCOUNT(409),
        /** The binding names other subjects than when it was judged: governance has to evaluate it again. */
        FINDING_OUTDATED(409),
        /** A name that the operation document does not allow, for example one that is not ASCII. */
        NOT_EXPRESSIBLE(409),
        ALREADY_OPEN(409),
        /** The authorization of the request ran out before the proposal was stored. */
        DECISION_EXPIRED(503);

        private final int status;

        Reason(int status) {
            this.status = status;
        }

        public int status() {
            return status;
        }

        public String code() {
            return name().toLowerCase(java.util.Locale.ROOT).replace('_', '-');
        }
    }

    private final Reason reason;

    RemediationRefused(Reason reason) {
        super(reason.code(), null, false, false);
        this.reason = reason;
    }

    public Reason reason() {
        return reason;
    }
}
