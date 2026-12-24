package io.identivyr.app.approvalauthority.operation;

/** The authority refuses: nothing was changed. The reason is a fixed code, safe to show and to log. */
public final class Refusal extends RuntimeException {

    private static final long serialVersionUID = 1L;

    /** Why. */
    public enum Reason {
        INVALID("the request is not valid"),
        NOT_COVERED("the authority's configuration does not cover this operation"),
        NOT_FOUND("there is no such operation"),
        CONFLICT("the operation already exists with other content"),
        CHECKPOINT_REWOUND("the ledger position contradicts one already recorded"),
        TOO_MANY_OPEN("too many operations are waiting"),
        WRONG_STATE("the operation is not in a state that allows this"),
        EXPIRED("the operation or its approval has expired"),
        DIGEST_MISMATCH("the decision is about other content"),
        NOT_THE_REQUESTER("only the requester may do this"),
        SELF_APPROVAL("the requester cannot approve"),
        UNDECLARED_ACCOUNT("the account of the requester or of the approver is not declared as a person's in the authority's configuration"),
        NOT_PERMITTED("your role does not allow this"),
        REAUTHENTICATE("sign in again to confirm this decision"),
        UNVERIFIABLE("your session could not be confirmed in time"),
        HALTED("grants are halted"),
        ATTEMPT_OPEN("an attempt is open: its outcome must be reported first"),
        ATTEMPTS_EXHAUSTED("no attempts are left"),
        GRANT_ENDED("this grant has expired: report the outcome of its attempt"),
        OUTCOME_FINAL("another outcome was already reported");

        private final String text;

        Reason(String text) {
            this.text = text;
        }

        public String text() {
            return text;
        }

        /** For example {@code attempt_open}. */
        public String code() {
            return name().toLowerCase(java.util.Locale.ROOT);
        }
    }

    private final Reason reason;

    public Refusal(Reason reason) {
        super(reason.code(), null, false, false);
        this.reason = reason;
    }

    public Reason reason() {
        return reason;
    }
}
