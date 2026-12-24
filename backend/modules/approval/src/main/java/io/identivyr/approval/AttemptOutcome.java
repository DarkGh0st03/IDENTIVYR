package io.identivyr.approval;

/**
 * What an executor reports to the Approval Authority about one attempt. It says what the executor did, not
 * whether the access is gone: that is established afterwards by a separate observation of the target
 * ({@code VerificationResult} in {@code remediation}).
 */
public enum AttemptOutcome {

    /** The target acknowledged the deletion. */
    APPLIED(true),
    /**
     * The approved binding does not exist, and no acknowledgement says that this attempt removed it: it was
     * already gone, or the answer to the deletion was lost.
     */
    FOUND_ABSENT(true),
    /** The target no longer matches what was approved. Nothing was changed; a new operation is needed. */
    PRECONDITION_CHANGED(true),
    /** The executor's own rules forbid this target, whatever was approved. Nothing was changed. */
    REFUSED(true),
    /** The binding is still there as approved, and nothing was changed. Another attempt may follow. */
    NOT_APPLIED(false),
    /**
     * The executor cannot tell. Neither success nor failure: no other attempt is allowed until the executor
     * has observed the target and reports one of the others for the same attempt.
     */
    UNKNOWN(false);

    private final boolean concludes;

    AttemptOutcome(boolean concludes) {
        this.concludes = concludes;
    }

    /** Whether the operation is over: no grant is ever issued for it again. */
    public boolean concludes() {
        return concludes;
    }

    /** Whether this report may replace {@code previous} for the same attempt: only an unknown outcome can change. */
    public boolean mayReplace(AttemptOutcome previous) {
        return previous == UNKNOWN && this != UNKNOWN;
    }
}
