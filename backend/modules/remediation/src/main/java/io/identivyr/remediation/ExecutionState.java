package io.identivyr.remediation;

import io.identivyr.approval.AttemptOutcome;
import java.util.EnumSet;
import java.util.Optional;
import java.util.Set;

/**
 * State of an operation in the executor's own ledger.
 *
 * <pre>
 *   CLAIMED  -> APPLYING | FOUND_ABSENT | PRECONDITION_CHANGED | REFUSED | NOT_APPLIED | UNKNOWN
 *   APPLYING -> APPLIED  | FOUND_ABSENT | PRECONDITION_CHANGED | NOT_APPLIED | UNKNOWN
 *   UNKNOWN  -> FOUND_ABSENT | PRECONDITION_CHANGED | NOT_APPLIED | ABANDONED
 *   NOT_APPLIED -> CLAIMED (a new grant) | ABANDONED
 * </pre>
 *
 * UNKNOWN never becomes APPLIED: without the target's acknowledgement, an absent binding is only found absent.
 */
public enum ExecutionState {

    /** The grant is recorded as used. The target has not been asked to change anything. */
    CLAIMED(null),
    /** Recorded before the deletion is sent: from here on it may have happened. */
    APPLYING(null),
    APPLIED(AttemptOutcome.APPLIED),
    FOUND_ABSENT(AttemptOutcome.FOUND_ABSENT),
    PRECONDITION_CHANGED(AttemptOutcome.PRECONDITION_CHANGED),
    REFUSED(AttemptOutcome.REFUSED),
    NOT_APPLIED(AttemptOutcome.NOT_APPLIED),
    UNKNOWN(AttemptOutcome.UNKNOWN),
    /**
     * Left to a person: attempts exhausted, or an unknown outcome that no observation can resolve. It is not reported: the
     * authority keeps the last outcome it knows, and gives no other grant while that is UNKNOWN. A person revokes the
     * approval there, and a new operation is needed.
     */
    ABANDONED(null);

    private final AttemptOutcome outcome;

    ExecutionState(AttemptOutcome outcome) {
        this.outcome = outcome;
    }

    /** What to report to the Approval Authority in this state, if anything. */
    public Optional<AttemptOutcome> outcome() {
        return Optional.ofNullable(outcome);
    }

    public boolean mayBecome(ExecutionState next) {
        return next().contains(next);
    }

    private Set<ExecutionState> next() {
        return switch (this) {
            case CLAIMED -> EnumSet.of(APPLYING, FOUND_ABSENT, PRECONDITION_CHANGED, REFUSED, NOT_APPLIED, UNKNOWN);
            case APPLYING -> EnumSet.of(APPLIED, FOUND_ABSENT, PRECONDITION_CHANGED, NOT_APPLIED, UNKNOWN);
            case UNKNOWN -> EnumSet.of(FOUND_ABSENT, PRECONDITION_CHANGED, NOT_APPLIED, ABANDONED);
            case NOT_APPLIED -> EnumSet.of(CLAIMED, ABANDONED);
            case APPLIED, FOUND_ABSENT, PRECONDITION_CHANGED, REFUSED, ABANDONED -> EnumSet.noneOf(ExecutionState.class);
        };
    }

    /** The state after the executor restarts: what was in progress is unknown until the target is observed. */
    public ExecutionState afterRestart() {
        return this == CLAIMED || this == APPLYING ? UNKNOWN : this;
    }

    /** What an executor does when it is asked to carry out an operation again. */
    public enum Next {
        /** Ask the authority for a grant, claim it, check the preconditions, apply. */
        ATTEMPT,
        /** Finished: report the recorded outcome, change nothing. */
        REPORT_RECORDED,
        /** Observe the target and settle the open attempt first. */
        OBSERVE,
        /** A person must look at it. */
        MANUAL_REVIEW
    }

    /**
     * The rule for another try.
     *
     * @param recorded the state in the ledger, empty if the operation was never claimed
     * @param attempts grants already claimed for it
     * @param maxAttempts the executor's own limit, whatever the authority allows
     */
    public static Next next(Optional<ExecutionState> recorded, int attempts, int maxAttempts) {
        if (recorded.isEmpty()) {
            return Next.ATTEMPT;
        }
        return switch (recorded.get()) {
            case APPLIED, FOUND_ABSENT, PRECONDITION_CHANGED, REFUSED -> Next.REPORT_RECORDED;
            case CLAIMED, APPLYING, UNKNOWN -> Next.OBSERVE;
            case NOT_APPLIED -> attempts < maxAttempts ? Next.ATTEMPT : Next.MANUAL_REVIEW;
            case ABANDONED -> Next.MANUAL_REVIEW;
        };
    }
}
