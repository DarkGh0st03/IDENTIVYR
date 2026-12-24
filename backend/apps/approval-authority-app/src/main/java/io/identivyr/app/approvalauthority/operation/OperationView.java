package io.identivyr.app.approvalauthority.operation;

import io.identivyr.approval.AttemptOutcome;
import io.identivyr.approval.RoleBindingDeletion;
import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

/**
 * An operation as stored, with its history.
 *
 * @param document parsed from the stored canonical bytes, the only source of what is shown and granted
 * @param impact the core's own analysis: indicative
 */
public record OperationView(RoleBindingDeletion document, String digest, String impact, State stored, Instant submittedAt,
        Instant approvalExpiresAt, int maxAttempts, List<Decision> decisions, List<Attempt> attempts) {

    /** Stored states, then those that follow from time and attempts ({@link OperationView#state}). */
    public enum State {
        AWAITING_REQUESTER, PENDING_APPROVAL, APPROVED, REJECTED, WITHDRAWN, REVOKED, CONCLUDED,
        /** A grant was issued and the outcome of its attempt is not known. */
        EXECUTING,
        EXPIRED,
        ATTEMPTS_EXHAUSTED
    }

    /** What a person decided. */
    public enum DecisionKind { CONFIRMED, APPROVED, REJECTED, WITHDRAWN, REVOKED }

    public record Decision(DecisionKind kind, String actorId, String actorName, String digest, Instant decidedAt) {
    }

    /** {@code outcome} and {@code reportedAt} are empty until the executor reports. */
    public record Attempt(int number, UUID grantId, Instant issuedAt, Instant expiresAt, Optional<AttemptOutcome> outcome,
            Optional<Instant> reportedAt) {

        public boolean open() {
            return outcome.isEmpty() || outcome.get() == AttemptOutcome.UNKNOWN;
        }
    }

    public Optional<Attempt> openAttempt() {
        return attempts.stream().filter(Attempt::open).findFirst();
    }

    /** The state now. An open attempt is shown whatever happened to the approval afterwards. */
    public State state(Instant now) {
        if (stored != State.CONCLUDED && openAttempt().isPresent()) {
            return State.EXECUTING;
        }
        return switch (stored) {
            case AWAITING_REQUESTER, PENDING_APPROVAL -> now.isBefore(document.expiresAt()) ? stored : State.EXPIRED;
            case APPROVED -> attempts.size() >= maxAttempts ? State.ATTEMPTS_EXHAUSTED
                    : now.isBefore(approvalExpiresAt) ? stored : State.EXPIRED;
            default -> stored;
        };
    }
}
