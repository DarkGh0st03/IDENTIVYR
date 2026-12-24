package io.identivyr.remediation;

import java.time.Instant;
import java.util.Collection;
import java.util.EnumMap;
import java.util.Map;
import java.util.Objects;

/**
 * Whether the deletion had the effect that was wanted, from observations made after it by the read plane, never
 * from the executor's word. Three conditions, all required:
 *
 * <ul>
 *   <li>{@link Condition#BINDING_ABSENT}: the approved binding (by UID) no longer exists;
 *   <li>{@link Condition#NOT_RECREATED}: no binding of that name gives the same role to the same ServiceAccount;
 *   <li>{@link Condition#ACCESS_REMOVED}: the cluster itself denies the ServiceAccount every permission the role
 *       gave it there. Violated when another binding still allows one: the binding is gone, the access is not.
 * </ul>
 *
 * @param statuses the status of every condition; one without usable evidence is {@link Status#UNDETERMINED}
 */
public record VerificationResult(Outcome outcome, Map<Condition, Status> statuses) {

    /** The conditions. */
    public enum Condition { BINDING_ABSENT, NOT_RECREATED, ACCESS_REMOVED }

    /** The status of a condition. */
    public enum Status { SATISFIED, VIOLATED, UNDETERMINED }

    /** The overall answer. */
    public enum Outcome {
        /** Every condition is satisfied. */
        VERIFIED,
        /** At least one is violated, whatever the others. */
        NOT_SATISFIED,
        /** None violated, the binding is known to be gone, something else is undetermined. Not a success. */
        PARTIALLY_VERIFIED,
        /** None violated, and it is not known whether the binding is gone. Neither success nor failure. */
        UNKNOWN
    }

    /** One observation. {@code observedAt} is when the read or the access review began. */
    public record Evidence(Condition condition, Status status, Instant observedAt) {
        public Evidence {
            Objects.requireNonNull(condition, "condition");
            Objects.requireNonNull(status, "status");
            Objects.requireNonNull(observedAt, "observedAt");
        }
    }

    public VerificationResult {
        Objects.requireNonNull(outcome, "outcome");
        statuses = Map.copyOf(statuses);
    }

    /**
     * Combines the evidence. Evidence that began before {@code settledAt} (when the attempt's outcome was
     * recorded) says nothing about the effect and is not used. Several pieces of evidence for one condition (one
     * per permission, for example) must all be satisfied; one violation is enough. What was never asked is not visible
     * here: for every permission without an answer the caller adds an {@link Status#UNDETERMINED} evidence.
     */
    public static VerificationResult of(Instant settledAt, Collection<Evidence> evidence) {
        Map<Condition, Status> statuses = new EnumMap<>(Condition.class);
        for (Evidence e : evidence) {
            if (!e.observedAt().isBefore(settledAt)) {
                statuses.merge(e.condition(), e.status(), VerificationResult::worse);
            }
        }
        for (Condition c : Condition.values()) {
            statuses.putIfAbsent(c, Status.UNDETERMINED);
        }
        Outcome outcome;
        if (statuses.containsValue(Status.VIOLATED)) {
            outcome = Outcome.NOT_SATISFIED;
        } else if (!statuses.containsValue(Status.UNDETERMINED)) {
            outcome = Outcome.VERIFIED;
        } else {
            outcome = statuses.get(Condition.BINDING_ABSENT) == Status.SATISFIED ? Outcome.PARTIALLY_VERIFIED : Outcome.UNKNOWN;
        }
        return new VerificationResult(outcome, statuses);
    }

    private static Status worse(Status a, Status b) {
        if (a == Status.VIOLATED || b == Status.VIOLATED) {
            return Status.VIOLATED;
        }
        return a == Status.UNDETERMINED ? a : b;
    }
}
