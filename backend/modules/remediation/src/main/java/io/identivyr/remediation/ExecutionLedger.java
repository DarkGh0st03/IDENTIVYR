package io.identivyr.remediation;

import io.identivyr.approval.ExecutionGrant;
import io.identivyr.approval.RoleBindingDeletion;
import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

/**
 * The executor's own durable record of the grants it used: what stops a replay even if the core, the authority's
 * answers or the network are hostile. It lives with the executor, never in the core's database.
 *
 * <p>Every method that changes something returns only after the change is on durable storage; if it throws, the
 * caller must not touch the target. One active executor per service identity.
 */
public interface ExecutionLedger {

    /**
     * The latest attempt of an operation.
     *
     * @param operation the document the operation was first claimed with; it never changes. After a crash it is what
     *     the executor needs to observe the target
     * @param attempts how many grants were used for it, this one included
     */
    record Entry(RoleBindingDeletion operation, UUID grantId, int attempts, ExecutionState state, Instant changedAt) {
    }

    Optional<Entry> find(UUID operationId);

    /** Whether this grant was ever used, for any operation. */
    boolean used(UUID grantId);

    /**
     * Uses a verified grant: atomically records it as {@link ExecutionState#CLAIMED}. Of two concurrent calls
     * for one operation, or with one grant, at most one succeeds.
     *
     * @throws IllegalStateException if the grant was ever used, if the operation is known with another digest, or
     *     if its state does not allow a new attempt ({@link ExecutionState#mayBecome} CLAIMED)
     */
    Entry claim(ExecutionGrant grant, RoleBindingDeletion operation);

    /**
     * Uses a verified grant for a target that the executor's own rules forbid: recorded as {@code CLAIMED} and then
     * {@link ExecutionState#REFUSED} in one step, so that a crash cannot leave it open. Throws as {@link #claim}.
     */
    Entry refuse(ExecutionGrant grant, RoleBindingDeletion operation);

    /**
     * Moves the attempt from one state to the next, atomically and only from {@code from}.
     *
     * @throws IllegalStateException if the attempt is not the latest, is not in {@code from}, or may not become {@code to}
     */
    Entry move(UUID operationId, UUID grantId, ExecutionState from, ExecutionState to);

    /** Attempts that are {@code CLAIMED}, {@code APPLYING} or {@code UNKNOWN}: to be settled before anything new. */
    List<Entry> unsettled();

    /** Latest attempts whose outcome the Approval Authority has not acknowledged yet. */
    List<Entry> unreported();

    /** Records that the authority acknowledged the outcome of {@code state}. No effect if the state has changed since. */
    void acknowledged(UUID grantId, ExecutionState state);
}
