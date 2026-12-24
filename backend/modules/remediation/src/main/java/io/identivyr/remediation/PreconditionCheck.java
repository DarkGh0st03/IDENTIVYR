package io.identivyr.remediation;

import io.identivyr.approval.RoleBindingDeletion;
import java.util.EnumSet;
import java.util.List;
import java.util.Optional;
import java.util.Set;

/**
 * Whether the target is still what was approved, decided from a read made after the grant was claimed and
 * immediately before the deletion.
 *
 * <p>A read that failed is not an absent binding: the caller passes empty only when the target answered that
 * no binding of that name exists. Any other failure is {@code NOT_APPLIED} or {@code UNKNOWN}, never this check.
 */
public final class PreconditionCheck {

    static final String RBAC = "rbac.authorization.k8s.io";

    /** The answer. */
    public sealed interface Result {
    }

    /**
     * It is. The deletion must carry both values as preconditions ({@code DeleteOptions.preconditions}), so that
     * the target itself refuses it if the binding changes after this read.
     */
    public record Holds(String uid, String resourceVersion) implements Result {
    }

    /** No binding of that name exists on the approved cluster: there is nothing to delete. */
    public record Absent() implements Result {
    }

    /** It is not. Nothing may be deleted. */
    public record Changed(Set<Difference> differences) implements Result {
        public Changed {
            differences = Set.copyOf(differences);
        }
    }

    /** What differs from the approved operation. */
    public enum Difference {
        /** Another cluster answered. */
        CLUSTER,
        /** Not the object that was asked for. */
        LOCATION,
        /** The approved binding is gone and another one has its name. */
        REPLACED,
        ROLE,
        /** Not exactly the one approved ServiceAccount. */
        SUBJECTS
    }

    private PreconditionCheck() {
    }

    /**
     * @param clusterUid the UID of {@code kube-system}, read on the connection that will carry the deletion
     * @param binding the binding read by namespace and name, empty if the target answered that there is none
     */
    public static Result evaluate(RoleBindingDeletion operation, String clusterUid, Optional<ObservedRoleBinding> binding) {
        if (!operation.clusterUid().equals(clusterUid)) {
            return new Changed(EnumSet.of(Difference.CLUSTER));
        }
        if (binding.isEmpty()) {
            return new Absent();
        }
        ObservedRoleBinding b = binding.get();
        Set<Difference> differences = EnumSet.noneOf(Difference.class);
        if (!b.clusterUid().equals(clusterUid)) {
            differences.add(Difference.CLUSTER);
        }
        if (!b.namespace().equals(operation.namespace()) || !b.name().equals(operation.name())) {
            differences.add(Difference.LOCATION);
        }
        if (!b.uid().equals(operation.uid())) {
            differences.add(Difference.REPLACED);
        }
        if (!b.roleApiGroup().equals(RBAC) || !b.roleKind().equals(operation.roleKind().kubernetes())
                || !b.roleName().equals(operation.roleName())) {
            differences.add(Difference.ROLE);
        }
        if (!b.subjects().equals(List.of(new ObservedRoleBinding.Subject("", "ServiceAccount",
                operation.serviceAccountNamespace(), operation.serviceAccountName())))) {
            differences.add(Difference.SUBJECTS);
        }
        return differences.isEmpty() ? new Holds(b.uid(), b.resourceVersion()) : new Changed(differences);
    }

    /**
     * How an attempt ends whose state is {@link ExecutionState#UNKNOWN}, from an observation made after its grant expired.
     * The deletion may have been carried out without an answer, so nothing here says that nothing was changed unless the
     * approved binding itself, by UID, is still there.
     *
     * <p>The deletion may also still be on its way, and arrive after the observation. Therefore the caller asks only when
     * the request it sent can no longer be carried out: the binding has another {@code resourceVersion} than the one sent
     * as a precondition, or a stated time has passed, longer than the target keeps a request. Until then the attempt
     * stays UNKNOWN.
     *
     * @return UNKNOWN if the observation is not about the approved place: it settles nothing
     */
    public static ExecutionState settleUnknown(Result observed) {
        return switch (observed) {
            case Holds h -> ExecutionState.NOT_APPLIED;
            case Absent a -> ExecutionState.FOUND_ABSENT;
            case Changed c when c.differences().contains(Difference.CLUSTER) || c.differences().contains(Difference.LOCATION) ->
                    ExecutionState.UNKNOWN;
            // The approved binding is gone; the one that has its name now was never approved.
            case Changed c when c.differences().contains(Difference.REPLACED) -> ExecutionState.FOUND_ABSENT;
            case Changed c -> ExecutionState.PRECONDITION_CHANGED;
        };
    }
}
