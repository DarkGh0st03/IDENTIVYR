package io.identivyr.remediation;

import io.identivyr.approval.RoleBindingDeletion;
import io.identivyr.remediation.VerificationResult.Condition;
import io.identivyr.remediation.VerificationResult.Evidence;
import io.identivyr.remediation.VerificationResult.Status;
import java.time.Instant;
import java.util.List;
import java.util.Objects;

/**
 * The RoleBindings of one namespace as one published discovery run read them (V1 of ADR-054).
 *
 * @param clusterUid the cluster that the run identified
 * @param startedAt when the run began: a binding may have changed at any moment after it
 * @param complete whether the run read every binding of the namespace with every subject. Without it a binding that is not
 *     here may still exist
 * @param bindings those this run saw, never one that only an earlier run saw
 */
public record NamespaceReading(String clusterUid, String namespace, Instant startedAt, boolean complete,
        List<ObservedRoleBinding> bindings) {

    public NamespaceReading {
        Objects.requireNonNull(clusterUid, "clusterUid");
        Objects.requireNonNull(namespace, "namespace");
        Objects.requireNonNull(startedAt, "startedAt");
        bindings = List.copyOf(bindings);
    }

    /** The evidence for {@link Condition#BINDING_ABSENT} and {@link Condition#NOT_RECREATED}. */
    public List<Evidence> evidence(RoleBindingDeletion operation) {
        if (!clusterUid.equals(operation.clusterUid()) || !namespace.equals(operation.namespace())) {
            return List.of(new Evidence(Condition.BINDING_ABSENT, Status.UNDETERMINED, startedAt),
                    new Evidence(Condition.NOT_RECREATED, Status.UNDETERMINED, startedAt));
        }
        boolean there = bindings.stream().anyMatch(b -> b.uid().equals(operation.uid()));
        boolean again = bindings.stream().anyMatch(b -> b.name().equals(operation.name()) && givesTheSame(b, operation));
        return List.of(new Evidence(Condition.BINDING_ABSENT, status(there), startedAt),
                new Evidence(Condition.NOT_RECREATED, status(again), startedAt));
    }

    private Status status(boolean violated) {
        return violated ? Status.VIOLATED : complete ? Status.SATISFIED : Status.UNDETERMINED;
    }

    /** Whether the binding gives the approved role to the approved ServiceAccount, alone or with others. */
    private static boolean givesTheSame(ObservedRoleBinding b, RoleBindingDeletion operation) {
        return b.roleApiGroup().equals(PreconditionCheck.RBAC) && b.roleKind().equals(operation.roleKind().kubernetes())
                && b.roleName().equals(operation.roleName())
                && b.subjects().stream().anyMatch(s -> s.kind().equals("ServiceAccount") && s.apiGroup().isEmpty()
                        && s.namespace().equals(operation.serviceAccountNamespace()) && s.name().equals(operation.serviceAccountName()));
    }
}
