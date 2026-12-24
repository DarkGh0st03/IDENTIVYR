package io.identivyr.remediation;

import static io.identivyr.remediation.ExecutionState.ABANDONED;
import static io.identivyr.remediation.ExecutionState.APPLIED;
import static io.identivyr.remediation.ExecutionState.APPLYING;
import static io.identivyr.remediation.ExecutionState.CLAIMED;
import static io.identivyr.remediation.ExecutionState.FOUND_ABSENT;
import static io.identivyr.remediation.ExecutionState.NOT_APPLIED;
import static io.identivyr.remediation.ExecutionState.PRECONDITION_CHANGED;
import static io.identivyr.remediation.ExecutionState.REFUSED;
import static io.identivyr.remediation.ExecutionState.UNKNOWN;
import static org.assertj.core.api.Assertions.assertThat;

import io.identivyr.approval.AttemptOutcome;
import io.identivyr.approval.RoleBindingDeletion;
import io.identivyr.remediation.ObservedRoleBinding.Subject;
import io.identivyr.remediation.PreconditionCheck.Changed;
import io.identivyr.remediation.PreconditionCheck.Difference;
import io.identivyr.remediation.VerificationResult.Condition;
import io.identivyr.remediation.VerificationResult.Evidence;
import io.identivyr.remediation.VerificationResult.Outcome;
import io.identivyr.remediation.VerificationResult.Status;
import java.time.Instant;
import java.util.ArrayList;
import java.util.EnumSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

class RemediationRulesTest {

    private static final String CLUSTER = "cluster-1";
    private static final Subject ACCOUNT = new Subject("", "ServiceAccount", "ci", "deployer");
    private static final Instant SETTLED = Instant.ofEpochSecond(2_000);
    private static final RoleBindingDeletion OPERATION = new RoleBindingDeletion(UUID.randomUUID(), "person-1",
            "spiffe://identivyr.lab/executor/kubernetes", "G03:1", "kubernetes-lab", CLUSTER, "payments", "deploy", "uid-1",
            RoleBindingDeletion.RoleKind.CLUSTER_ROLE, "edit", "ci", "deployer", Instant.ofEpochSecond(1_000),
            Instant.ofEpochSecond(9_000));

    // --- Attempts -------------------------------------------------------------------------------

    @Test
    @DisplayName("The state machine allows exactly the documented steps")
    void transitions() {
        Map<ExecutionState, Set<ExecutionState>> allowed = Map.of(
                CLAIMED, EnumSet.of(APPLYING, FOUND_ABSENT, PRECONDITION_CHANGED, REFUSED, NOT_APPLIED, UNKNOWN),
                APPLYING, EnumSet.of(APPLIED, FOUND_ABSENT, PRECONDITION_CHANGED, NOT_APPLIED, UNKNOWN),
                UNKNOWN, EnumSet.of(FOUND_ABSENT, PRECONDITION_CHANGED, NOT_APPLIED, ABANDONED),
                NOT_APPLIED, EnumSet.of(CLAIMED, ABANDONED));
        for (ExecutionState from : ExecutionState.values()) {
            for (ExecutionState to : ExecutionState.values()) {
                assertThat(from.mayBecome(to)).as("%s -> %s", from, to)
                        .isEqualTo(allowed.getOrDefault(from, Set.of()).contains(to));
            }
        }
    }

    @Test
    @DisplayName("ST20: after a restart, what was in progress is unknown and must be observed before anything else")
    void restart() {
        for (ExecutionState state : ExecutionState.values()) {
            boolean inProgress = state == CLAIMED || state == APPLYING;
            assertThat(state.afterRestart()).isEqualTo(inProgress ? UNKNOWN : state);
            if (inProgress || state == UNKNOWN) {
                assertThat(ExecutionState.next(Optional.of(state), 1, 3)).isEqualTo(ExecutionState.Next.OBSERVE);
            }
        }
    }

    @Test
    @DisplayName("ST07, ST19: a finished operation is never attempted again, an unknown one is observed first, attempts are limited")
    void nextStep() {
        assertThat(ExecutionState.next(Optional.empty(), 0, 3)).isEqualTo(ExecutionState.Next.ATTEMPT);
        for (ExecutionState done : List.of(APPLIED, FOUND_ABSENT, PRECONDITION_CHANGED, REFUSED)) {
            assertThat(ExecutionState.next(Optional.of(done), 1, 3)).isEqualTo(ExecutionState.Next.REPORT_RECORDED);
        }
        assertThat(ExecutionState.next(Optional.of(NOT_APPLIED), 2, 3)).isEqualTo(ExecutionState.Next.ATTEMPT);
        assertThat(ExecutionState.next(Optional.of(NOT_APPLIED), 3, 3)).isEqualTo(ExecutionState.Next.MANUAL_REVIEW);
        assertThat(ExecutionState.next(Optional.of(ABANDONED), 1, 3)).isEqualTo(ExecutionState.Next.MANUAL_REVIEW);
    }

    @Test
    @DisplayName("A state reports its own outcome, and an operation in progress or abandoned reports none")
    void outcomes() {
        for (AttemptOutcome outcome : AttemptOutcome.values()) {
            assertThat(ExecutionState.valueOf(outcome.name()).outcome()).contains(outcome);
        }
        assertThat(List.of(CLAIMED, APPLYING, ABANDONED)).allMatch(s -> s.outcome().isEmpty());
    }

    // --- Preconditions --------------------------------------------------------------------------

    @Test
    @DisplayName("SR-022: an unchanged binding gives the values the deletion must carry")
    void preconditionsHold() {
        assertThat(check(binding("uid-1", "ClusterRole", "edit", ACCOUNT)))
                .isEqualTo(new PreconditionCheck.Holds("uid-1", "77"));
    }

    @Test
    @DisplayName("ST10: any difference from what was approved blocks the deletion")
    void preconditionsChanged() {
        assertThat(check(binding("uid-2", "ClusterRole", "edit", ACCOUNT))).isEqualTo(changed(Difference.REPLACED));
        assertThat(check(binding("uid-1", "Role", "edit", ACCOUNT))).isEqualTo(changed(Difference.ROLE));
        assertThat(check(binding("uid-1", "ClusterRole", "view", ACCOUNT))).isEqualTo(changed(Difference.ROLE));
        assertThat(check(binding("uid-1", "ClusterRole", "edit"))).isEqualTo(changed(Difference.SUBJECTS));
        for (Subject other : List.of(new Subject("", "ServiceAccount", "ci", "other"),
                new Subject("", "ServiceAccount", "other", "deployer"),
                new Subject("rbac.authorization.k8s.io", "User", "", "deployer"),
                new Subject("rbac.authorization.k8s.io", "ServiceAccount", "ci", "deployer"))) {
            assertThat(check(binding("uid-1", "ClusterRole", "edit", other))).isEqualTo(changed(Difference.SUBJECTS));
            assertThat(check(binding("uid-1", "ClusterRole", "edit", ACCOUNT, other))).isEqualTo(changed(Difference.SUBJECTS));
        }
        assertThat(check(binding("uid-1", "ClusterRole", "edit", ACCOUNT, ACCOUNT))).isEqualTo(changed(Difference.SUBJECTS));
        assertThat(check(new ObservedRoleBinding(CLUSTER, "payments", "deploy", "uid-1", "77", "other.example", "ClusterRole",
                "edit", List.of(ACCOUNT)))).isEqualTo(changed(Difference.ROLE));
        assertThat(check(new ObservedRoleBinding(CLUSTER, "other", "deploy", "uid-1", "77", PreconditionCheck.RBAC, "ClusterRole",
                "edit", List.of(ACCOUNT)))).isEqualTo(changed(Difference.LOCATION));
        assertThat(check(new ObservedRoleBinding(CLUSTER, "payments", "other", "uid-1", "77", PreconditionCheck.RBAC, "ClusterRole",
                "edit", List.of(ACCOUNT)))).isEqualTo(changed(Difference.LOCATION));
        assertThat(check(new ObservedRoleBinding("cluster-2", "payments", "deploy", "uid-1", "77", PreconditionCheck.RBAC,
                "ClusterRole", "edit", List.of(ACCOUNT)))).isEqualTo(changed(Difference.CLUSTER));
        assertThat(check(binding("uid-2", "Role", "edit"))).isEqualTo(
                new Changed(EnumSet.of(Difference.REPLACED, Difference.ROLE, Difference.SUBJECTS)));
    }

    @Test
    @DisplayName("Absent only on the approved cluster: another cluster without the binding proves nothing")
    void absent() {
        assertThat(PreconditionCheck.evaluate(OPERATION, CLUSTER, Optional.empty())).isEqualTo(new PreconditionCheck.Absent());
        assertThat(PreconditionCheck.evaluate(OPERATION, "cluster-2", Optional.empty())).isEqualTo(changed(Difference.CLUSTER));
        assertThat(PreconditionCheck.evaluate(OPERATION, null, Optional.empty())).isEqualTo(changed(Difference.CLUSTER));
    }

    @Test
    @DisplayName("After a lost answer, a new binding with the approved name proves that the approved one is gone, not that nothing was changed")
    void settlingAnUnknownAttempt() {
        assertThat(PreconditionCheck.settleUnknown(check(binding("uid-1", "ClusterRole", "edit", ACCOUNT)))).isEqualTo(NOT_APPLIED);
        assertThat(PreconditionCheck.settleUnknown(new PreconditionCheck.Absent())).isEqualTo(FOUND_ABSENT);
        assertThat(PreconditionCheck.settleUnknown(check(binding("uid-2", "ClusterRole", "edit", ACCOUNT)))).isEqualTo(FOUND_ABSENT);
        assertThat(PreconditionCheck.settleUnknown(check(binding("uid-2", "Role", "view")))).isEqualTo(FOUND_ABSENT);
        assertThat(PreconditionCheck.settleUnknown(check(binding("uid-1", "ClusterRole", "edit")))).isEqualTo(PRECONDITION_CHANGED);
        for (Difference elsewhere : List.of(Difference.CLUSTER, Difference.LOCATION)) {
            assertThat(PreconditionCheck.settleUnknown(new Changed(EnumSet.of(elsewhere, Difference.REPLACED)))).isEqualTo(UNKNOWN);
        }
    }

    // --- Verification ---------------------------------------------------------------------------

    @Test
    @DisplayName("Every combination of the three conditions: verified only if all are satisfied")
    void combinations() {
        for (Status a : Status.values()) {
            for (Status b : Status.values()) {
                for (Status c : Status.values()) {
                    List<Status> all = List.of(a, b, c);
                    Outcome expected = all.contains(Status.VIOLATED) ? Outcome.NOT_SATISFIED
                            : !all.contains(Status.UNDETERMINED) ? Outcome.VERIFIED
                            : a == Status.SATISFIED ? Outcome.PARTIALLY_VERIFIED : Outcome.UNKNOWN;
                    assertThat(VerificationResult.of(SETTLED, List.of(at(Condition.BINDING_ABSENT, a, 0),
                            at(Condition.NOT_RECREATED, b, 0), at(Condition.ACCESS_REMOVED, c, 0))).outcome())
                            .as("%s", all).isEqualTo(expected);
                }
            }
        }
    }

    @Test
    @DisplayName("ST18: no evidence is unknown; evidence from before the deletion is not evidence")
    void missingAndOldEvidence() {
        assertThat(VerificationResult.of(SETTLED, List.of()).outcome()).isEqualTo(Outcome.UNKNOWN);
        List<Evidence> old = new ArrayList<>();
        List<Evidence> fresh = new ArrayList<>();
        for (Condition c : Condition.values()) {
            old.add(at(c, Status.SATISFIED, -1));
            fresh.add(at(c, Status.SATISFIED, 0));
        }
        assertThat(VerificationResult.of(SETTLED, old).outcome()).isEqualTo(Outcome.UNKNOWN);
        assertThat(VerificationResult.of(SETTLED, fresh).outcome()).isEqualTo(Outcome.VERIFIED);
        fresh.removeLast();
        assertThat(VerificationResult.of(SETTLED, fresh).statuses()).containsEntry(Condition.ACCESS_REMOVED, Status.UNDETERMINED);
        assertThat(VerificationResult.of(SETTLED, fresh).outcome()).isEqualTo(Outcome.PARTIALLY_VERIFIED);
    }

    @Test
    @DisplayName("ST17: one permission still allowed is enough to deny success, in any order")
    void residualAccess() {
        for (List<Status> reviews : List.of(List.of(Status.SATISFIED, Status.VIOLATED), List.of(Status.VIOLATED, Status.SATISFIED),
                List.of(Status.UNDETERMINED, Status.VIOLATED), List.of(Status.VIOLATED, Status.UNDETERMINED))) {
            assertThat(access(reviews)).isEqualTo(Status.VIOLATED);
        }
        assertThat(access(List.of(Status.SATISFIED, Status.UNDETERMINED))).isEqualTo(Status.UNDETERMINED);
        assertThat(access(List.of(Status.UNDETERMINED, Status.SATISFIED))).isEqualTo(Status.UNDETERMINED);
        assertThat(access(List.of(Status.SATISFIED, Status.SATISFIED))).isEqualTo(Status.SATISFIED);
    }

    private static Status access(List<Status> reviews) {
        return VerificationResult.of(SETTLED, reviews.stream().map(s -> at(Condition.ACCESS_REMOVED, s, 1)).toList())
                .statuses().get(Condition.ACCESS_REMOVED);
    }

    private static Evidence at(Condition condition, Status status, int secondsAfter) {
        return new Evidence(condition, status, SETTLED.plusSeconds(secondsAfter));
    }

    private static PreconditionCheck.Result check(ObservedRoleBinding binding) {
        return PreconditionCheck.evaluate(OPERATION, CLUSTER, Optional.of(binding));
    }

    private static Changed changed(Difference difference) {
        return new Changed(Set.of(difference));
    }

    private static ObservedRoleBinding binding(String uid, String roleKind, String roleName, Subject... subjects) {
        return new ObservedRoleBinding(CLUSTER, "payments", "deploy", uid, "77", PreconditionCheck.RBAC, roleKind, roleName,
                List.of(subjects));
    }
}
