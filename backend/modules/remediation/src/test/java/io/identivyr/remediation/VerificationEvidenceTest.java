package io.identivyr.remediation;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatIllegalArgumentException;

import io.identivyr.approval.RoleBindingDeletion;
import io.identivyr.remediation.ObservedRoleBinding.Subject;
import io.identivyr.remediation.RolePermissions.Answer;
import io.identivyr.remediation.RolePermissions.Gap;
import io.identivyr.remediation.RolePermissions.Rule;
import io.identivyr.remediation.VerificationResult.Condition;
import io.identivyr.remediation.VerificationResult.Evidence;
import io.identivyr.remediation.VerificationResult.Outcome;
import io.identivyr.remediation.VerificationResult.Status;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.stream.Collectors;
import java.util.stream.IntStream;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/** From a new reading and from the cluster's answers to the outcome (ADR-054). */
class VerificationEvidenceTest {

    private static final Subject ACCOUNT = new Subject("", "ServiceAccount", "ci", "deployer");
    private static final Instant SETTLED = Instant.ofEpochSecond(2_000);
    private static final RoleBindingDeletion OPERATION = new RoleBindingDeletion(UUID.randomUUID(), "person-1",
            "spiffe://identivyr.lab/executor/kubernetes", "G03:1", "kubernetes-lab", "cluster-1", "payments", "deploy", "uid-1",
            RoleBindingDeletion.RoleKind.CLUSTER_ROLE, "edit", "ci", "deployer", Instant.ofEpochSecond(1_000),
            Instant.ofEpochSecond(9_000));
    private static final RolePermissions PERMISSIONS = RolePermissions.of(List.of(
            new Rule(List.of("", "apps"), List.of("pods", "pods/log"), List.of("get"), List.of())));

    // --- V1: a new reading ------------------------------------------------------------------------------

    @Test
    void theBindingIsGoneOnlyIfEverythingWasRead() {
        assertThat(v1(reading(true))).containsExactly(Status.SATISFIED, Status.SATISFIED);
        assertThat(v1(reading(false))).containsExactly(Status.UNDETERMINED, Status.UNDETERMINED);
        ObservedRoleBinding unrelated = binding("uid-2", "other", "ClusterRole", "edit", ACCOUNT);
        assertThat(v1(reading(true, unrelated))).containsExactly(Status.SATISFIED, Status.SATISFIED);
    }

    @Test
    void theApprovedBindingIsStillThereWhateverIsMissing() {
        for (boolean complete : new boolean[] {true, false}) {
            assertThat(v1(reading(complete, binding("uid-1", "deploy", "ClusterRole", "edit", ACCOUNT))))
                    .containsExactly(Status.VIOLATED, Status.VIOLATED);
        }
        // Changed since, but the same object.
        assertThat(v1(reading(true, binding("uid-1", "deploy", "Role", "edit", ACCOUNT)))).startsWith(Status.VIOLATED);
    }

    @Test
    @DisplayName("Gate 3: a binding made again violates only if it gives the same role to the same ServiceAccount")
    void recreated() {
        Subject other = new Subject("", "ServiceAccount", "ci", "other");
        assertThat(v1(reading(true, binding("uid-2", "deploy", "ClusterRole", "edit", ACCOUNT))))
                .containsExactly(Status.SATISFIED, Status.VIOLATED);
        assertThat(v1(reading(false, binding("uid-2", "deploy", "ClusterRole", "edit", other, ACCOUNT))))
                .containsExactly(Status.UNDETERMINED, Status.VIOLATED);
        for (ObservedRoleBinding different : List.of(binding("uid-2", "deploy", "Role", "edit", ACCOUNT),
                binding("uid-2", "deploy", "ClusterRole", "view", ACCOUNT), binding("uid-2", "deploy", "ClusterRole", "edit", other),
                binding("uid-2", "deploy", "ClusterRole", "edit", new Subject("", "ServiceAccount", "payments", "deployer")),
                binding("uid-2", "deploy", "ClusterRole", "edit", new Subject("rbac.authorization.k8s.io", "User", "", "deployer")),
                binding("uid-2", "deploy", "ClusterRole", "edit"))) {
            assertThat(v1(reading(true, different))).as(different.toString()).containsExactly(Status.SATISFIED, Status.SATISFIED);
        }
    }

    @Test
    void aReadingOfAnotherPlaceSaysNothing() {
        ObservedRoleBinding there = binding("uid-1", "deploy", "ClusterRole", "edit", ACCOUNT);
        assertThat(statuses(new NamespaceReading("cluster-2", "payments", SETTLED, true, List.of(there)).evidence(OPERATION)))
                .containsExactly(Status.UNDETERMINED, Status.UNDETERMINED);
        assertThat(statuses(new NamespaceReading("cluster-1", "ci", SETTLED, true, List.of()).evidence(OPERATION)))
                .containsExactly(Status.UNDETERMINED, Status.UNDETERMINED);
    }

    // --- V2: the cluster's answers ----------------------------------------------------------------------

    @Test
    void everyPermissionOfTheRoleIsAsked() {
        assertThat(PERMISSIONS.gaps()).isEmpty();
        assertThat(PERMISSIONS.questions()).containsExactly(new AccessQuestion("", "pods", "", "get", ""),
                new AccessQuestion("", "pods", "log", "get", ""), new AccessQuestion("apps", "pods", "", "get", ""),
                new AccessQuestion("apps", "pods", "log", "get", ""));
        RolePermissions named = RolePermissions.of(List.of(
                new Rule(List.of(""), List.of("secrets"), List.of("get", "list"), List.of("a", "b")),
                new Rule(List.of(""), List.of("secrets"), List.of("get"), List.of("a"))));
        assertThat(named.questions()).containsExactly(new AccessQuestion("", "secrets", "", "get", "a"),
                new AccessQuestion("", "secrets", "", "get", "b"), new AccessQuestion("", "secrets", "", "list", "a"),
                new AccessQuestion("", "secrets", "", "list", "b"));
        assertThat(named.gaps()).isEmpty();
    }

    @Test
    void whatCannotBeAskedIsAGap() {
        for (Rule wildcard : List.of(new Rule(List.of("*"), List.of("pods"), List.of("get"), List.of()),
                new Rule(List.of(""), List.of("*/scale"), List.of("get"), List.of()),
                new Rule(List.of(""), List.of("pods"), List.of("*"), List.of()))) {
            RolePermissions p = RolePermissions.of(List.of(wildcard));
            assertThat(p.gaps()).containsExactly(Gap.WILDCARD);
            assertThat(p.questions()).hasSize(1);
        }
        assertThat(RolePermissions.of(List.of()).gaps()).containsExactly(Gap.NOTHING_TO_ASK);
        assertThat(RolePermissions.of(List.of(new Rule(List.of(), List.of(), List.of("get"), List.of()))).gaps())
                .containsExactly(Gap.NOTHING_TO_ASK);
        RolePermissions strange = RolePermissions.of(List.of(new Rule(List.of(""), List.of("pods"), List.of("gèt", "get"), List.of())));
        assertThat(strange.gaps()).containsExactly(Gap.NOT_EXPRESSIBLE);
        assertThat(strange.questions()).hasSize(1);
    }

    @Test
    void fiftyQuestionsAreAskedAndNoMore() {
        List<String> fifty = IntStream.range(0, 50).mapToObj(i -> "r" + (100 + i)).toList();
        assertThat(RolePermissions.of(List.of(new Rule(List.of(""), fifty, List.of("get"), List.of()))).gaps()).isEmpty();
        List<String> more = new ArrayList<>(fifty);
        more.addFirst("r999");
        RolePermissions p = RolePermissions.of(List.of(new Rule(List.of(""), more, List.of("get"), List.of())));
        assertThat(p.gaps()).containsExactly(Gap.TOO_MANY);
        assertThat(p.questions()).hasSize(50).noneMatch(q -> q.resource().equals("r999"));
    }

    @Test
    void theOutcomeFollowsTheAnswers() {
        NamespaceReading gone = reading(true);
        assertThat(outcome(gone, PERMISSIONS, all(PERMISSIONS, Answer.DENIED), SETTLED)).isEqualTo(Outcome.VERIFIED);
        assertThat(outcome(gone, PERMISSIONS, Map.of(), SETTLED)).isEqualTo(Outcome.PARTIALLY_VERIFIED);
        for (AccessQuestion q : PERMISSIONS.questions()) {
            Map<AccessQuestion, Answer> answers = all(PERMISSIONS, Answer.DENIED);
            answers.put(q, Answer.UNKNOWN);
            assertThat(outcome(gone, PERMISSIONS, answers, SETTLED)).isEqualTo(Outcome.PARTIALLY_VERIFIED);
            answers.put(q, Answer.ALLOWED);
            assertThat(outcome(gone, PERMISSIONS, answers, SETTLED)).isEqualTo(Outcome.NOT_SATISFIED);
        }
        // Asked, or read, before the outcome of the attempt: it says nothing about the effect.
        assertThat(outcome(gone, PERMISSIONS, all(PERMISSIONS, Answer.DENIED), SETTLED.minusSeconds(1))).isEqualTo(Outcome.PARTIALLY_VERIFIED);
        NamespaceReading before = new NamespaceReading("cluster-1", "payments", SETTLED.minusSeconds(1), true, List.of());
        assertThat(outcome(before, PERMISSIONS, all(PERMISSIONS, Answer.DENIED), SETTLED)).isEqualTo(Outcome.UNKNOWN);
        assertThat(outcome(reading(false), PERMISSIONS, all(PERMISSIONS, Answer.DENIED), SETTLED)).isEqualTo(Outcome.UNKNOWN);
    }

    @Test
    void aGapNeverBecomesVerifiedButAYesStillCounts() {
        RolePermissions wildcard = RolePermissions.of(List.of(new Rule(List.of(""), List.of("*"), List.of("get"), List.of())));
        assertThat(outcome(reading(true), wildcard, all(wildcard, Answer.DENIED), SETTLED)).isEqualTo(Outcome.PARTIALLY_VERIFIED);
        assertThat(outcome(reading(true), wildcard, all(wildcard, Answer.ALLOWED), SETTLED)).isEqualTo(Outcome.NOT_SATISFIED);
        assertThat(outcome(reading(true), PERMISSIONS.with(Gap.RULES_CHANGED), all(PERMISSIONS, Answer.DENIED), SETTLED))
                .isEqualTo(Outcome.PARTIALLY_VERIFIED);
        assertThat(PERMISSIONS.with(Gap.WILDCARD).with(Gap.RULES_CHANGED).gaps()).containsExactlyInAnyOrder(Gap.WILDCARD, Gap.RULES_CHANGED);
        assertThat(outcome(reading(true), RolePermissions.unknown(), Map.of(), SETTLED)).isEqualTo(Outcome.PARTIALLY_VERIFIED);
        RolePermissions nothing = RolePermissions.of(List.of());
        assertThat(outcome(reading(true), nothing, Map.of(), SETTLED)).isEqualTo(Outcome.PARTIALLY_VERIFIED);
    }

    @Test
    void valuesAreChecked() {
        AccessQuestion a = new AccessQuestion("", "a", "", "get", "");
        AccessQuestion b = new AccessQuestion("", "b", "", "get", "");
        for (List<AccessQuestion> bad : List.of(List.of(b, a), List.of(a, a), List.<AccessQuestion>of())) {
            assertThatIllegalArgumentException().isThrownBy(() -> new RolePermissions(bad, java.util.Set.of()));
        }
        for (String bad : new String[] {"", "a b", "é", "x".repeat(254)}) {
            assertThatIllegalArgumentException().isThrownBy(() -> new AccessQuestion("", bad, "", "get", ""));
            assertThatIllegalArgumentException().isThrownBy(() -> new AccessQuestion("", "pods", "", bad, ""));
        }
        assertThat(new AccessQuestion("", "x".repeat(253), "", "get", "").resource()).hasSize(253);
    }

    // ----------------------------------------------------------------------------------------------------

    private static NamespaceReading reading(boolean complete, ObservedRoleBinding... bindings) {
        return new NamespaceReading("cluster-1", "payments", SETTLED, complete, List.of(bindings));
    }

    private static ObservedRoleBinding binding(String uid, String name, String roleKind, String roleName, Subject... subjects) {
        return new ObservedRoleBinding("cluster-1", "payments", name, uid, "", "rbac.authorization.k8s.io", roleKind, roleName,
                List.of(subjects));
    }

    private static List<Status> v1(NamespaceReading reading) {
        List<Evidence> evidence = reading.evidence(OPERATION);
        assertThat(evidence).extracting(Evidence::condition).containsExactly(Condition.BINDING_ABSENT, Condition.NOT_RECREATED);
        return statuses(evidence);
    }

    private static List<Status> statuses(List<Evidence> evidence) {
        return evidence.stream().map(Evidence::status).toList();
    }

    private static Map<AccessQuestion, Answer> all(RolePermissions permissions, Answer answer) {
        return permissions.questions().stream().collect(Collectors.toMap(q -> q, q -> answer, (x, y) -> x, java.util.HashMap::new));
    }

    private static Outcome outcome(NamespaceReading reading, RolePermissions permissions, Map<AccessQuestion, Answer> answers, Instant askedAt) {
        List<Evidence> evidence = new ArrayList<>(reading.evidence(OPERATION));
        evidence.addAll(permissions.evidence(answers, askedAt));
        return VerificationResult.of(SETTLED, evidence).outcome();
    }

    @Test
    void aRuleOnNamesLeavesAPartOfAPermissionWithoutAName() {
        RolePermissions asked = RolePermissions.of(List.of(new Rule(List.of("apps"), List.of("deployments", "deployments/scale"), List.of("get"), List.of())));
        for (Rule left : List.of(named("apps", "deployments", "get"), named("*", "deployments/scale", "get"), named("apps", "*", "get"),
                named("apps", "*/scale", "get"), named("apps", "deployments", "*"))) {
            assertThat(asked.partlyGivenByName(List.of(named("", "pods", "get"), left))).as(left.toString()).isTrue();
        }
        for (Rule other : List.of(named("", "deployments", "get"), named("apps", "deployments/status", "get"), named("apps", "*/status", "get"),
                named("apps", "deployments", "list"), named("apps", "daemonsets", "get"),
                new Rule(List.of("apps"), List.of("deployments"), List.of("get"), List.of()))) {
            assertThat(asked.partlyGivenByName(List.of(other))).as(other.toString()).isFalse();
        }
        RolePermissions one = RolePermissions.of(List.of(named("apps", "deployments", "get")));
        assertThat(one.partlyGivenByName(List.of(named("apps", "deployments", "get")))).as("the question has the name").isFalse();
    }

    private static Rule named(String group, String resource, String verb) {
        return new Rule(List.of(group), List.of(resource), List.of(verb), List.of("web"));
    }
}
