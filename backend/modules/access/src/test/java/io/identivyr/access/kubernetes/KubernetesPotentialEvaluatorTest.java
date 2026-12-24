package io.identivyr.access.kubernetes;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatIllegalArgumentException;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.identivyr.access.AccessEvaluator;
import io.identivyr.access.AccessQuery;
import io.identivyr.access.AccessResult;
import io.identivyr.access.AccessResult.Confirmed;
import io.identivyr.access.AccessResult.Currency;
import io.identivyr.access.AccessResult.Denied;
import io.identivyr.access.AccessResult.Layer;
import io.identivyr.access.AccessResult.Outcome;
import io.identivyr.access.AccessResult.Potential;
import io.identivyr.access.AccessResult.Unknown;
import io.identivyr.access.Condition;
import io.identivyr.access.EvaluationProvenance;
import io.identivyr.access.EvaluationRefusedException;
import io.identivyr.access.Reason;
import io.identivyr.access.Witness.Step;
import io.identivyr.access.Witness.StepKind;
import io.identivyr.access.inverse.InverseChecks;
import io.identivyr.access.kubernetes.GoldenCases.Binding;
import io.identivyr.access.kubernetes.GoldenCases.Rbac;
import io.identivyr.access.kubernetes.GoldenCases.Role;
import io.identivyr.access.kubernetes.GoldenCases.Rule;
import io.identivyr.access.kubernetes.potential.KubernetesPotentialEvaluator;
import io.identivyr.observation.projection.Projection.Applicability;
import io.identivyr.observation.projection.Projection.EntryResult;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.stream.Stream;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

/** One step to an access of Kubernetes: what is one, what looks like one and is not, and what an answer says of the rest. */
class KubernetesPotentialEvaluatorTest {

    private static final String READER = "system:serviceaccount:a:reader";
    private static final Optional<Set<String>> NO_GROUPS = Optional.of(Set.of());
    private static final KubernetesRequest SECRET = KubernetesRequest.resource("get", "", "secrets", null, "b", "n");
    private static final List<String> NOT_MODELLED = List.of("account-or-namespace-not-observed", "bind", "change-of-a-workload",
            "client-certificate-for-another-identity", "constrained-impersonation", "creation-of-a-workload", "ephemeral-container-in-a-running-pod", "escalate",
            "exec-in-a-running-pod", "impersonation-of-a-user-or-group", "more-than-one-step", "node-proxy", "token-already-issued", "token-in-a-secret",
            "token-request");

    private final List<Role> roles = new ArrayList<>();
    private final List<Rule> rules = new ArrayList<>();
    private final List<Binding> bindings = new ArrayList<>();

    /** In a namespace, or everywhere if there is none, somebody may do this. */
    private String grant(String kind, String who, String namespace, String verb, String resource, String... names) {
        String name = "r" + roles.size();
        Role role = new Role(namespace == null ? "ClusterRole" : "Role", namespace, name);
        roles.add(role);
        rules.add(new Rule(role, Set.of(verb), Set.of("core"), Set.of(resource), Set.of(names), Set.of()));
        String[] account = kind.equals("ServiceAccount") ? who.split("/") : new String[] {null, who};
        bindings.add(new Binding(namespace == null ? "ClusterRoleBinding" : "RoleBinding", namespace, name, role.kind(), name, kind, account[0], account[1]));
        return RbacWorld.typed(bindings.getLast());
    }

    /** a/reader has the access; it, a/other and b/reader exist, and every list is complete. */
    private RbacWorld world() {
        grant("ServiceAccount", "a/reader", "b", "get", "secrets");
        return withoutAccess();
    }

    private RbacWorld withoutAccess() {
        return new RbacWorld(new Rbac(roles, rules, bindings), "a", "b").account("a", "reader").account("a", "other").account("b", "reader")
                .accounts(EntryResult.COMPLETE_ELIGIBLE, "a", "b");
    }

    private static AccessResult ask(RbacWorld w, String user, Optional<Set<String>> groups, KubernetesRequest q) {
        return KubernetesPotentialPropertiesTest.ask(new KubernetesPotentialEvaluator(), w.facts(), user, groups, q);
    }

    private static AccessResult ask(RbacWorld w) {
        return ask(w, "dev", NO_GROUPS, SECRET);
    }

    private static List<String> undecided(AccessResult a) {
        return a.reasons().stream().filter(r -> r.code().equals("step-not-decided")).map(Reason::detail).toList();
    }

    // --- The two steps ---------------------------------------------------------------------------------------

    @Test
    @DisplayName("Who can create pods beside an account that has the access could take it, if the pod is admitted and runs")
    void createPodAs() {
        grant("User", "dev", "a", "create", "pods");
        Potential p = (Potential) ask(world());
        assertThat(p.layer()).isEqualTo(Layer.L1);
        assertThat(p.openPreconditions()).containsExactlyInAnyOrder(Condition.of("pod-admitted", READER), Condition.of("pod-runs", READER),
                Condition.of("service-account-exists", READER));
        assertThat(p.definitive()).isFalse();
        assertThat(p.provenance().evaluator()).isEqualTo("kubernetes-rbac-potential");
        List<Step> steps = p.enabling().steps();
        Step change = steps.stream().filter(s -> s.kind() == StepKind.IDENTITY_SWITCH).reduce((x, y) -> {
            throw new AssertionError("more than one step");
        }).orElseThrow();
        assertThat(change.name()).isEqualTo("create-pod-as");
        assertThat(change.to().nativeId()).isEqualTo(READER);
        assertThat(change.applicability()).isEqualTo(Applicability.UNCERTAIN);
        assertThat(steps.getFirst().from().nativeId()).isEqualTo("dev");
        // What allows the step comes before it, what the account has after it.
        int at = steps.indexOf(change);
        assertThat(steps.subList(0, at)).extracting(s -> s.to().nativeId()).anyMatch(id -> id.startsWith("r-Role-a-"));
        assertThat(steps.subList(at + 1, steps.size())).extracting(s -> s.to().nativeId()).anyMatch(id -> id.startsWith("r-Role-b-"));
    }

    @Test
    @DisplayName("Who may impersonate an account that has the access could take it, if the groups it asks for may be impersonated too")
    void impersonate() {
        grant("User", "dev", "a", "impersonate", "serviceaccounts", "reader");
        Potential p = (Potential) ask(world());
        assertThat(p.openPreconditions()).containsExactly(Condition.of("requested-groups-impersonable", READER));
        assertThat(p.enabling().steps()).filteredOn(s -> s.kind() == StepKind.IDENTITY_SWITCH).extracting(Step::name)
                .containsExactly("impersonate-service-account");
    }

    @ParameterizedTest(name = "{0} {1} in {2} for {3}: {4}")
    @CsvSource(nullValues = "-", value = {
        // The namespace of the account counts, not that of what it reads.
        "create, pods, a, -, POTENTIAL", "create, pods, b, -, DENIED", "create, pods, -, -, POTENTIAL",
        "impersonate, serviceaccounts, a, -, POTENTIAL", "impersonate, serviceaccounts, b, -, DENIED", "impersonate, serviceaccounts, -, -, POTENTIAL",
        "impersonate, serviceaccounts, a, reader, POTENTIAL", "impersonate, serviceaccounts, a, other, DENIED",
        // Neither a step nor part of one: managing, reading or owning an account, and the paths that are only named (ST16).
        "create, serviceaccounts, a, -, DENIED", "update, serviceaccounts, a, -, DENIED", "delete, serviceaccounts, a, -, DENIED",
        "get, serviceaccounts, a, -, DENIED", "create, serviceaccounts/token, a, -, DENIED", "create, pods/exec, a, -, DENIED",
        "get, pods, a, -, DENIED", "update, pods, a, -, DENIED", "impersonate, users, -, -, DENIED", "impersonate, groups, -, -, DENIED"})
    void whatIsAStep(String verb, String resource, String namespace, String name, Outcome expected) {
        grant("User", "dev", namespace, verb, resource, name == null ? new String[0] : new String[] {name});
        assertThat(ask(world()).outcome()).isEqualTo(expected);
    }

    @Test
    @DisplayName("A step works one way: the account gains nothing from who can take it, and two steps are none")
    void direction() {
        grant("User", "dev", "b", "get", "secrets");
        grant("User", "dev", "a", "create", "pods");
        assertThat(ask(withoutAccess(), READER, Optional.empty(), SECRET).outcome()).isEqualTo(Outcome.DENIED);

        roles.clear();
        rules.clear();
        bindings.clear();
        grant("User", "dev", "a", "impersonate", "serviceaccounts", "other");
        grant("ServiceAccount", "a/other", "a", "impersonate", "serviceaccounts", "reader");
        RbacWorld two = world();
        assertThat(ask(two).outcome()).isEqualTo(Outcome.DENIED);
        assertThat(ask(two, "system:serviceaccount:a:other", Optional.empty(), SECRET).outcome()).isEqualTo(Outcome.POTENTIAL);
    }

    @Test
    @DisplayName("An account that may create pods beside itself gains nothing by becoming itself")
    void itself() {
        grant("ServiceAccount", "a/other", "a", "create", "pods");
        assertThat(ask(withoutAccess(), "system:serviceaccount:a:other", Optional.empty(), SECRET).outcome()).isEqualTo(Outcome.DENIED);
        String has = grant("ServiceAccount", "a/other", "b", "get", "secrets");
        RbacWorld w = withoutAccess();
        w.state(has, Applicability.UNKNOWN);
        AccessResult a = ask(w, "system:serviceaccount:a:other", Optional.empty(), SECRET);
        assertThat(a.outcome()).isEqualTo(Outcome.UNKNOWN);
        assertThat(undecided(a)).as("becoming itself is no step that could be decided").isEmpty();
    }

    @Test
    @DisplayName("An account that only a binding names could be there: POTENTIAL, and that it exists is open (M2-T28)")
    void accountThatDoesNotExist() {
        grant("User", "dev", "a", "create", "pods");
        grant("ServiceAccount", "a/ghost", "b", "get", "secrets");
        Potential p = (Potential) ask(withoutAccess());
        String ghost = "system:serviceaccount:a:ghost";
        assertThat(p.openPreconditions()).contains(Condition.of("service-account-exists", ghost));
        assertThat(p.reasons()).extracting(Reason::code).contains("service-account-not-observed");
        assertThat(ask(world()).reasons()).extracting(Reason::code).doesNotContain("service-account-not-observed");
    }

    @Test
    @DisplayName("An access that every account of a namespace has through its group is taken through any of them")
    void throughTheGroupOfTheAccounts() {
        grant("User", "dev", "a", "create", "pods");
        grant("Group", "system:serviceaccounts:a", "b", "get", "secrets");
        assertThat(ask(withoutAccess()).outcome()).isEqualTo(Outcome.POTENTIAL);
    }

    /** The step of a POTENTIAL and the account it leads to; the outcome of any other answer. */
    private static String step(AccessResult a) {
        return a instanceof Potential p ? p.enabling().steps().stream().filter(s -> s.kind() == StepKind.IDENTITY_SWITCH).map(s -> s.name() + " " + s.to().nativeId())
                .findFirst().orElseThrow() : a.outcome().name();
    }

    @ParameterizedTest(name = "{0} {1} {2}")
    @CsvSource(nullValues = "-", value = {"impersonate, users, -", "impersonate, serviceaccounts, b", "impersonate:user-info, users, -", "impersonate-on:user-info:get, users, -"})
    @DisplayName("A request carries one impersonated identity: impersonating an account is no step to an impersonation, running a pod as it is")
    void impersonationIsNoStepToAnother(String verb, String resource, String namespace) {
        grant("ServiceAccount", "a/reader", null, verb, resource);
        KubernetesRequest q = KubernetesRequest.resource(verb, "", resource, null, namespace, "bob");
        grant("User", "dev", "a", "impersonate", "serviceaccounts");
        Denied d = (Denied) ask(withoutAccess(), "dev", NO_GROUPS, q);
        assertThat(undecided(d)).isEmpty();
        grant("User", "dev", "a", "create", "pods");
        assertThat(step(ask(withoutAccess(), "dev", NO_GROUPS, q))).isEqualTo("create-pod-as " + READER);
    }

    @Test
    @DisplayName("An account that a binding names as a User is one like the others")
    void accountNamedAsAUser() {
        grant("User", "system:serviceaccount:a:ghost", "b", "get", "secrets");
        grant("User", "dev", "a", "impersonate", "serviceaccounts");
        assertThat(step(ask(withoutAccess()))).isEqualTo("impersonate-service-account system:serviceaccount:a:ghost");
    }

    @Test
    @DisplayName("Whoever may impersonate only a name that no account has gets what every account of the namespace has; a pod needs an account")
    void onlyANameThatDoesNotExist() {
        grant("Group", "system:serviceaccounts:a", "b", "get", "secrets");
        grant("User", "dev", "a", "impersonate", "serviceaccounts", "ghost2");
        AccessResult a = ask(withoutAccess());
        assertThat(step(a)).isEqualTo("impersonate-service-account system:serviceaccount:a:ghost2");
        assertThat(a.reasons()).extracting(Reason::code).contains("service-account-not-observed");

        grant("User", "ops", "b", "impersonate", "serviceaccounts", "ghost2");
        assertThat(step(ask(withoutAccess(), "ops", NO_GROUPS, SECRET))).as("another namespace, another group").isEqualTo("DENIED");
        grant("User", "sre", "a", "create", "pods");
        RbacWorld nobody = new RbacWorld(new Rbac(roles, rules, bindings), "a", "b").accounts(EntryResult.COMPLETE_ELIGIBLE, "a", "b");
        assertThat(step(ask(nobody, "sre", NO_GROUPS, SECRET))).isEqualTo("DENIED");
    }

    @ParameterizedTest
    @CsvSource({"system:serviceaccounts:a, a", "system:serviceaccounts:zz, zz", "system:serviceaccounts, a"})
    @DisplayName("Without any account, or in a namespace nobody observed, any name may be impersonated; an account that is there is told before")
    void noAccountAtAll(String group, String namespace) {
        grant("Group", group, "b", "get", "secrets");
        grant("User", "dev", null, "impersonate", "serviceaccounts");
        RbacWorld nobody = new RbacWorld(new Rbac(roles, rules, bindings), "a", "b").accounts(EntryResult.COMPLETE_ELIGIBLE, "a", "b");
        assertThat(step(ask(nobody))).isEqualTo("impersonate-service-account system:serviceaccount:" + namespace + ":any-name");
        if (namespace.equals("a")) {
            RbacWorld some = withoutAccess();
            assertThat(step(ask(some))).isEqualTo("impersonate-service-account system:serviceaccount:a:other");
            List.copyOf(some.objects.keySet()).forEach(k -> some.state(k, Applicability.UNCERTAIN));
            assertThat(step(ask(some))).as("also where nothing is contemporary").isEqualTo("impersonate-service-account system:serviceaccount:a:other");
        }
    }

    @Test
    @DisplayName("Of an account that nothing names, what is not known of either half is named")
    void notNamedAndNotKnown() {
        String has = grant("Group", "system:serviceaccounts:a", "b", "get", "secrets");
        grant("User", "dev", "a", "impersonate", "serviceaccounts", "ghost2");
        RbacWorld w = withoutAccess();
        w.state(has, Applicability.UNKNOWN);
        assertThat(undecided(ask(w))).isNotEmpty().allMatch(x -> x.startsWith("impersonate-service-account/system:serviceaccount:a:ghost2/"));
        w.accounts(EntryResult.PARTIAL, "a");
        assertThat(undecided(ask(w))).as("dev may create no pod").isNotEmpty().noneMatch(x -> x.startsWith("create-pod-as/"));
    }

    @Test
    @DisplayName("A name that no account can have is not that of an account: the server takes it for a user")
    void onlyANameThatNoAccountCanHave() {
        grant("Group", "system:serviceaccounts:a", "b", "get", "secrets");
        grant("User", "dev", "a", "impersonate", "serviceaccounts", "Not_A_Name");
        assertThat(step(ask(withoutAccess()))).isEqualTo("DENIED");
    }

    // --- Precedence and hypotheses ---------------------------------------------------------------------------

    @Test
    @DisplayName("What the subject has already is CONFIRMED, by the same witness, whatever step it could take")
    void confirmedFirst() {
        grant("User", "dev", "b", "get", "secrets");
        grant("User", "dev", null, "create", "pods");
        RbacWorld w = world();
        AccessResult a = ask(w);
        assertThat(((Confirmed) a).witness()).isEqualTo(((Confirmed) w.ask("dev", NO_GROUPS, SECRET)).witness());
    }

    @Test
    @DisplayName("A step that is certain is told although the direct access is not known, for want of the groups or of a binding")
    void potentialBeforeUnknown() {
        grant("User", "dev", "a", "create", "pods");
        RbacWorld w = world();
        assertThat(ask(w, "dev", Optional.empty(), SECRET).outcome()).isEqualTo(Outcome.POTENTIAL);
        grant("User", "someone", "b", "get", "secrets");
        RbacWorld gap = withoutAccess();
        gap.state(RbacWorld.typed(bindings.getLast()), Applicability.UNKNOWN);
        assertThat(ask(gap).outcome()).isEqualTo(Outcome.POTENTIAL);
    }

    @Test
    @DisplayName("Declared groups are supposed of the subject, and the answer says so; they are never those of the account")
    void hypotheses() {
        grant("Group", "devs", "a", "create", "pods");
        RbacWorld w = world();
        AccessResult a = ask(w, "dev", Optional.of(Set.of("devs")), SECRET);
        assertThat(a.outcome()).isEqualTo(Outcome.POTENTIAL);
        assertThat(a.conditionalOn()).containsExactly("declared-groups");
        assertThat(ask(w, "dev", Optional.empty(), SECRET).outcome()).isEqualTo(Outcome.UNKNOWN);

        roles.clear();
        rules.clear();
        bindings.clear();
        grant("User", "dev", "a", "create", "pods");
        grant("Group", "devs", "a", "get", "configmaps");
        assertThat(ask(withoutAccess(), "dev", Optional.of(Set.of("devs")), KubernetesRequest.resource("get", "", "configmaps", null, "b", "n")).outcome())
                .isEqualTo(Outcome.DENIED);
        grant("Group", "readers", "b", "get", "secrets");
        AccessResult b = ask(withoutAccess(), "dev", Optional.of(Set.of("devs")), SECRET);
        assertThat(b.outcome()).as("the account is not in readers").isEqualTo(Outcome.DENIED);
    }

    @Test
    @DisplayName("Of several steps the one with the least supposed is told, always the same")
    void preference() {
        grant("Group", "devs", "a", "create", "pods");
        grant("User", "dev", "a", "impersonate", "serviceaccounts");
        AccessResult a = ask(world(), "dev", Optional.of(Set.of("devs")), SECRET);
        assertThat(((Potential) a).enabling().steps()).extracting(Step::name).contains("impersonate-service-account");
        assertThat(a.conditionalOn()).isEmpty();
    }

    // --- What is not known -----------------------------------------------------------------------------------

    @Test
    @DisplayName("A step whose condition is not known is no step: the DENIED of the direct access stays, and names it")
    void undecidedStep() {
        String ability = grant("User", "dev", "a", "create", "pods");
        RbacWorld w = world();
        w.state(ability, Applicability.UNKNOWN);
        Denied d = (Denied) ask(w);
        assertThat(undecided(d)).isNotEmpty().allMatch(x -> x.startsWith("create-pod-as/" + READER + "/"));
        // Nothing depends on it for an access the account has not.
        assertThat(undecided(ask(w, "dev", NO_GROUPS, KubernetesRequest.resource("get", "", "nodes", null, null, "n")))).isEmpty();
    }

    @Test
    @DisplayName("With the direct access UNKNOWN too, the answer keeps its reasons and names the step beside them")
    void undecidedBoth() {
        grant("User", "dev", "a", "create", "pods");
        String has = grant("ServiceAccount", "a/reader", "b", "get", "secrets");
        RbacWorld w = withoutAccess();
        w.state(has, Applicability.UNKNOWN);
        AccessResult now = w.ask("dev", Optional.empty(), SECRET);
        Unknown u = (Unknown) ask(w, "dev", Optional.empty(), SECRET);
        assertThat(u.reasons()).containsAll(now.reasons());
        assertThat(u.residual()).isEqualTo(((Unknown) now).residual());
        assertThat(undecided(u)).isNotEmpty();
    }

    @Test
    @DisplayName("A list of accounts that is not complete is named only if an account nobody saw could have the access")
    void accountsNotObserved() {
        grant("User", "dev", "a", "create", "pods");
        grant("Group", "system:serviceaccounts:a", "b", "get", "secrets");
        RbacWorld w = new RbacWorld(new Rbac(roles, rules, bindings), "a", "b").accounts(EntryResult.PARTIAL, "a").accounts(EntryResult.COMPLETE_ELIGIBLE, "b");
        assertThat(undecided(ask(w))).isNotEmpty().allMatch(x -> x.startsWith("create-pod-as/another-account-of/a/"));
        assertThat(undecided(ask(w, "dev", NO_GROUPS, KubernetesRequest.resource("get", "", "nodes", null, null, "n")))).isEmpty();
        w.accounts(EntryResult.COMPLETE_ELIGIBLE, "a");
        assertThat(undecided(ask(w))).isEmpty();
        assertThat(w.facts().serviceAccounts().gaps()).isEmpty();
    }

    @Test
    @DisplayName("Every DENIED names what is not modelled, and a missing permission of one kind hides none of the others")
    void limits() {
        Denied d = (Denied) ask(world());
        assertThat(d.limits()).filteredOn(r -> r.code().equals("path-not-modelled")).extracting(Reason::detail).containsExactlyElementsOf(NOT_MODELLED);
        assertThat(undecided(d)).isEmpty();
        assertThat(d.currency()).contains(Currency.UNCERTAIN);
    }

    @Test
    @DisplayName("Named are at most fifty steps, and that there are more is said")
    void manyUndecided() {
        String ability = grant("User", "dev", "a", "create", "pods");
        grant("Group", "system:serviceaccounts:a", "b", "get", "secrets");
        RbacWorld w = withoutAccess();
        for (int i = 0; i < 60; i++) {
            w.account("a", "x" + i);
        }
        w.state(ability, Applicability.UNKNOWN);
        AccessResult a = ask(w);
        assertThat(undecided(a)).hasSize(50);
        assertThat(a.reasons()).contains(new Reason("more-reasons", "step-not-decided"));
    }

    // --- Accounts, bounds and provenance ---------------------------------------------------------------------

    @Test
    @DisplayName("Accounts are those observed and those a binding names, unless no account can have that name")
    void accounts() {
        for (String s : List.of("a/ghost", "a/Not_A_Name", "a/x:y", "A/x")) {
            grant("ServiceAccount", s, "b", "get", "secrets");
        }
        RbacWorld w = withoutAccess();
        w.state("k8s.service-account sa-a-other", Applicability.UNKNOWN);
        w.state("k8s.service-account sa-b-reader", Applicability.NOT_OBSERVED_IN_COMPLETE_RUN);
        assertThat(w.facts().serviceAccounts().users()).containsExactly("system:serviceaccount:a:ghost", "system:serviceaccount:a:other", READER);
        w.change("k8s.service-account sa-a-other", f -> {
            f.remove("name");
            return f;
        });
        assertThat(w.facts().serviceAccounts().users()).doesNotContain("system:serviceaccount:a:other");
        assertThat(w.facts().serviceAccounts().gaps().get("a")).extracting(Reason::code).contains("facts-not-readable");
    }

    @Test
    @DisplayName("More accounts than the bound are refused, unless the access is there anyway")
    void bound() {
        grant("User", "dev", "b", "get", "configmaps");
        KubernetesFacts facts = world().facts();
        KubernetesPotentialEvaluator two = new KubernetesPotentialEvaluator(new KubernetesRbacEvaluator(), 2);
        assertThatThrownBy(() -> KubernetesPotentialPropertiesTest.ask(two, facts, "dev", NO_GROUPS, SECRET)).isInstanceOf(EvaluationRefusedException.class)
                .hasMessageContaining("kubernetes-max-accounts");
        assertThat(KubernetesPotentialPropertiesTest.ask(two, facts, "dev", NO_GROUPS, KubernetesRequest.resource("get", "", "configmaps", null, "b", "n"))
                .outcome()).isEqualTo(Outcome.CONFIRMED);
        assertThatIllegalArgumentException().isThrownBy(() -> new KubernetesPotentialEvaluator(new KubernetesRbacEvaluator(), 0));
    }

    @Test
    @DisplayName("The names that rules are limited to count as well, where the access could be had")
    void boundOfNames() {
        grant("User", "dev", "a", "impersonate", "serviceaccounts", "x1", "x2");
        grant("User", "dev", "a", "get", "serviceaccounts", "x3");
        grant("Group", "system:serviceaccounts:b", "b", "get", "secrets");
        KubernetesFacts facts = new RbacWorld(new Rbac(roles, rules, bindings), "a", "b").accounts(EntryResult.COMPLETE_ELIGIBLE, "a", "b").facts();
        KubernetesPotentialEvaluator two = new KubernetesPotentialEvaluator(new KubernetesRbacEvaluator(), 2);
        assertThat(KubernetesPotentialPropertiesTest.ask(two, facts, "dev", NO_GROUPS, SECRET).outcome()).isEqualTo(Outcome.DENIED);
        grant("Group", "system:serviceaccounts:a", "b", "get", "secrets");
        KubernetesFacts more = new RbacWorld(new Rbac(roles, rules, bindings), "a", "b").accounts(EntryResult.COMPLETE_ELIGIBLE, "a", "b").facts();
        assertThatThrownBy(() -> KubernetesPotentialPropertiesTest.ask(two, more, "dev", NO_GROUPS, SECRET)).isInstanceOf(EvaluationRefusedException.class);
        assertThat(more.serviceAccounts().impersonable()).containsExactly("x1", "x2");
    }

    @Test
    @DisplayName("The provenance names this evaluator, and that of another one is not accepted")
    void provenance() {
        RbacWorld w = world();
        assertThatIllegalArgumentException().isThrownBy(() -> new KubernetesPotentialEvaluator().evaluate(SECRET.askedFor(RbacWorld.SOURCE, "dev"), w.facts(),
                KubernetesRbacEvaluator.provenance(RbacWorld.CONTEXT, RbacWorld.SOURCE, NO_GROUPS)));
        for (AccessResult r : Stream.of("dev", READER).map(u -> ask(w, u, u.equals("dev") ? NO_GROUPS : Optional.empty(), SECRET)).toList()) {
            assertThat(r.provenance().evaluator()).isEqualTo(KubernetesPotentialEvaluator.NAME);
            assertThat(r.provenance().evaluatorVersion()).isEqualTo(KubernetesPotentialEvaluator.VERSION);
        }
    }

    @Test
    @DisplayName("The golden cases keep their answers: a CONFIRMED stays, and only a DENIED or an UNKNOWN becomes POTENTIAL")
    void goldenCases() {
        RbacWorld w = RbacWorld.golden().accounts(EntryResult.COMPLETE_ELIGIBLE, "idv-m2-a", "idv-m2-b");
        for (var c : GoldenCases.all()) {
            AccessResult a = ask(w, c.user(), KubernetesRbacEvaluatorTest.declared(c), KubernetesRbacEvaluatorTest.request(c.request()));
            if (a.outcome() == Outcome.POTENTIAL) {
                assertThat(c.expected().name()).as("%s", c).isNotEqualTo("CONFIRMED");
            } else {
                assertThat(a.outcome().name()).as("%s", c).isEqualTo(c.expected().name());
            }
        }
    }

    @Test
    @DisplayName("Every direct question that an answer is made of counts on the work that several evaluations share")
    void sharedWork() {
        grant("User", "dev", "a", "create", "pods");
        KubernetesFacts facts = world().facts();
        KubernetesRbacEvaluator direct = new KubernetesRbacEvaluator();
        var ofUser = KubernetesRbacEvaluator.provenance(RbacWorld.CONTEXT, RbacWorld.SOURCE, NO_GROUPS);
        var ofAccount = KubernetesRbacEvaluator.provenance(RbacWorld.CONTEXT, RbacWorld.SOURCE, Optional.empty());
        long expected = work(direct, facts, "dev", SECRET, ofUser);
        for (String namespace : List.of("a", "b")) {
            expected += work(direct, facts, "dev", KubernetesRequest.resource("create", "", "pods", null, namespace, null), ofUser);
            expected += work(direct, facts, "dev", KubernetesRequest.resource("impersonate", "", "serviceaccounts", null, namespace, null), ofUser);
        }
        // Only beside the accounts of a can it create pods.
        expected += work(direct, facts, READER, SECRET, ofAccount) + work(direct, facts, "system:serviceaccount:a:other", SECRET, ofAccount);
        // The three accounts, and the one step that was found.
        expected += 3 + 20;
        assertThat(work(new KubernetesPotentialEvaluator(), facts, "dev", SECRET,
                KubernetesPotentialEvaluator.provenance(RbacWorld.CONTEXT, RbacWorld.SOURCE, NO_GROUPS))).isEqualTo(expected);
    }

    /** What one question takes from the shared work. */
    private static long work(AccessEvaluator<KubernetesFacts> e, KubernetesFacts facts, String user, KubernetesRequest request, EvaluationProvenance p) {
        AccessQuery q = request.askedFor(RbacWorld.SOURCE, user);
        return InverseChecks.work(work -> assertThat(e.evaluate(q, facts, p, work)).isEqualTo(e.evaluate(q, facts, p)));
    }
}
