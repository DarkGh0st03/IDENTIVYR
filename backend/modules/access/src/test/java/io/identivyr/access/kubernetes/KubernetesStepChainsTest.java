package io.identivyr.access.kubernetes;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.identivyr.access.EvaluationRefusedException;
import io.identivyr.access.Reason;
import io.identivyr.access.Work;
import io.identivyr.access.kubernetes.GoldenCases.Binding;
import io.identivyr.access.kubernetes.GoldenCases.Rbac;
import io.identivyr.access.kubernetes.GoldenCases.Role;
import io.identivyr.access.kubernetes.GoldenCases.Rule;
import io.identivyr.access.kubernetes.KubernetesStepChains.Answer;
import io.identivyr.access.kubernetes.KubernetesStepChains.As;
import io.identivyr.access.kubernetes.KubernetesStepChains.Doubt;
import io.identivyr.access.kubernetes.KubernetesStepChains.Line;
import io.identivyr.observation.projection.Projection.Applicability;
import io.identivyr.observation.projection.Projection.EntryResult;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import java.util.stream.IntStream;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

class KubernetesStepChainsTest {

    private static final Role PODS = new Role("ClusterRole", null, "pods");
    private static final Role ACT = new Role("ClusterRole", null, "act");
    private static final Role ACT_AS_X = new Role("ClusterRole", null, "act-as-x");
    private static final List<Role> ROLES = List.of(PODS, ACT, ACT_AS_X);
    private static final List<Rule> RULES = List.of(new Rule(PODS, Set.of("create"), Set.of("core"), Set.of("pods"), Set.of(), Set.of()),
            new Rule(ACT, Set.of("impersonate"), Set.of("core"), Set.of("serviceaccounts"), Set.of(), Set.of()),
            new Rule(ACT_AS_X, Set.of("impersonate"), Set.of("core"), Set.of("serviceaccounts"), Set.of("x"), Set.of()));

    private final List<Binding> bindings = new ArrayList<>();

    /** The account {@code namespace:name}, or every account of the namespace {@code :namespace}, has the role in another namespace, or everywhere. */
    private KubernetesStepChainsTest give(String who, Role role, String namespace) {
        String[] a = who.split(":");
        bindings.add(new Binding(namespace == null ? "ClusterRoleBinding" : "RoleBinding", namespace, "b" + bindings.size(), "ClusterRole", role.name(),
                a[0].isEmpty() ? "Group" : "ServiceAccount", a[0].isEmpty() ? null : a[0], a[0].isEmpty() ? "system:serviceaccounts:" + a[1] : a[1]));
        return this;
    }

    private RbacWorld world(String... accounts) {
        String[] namespaces = java.util.Arrays.stream(accounts).map(x -> x.split(":")[0]).distinct().toArray(String[]::new);
        RbacWorld w = new RbacWorld(new Rbac(ROLES, RULES, bindings), namespaces).accounts(EntryResult.COMPLETE_ELIGIBLE, namespaces);
        for (String x : accounts) {
            if (!x.endsWith(":")) {
                w.account(x.split(":")[0], x.split(":")[1]);
            }
        }
        return w;
    }

    private static Answer ask(KubernetesStepChains chains, RbacWorld w, Work work) {
        return chains.of("system:serviceaccount:a:s", w.facts(), RbacWorld.CONTEXT, work);
    }

    private static Answer ask(RbacWorld w) {
        return ask(new KubernetesStepChains(), w, Work.unlimited());
    }

    private static List<String> brief(Answer a) {
        return a.lines().stream().map(l -> l.length() + " " + l.as() + " " + l.namespace() + ":" + (l.account() == null ? "*" : l.account()) + " < " + l.before()).toList();
    }

    @Test
    @DisplayName("Whoever is impersonated creates a pod, and the pod impersonates again; two impersonations in a row are none")
    void impersonationThenPod() {
        give("a:s", ACT, "b").give("b:t", ACT, "d").give("b:t", PODS, "c").give("c:u", ACT, "d");
        Answer a = ask(world("a:s", "b:t", "c:u", "d:v"));
        assertThat(brief(a)).containsExactly("1 IMPERSONATION b:* < -1", "2 TOKEN c:* < 0", "3 IMPERSONATION d:* < 1");
        assertThat(a.complete()).isTrue();
        assertThat(a.lines().get(0).open()).extracting(c -> c.about().code()).containsExactly("requested-groups-impersonable");
        assertThat(a.lines().get(1).open()).extracting(c -> c.about().code()).containsExactlyInAnyOrder("pod-admitted", "pod-runs", "service-account-exists");
    }

    @Test
    @DisplayName("An account reached by impersonation is examined again when its token is reached")
    void examinedAgain() {
        give("a:s", ACT, "b").give("a:s", PODS, "c").give("c:u", PODS, "b").give("b:t", ACT, "d");
        assertThat(brief(ask(world("a:s", "b:t", "c:u", "d:v")))).containsExactly("1 IMPERSONATION b:* < -1", "1 TOKEN c:* < -1", "2 TOKEN b:* < 1",
                "3 IMPERSONATION d:* < 2");
    }

    @Test
    @DisplayName("What only the group of a namespace may do is found through an account that nothing names, which need not exist to be impersonated")
    void nobodyNamed() {
        give("a:s", ACT, "b").give(":b", PODS, "c");
        Answer a = ask(world("a:s", "b:", "c:u"));
        assertThat(brief(a)).containsExactly("1 IMPERSONATION b:* < -1", "2 TOKEN c:* < 0");
        assertThat(a.lines().get(0).observed()).isZero();
        assertThat(a.lines().get(1).by()).isEqualTo("system:serviceaccount:b:any-name");
    }

    @Test
    @DisplayName("Where no account exists no pod can run as one; if the list of the accounts is not whole, that is a step in doubt")
    void nobodyThere() {
        give("a:s", PODS, "b");
        RbacWorld w = world("a:s", "b:");
        assertThat(ask(w).lines()).isEmpty();
        assertThat(ask(w).complete()).isTrue();
        w.accounts(EntryResult.PARTIAL, "b");
        Answer a = ask(w);
        assertThat(a.lines()).isEmpty();
        assertThat(a.undecided()).extracting(Doubt::step, Doubt::namespace, Doubt::account).containsExactly(org.assertj.core.groups.Tuple.tuple("create-pod-as", "b", null));
        assertThat(a.complete()).isFalse();
        w.account("b", "t");
        assertThat(ask(w).lines()).hasSize(1);
        assertThat(ask(w).lines().getFirst().gaps()).isNotEmpty();
        assertThat(ask(w).complete()).isTrue();
    }

    @Test
    @DisplayName("A rule limited to a name leads to that name in every namespace where it holds, and to nobody else")
    void oneName() {
        give("a:s", ACT_AS_X, null);
        Answer a = ask(world("a:s", "b:x", "b:y"));
        assertThat(brief(a)).containsExactly("1 IMPERSONATION a:x < -1", "1 IMPERSONATION b:x < -1");
        assertThat(a.lines()).extracting(Line::observed).containsExactly(0, 1);
    }

    @Test
    @DisplayName("A name in a rule that no account can have leads to nobody")
    void impossibleName() {
        Role odd = new Role("ClusterRole", null, "act-as-odd");
        give("a:s", odd, "b");
        Rbac rbac = new Rbac(List.of(odd), List.of(new Rule(odd, Set.of("impersonate"), Set.of("core"), Set.of("serviceaccounts"), Set.of("Not_A_Name"), Set.of())), bindings);
        RbacWorld w = new RbacWorld(rbac, "a", "b").accounts(EntryResult.COMPLETE_ELIGIBLE, "a", "b").account("a", "s");
        assertThat(ask(w).lines()).isEmpty();
        assertThat(ask(w).complete()).isTrue();
    }

    @Test
    @DisplayName("Nobody becomes the subject itself, and who was impersonated once is on no second line")
    void nobodyTwice() {
        give("a:s", ACT_AS_X, "b").give("a:s", PODS, "c").give("c:u", ACT_AS_X, "b");
        assertThat(brief(ask(world("a:s", "b:x", "c:u")))).containsExactly("1 IMPERSONATION b:x < -1", "1 TOKEN c:* < -1");
        Role self = new Role("ClusterRole", null, "act-as-s");
        bindings.clear();
        give("a:s", self, "a");
        Rbac rbac = new Rbac(List.of(self), List.of(new Rule(self, Set.of("impersonate"), Set.of("core"), Set.of("serviceaccounts"), Set.of("s"), Set.of())), bindings);
        assertThat(ask(new RbacWorld(rbac, "a").accounts(EntryResult.COMPLETE_ELIGIBLE, "a").account("a", "s")).lines()).isEmpty();
    }

    @Test
    @DisplayName("A rule that cannot be read and a role with more rules than were read leave both steps in doubt; the subject is not counted among the others")
    void unreadableRules() {
        List<org.assertj.core.groups.Tuple> both = List.of(org.assertj.core.groups.Tuple.tuple("create-pod-as", "b"), org.assertj.core.groups.Tuple.tuple("impersonate-service-account", "b"));
        give("a:s", PODS, "b").give("a:s", PODS, "a");
        RbacWorld w = world("a:s", "a:t", "b:t");
        assertThat(ask(w).lines()).filteredOn(l -> l.namespace().equals("a")).singleElement().satisfies(l -> assertThat(l.observed()).isEqualTo(1));
        bindings.removeLast();
        RbacWorld broken = world("a:s", "b:t");
        broken.objects.keySet().stream().filter(k -> k.startsWith("k8s.policy-rule ")).toList().forEach(k -> broken.change(k, f -> {
            f.put("verbs", "create");
            return f;
        }));
        assertThat(ask(broken).undecided()).extracting(Doubt::step, Doubt::namespace).containsExactlyInAnyOrderElementsOf(both);
        bindings.clear();
        give("a:s", ACT_AS_X, "b");
        RbacWorld more = world("a:s", "b:t");
        more.change(RbacWorld.typed(ACT_AS_X), f -> {
            f.put("rule_count", "2");
            return f;
        });
        bindings.clear();
        assertThat(ask(more).undecided()).extracting(Doubt::step, Doubt::namespace).containsExactlyInAnyOrderElementsOf(both);
    }

    @Test
    @DisplayName("A step in doubt says how many could take it, and beyond fifty reasons that there are more")
    void manyDoubts() {
        give("a:s", PODS, "c").give("c:u", PODS, "b").give("c:v", PODS, "b");
        RbacWorld two = world("a:s", "b:t", "c:u", "c:v");
        bindings.subList(1, 3).forEach(b -> two.state(RbacWorld.typed(b), Applicability.UNKNOWN));
        assertThat(ask(two).undecided()).singleElement().satisfies(d -> assertThat(d.by()).isEqualTo(2));
        bindings.clear();
        give("a:s", PODS, "c");
        IntStream.range(0, 30).forEach(i -> give("c:u", PODS, "b").give("c:v", PODS, "b"));
        RbacWorld many = world("a:s", "b:t", "c:u", "c:v");
        bindings.stream().skip(1).forEach(x -> many.state(RbacWorld.typed(x), Applicability.UNKNOWN));
        bindings.clear();
        assertThat(ask(many).undecided()).singleElement().satisfies(d -> assertThat(d.reasons()).extracting(Reason::code).contains("more-reasons"));
    }

    @Test
    @DisplayName("An account that may create pods everywhere gets one line for each namespace, however many accounts there are")
    void manyAccounts() {
        give("a:s", PODS, null);
        RbacWorld w = world("a:s", "b:t");
        IntStream.range(0, 3_000).forEach(i -> w.account("b", "n" + i));
        Answer a = ask(w);
        assertThat(brief(a)).containsExactly("1 TOKEN b:* < -1");
        assertThat(a.lines().getFirst().observed()).isEqualTo(3_001);
        assertThat(a.complete()).isTrue();
    }

    @Test
    @DisplayName("Accounts that only a binding names are counted apart from those that were observed")
    void onlyNamed() {
        give("a:s", PODS, "b").give("b:ghost", ACT, "c");
        Line l = ask(world("a:s", "b:t", "c:u")).lines().getFirst();
        assertThat(l.observed()).isEqualTo(1);
        assertThat(l.onlyNamed()).isEqualTo(1);
    }

    @Test
    @DisplayName("Six steps and no more, and what could follow is said not to have been examined; a circle ends")
    void length() {
        List<String> all = new ArrayList<>(List.of("a:s"));
        String before = "a:s";
        for (int i = 1; i <= 7; i++) {
            give(before, PODS, "n" + i);
            before = "n" + i + ":t";
            all.add(before);
        }
        RbacWorld w = world(all.toArray(String[]::new));
        Answer a = ask(w);
        assertThat(a.lines()).extracting(Line::length).containsExactly(1, 2, 3, 4, 5, 6);
        assertThat(a.why()).containsExactly(new Reason("chain-max-length", "6"));
        assertThat(ask(new KubernetesStepChains(8, 1_000), w, Work.unlimited()).complete()).isTrue();
        assertThat(ask(new KubernetesStepChains(8, 1_000), w, Work.unlimited()).lines()).hasSize(7);
        give("n2:t", PODS, "n1").give("n2:t", PODS, "a");
        assertThat(ask(new KubernetesStepChains(8, 1_000), world(all.toArray(String[]::new)), Work.unlimited()).lines()).hasSize(7);
    }

    @Test
    @DisplayName("One line above the bound is refused and never cut; when the work ends the list is said to be incomplete")
    void bounds() {
        give("a:s", PODS, "b").give("a:s", PODS, "c");
        RbacWorld w = world("a:s", "b:t", "c:u");
        assertThat(ask(new KubernetesStepChains(6, 2), w, Work.unlimited()).lines()).hasSize(2);
        assertThatThrownBy(() -> ask(new KubernetesStepChains(6, 1), w, Work.unlimited())).isInstanceOf(EvaluationRefusedException.class)
                .hasMessageContaining("steps-max-lines");
        int complete = 0;
        for (int work = 1; work < 3_000; work += 11) {
            Answer a = ask(new KubernetesStepChains(), w, Work.atMost(work));
            assertThat(a.complete()).isEqualTo(a.why().isEmpty()).isEqualTo(!a.why().contains(Reason.of("work-limit-reached")));
            assertThat(!a.complete() || a.lines().size() == 2).isTrue();
            complete += a.complete() ? 1 : 0;
        }
        assertThat(complete).isPositive();
        assertThat(ask(new KubernetesStepChains(), w, Work.atMost(1)).complete()).isFalse();
    }

    @Test
    @DisplayName("A binding whose state is not known is a step in doubt, with its reason, and a way that is certain takes the doubt away")
    void doubt() {
        give("a:s", PODS, "b");
        RbacWorld w = world("a:s", "b:t");
        w.state(RbacWorld.typed(bindings.getFirst()), Applicability.UNKNOWN);
        Answer a = ask(w);
        assertThat(a.lines()).isEmpty();
        assertThat(a.undecided()).singleElement().satisfies(d -> {
            assertThat(d.reasons()).extracting(Reason::code).containsExactly("premise-unknown");
            assertThat(d.by()).isEqualTo(1);
        });
        give("a:s", PODS, null);
        RbacWorld both = world("a:s", "b:t");
        both.state(RbacWorld.typed(bindings.getFirst()), Applicability.UNKNOWN);
        assertThat(ask(both).undecided()).isEmpty();
        assertThat(ask(both).complete()).isTrue();
    }

    @Test
    @DisplayName("Whoever was examined with its token is not examined again when it is impersonated, so the longest chain leaves nothing out")
    void impersonatedAfterItsToken() {
        give("a:s", PODS, "b").give("b:t", ACT_AS_X, "b").give("b:x", PODS, "c");
        Answer a = ask(new KubernetesStepChains(2, 1_000), world("a:s", "b:t", "b:x", "c:"), Work.unlimited());
        assertThat(brief(a)).containsExactly("1 TOKEN b:* < -1", "2 IMPERSONATION b:x < 0");
        assertThat(a.why()).isEmpty();
        assertThat(a.complete()).isTrue();
    }

    @Test
    @DisplayName("Of two chains as long as each other, the one with a token goes on")
    void tokensFirst() {
        give("a:s", ACT, "b").give("a:s", PODS, "b").give("b:t", PODS, "c");
        assertThat(brief(ask(world("a:s", "b:t", "c:u")))).containsExactly("1 TOKEN b:* < -1", "1 IMPERSONATION b:* < -1", "2 TOKEN c:* < 0");
    }

    @Test
    @DisplayName("A step in doubt is no longer said once somebody else is certain to take it")
    void doubtTakenAway() {
        give("a:s", PODS, "b").give("a:s", PODS, "c").give("c:u", PODS, "b");
        RbacWorld w = world("a:s", "b:t", "c:u");
        w.state(RbacWorld.typed(bindings.getFirst()), Applicability.UNKNOWN);
        assertThat(brief(ask(w))).containsExactly("1 TOKEN c:* < -1", "2 TOKEN b:* < 0");
        assertThat(ask(w).undecided()).isEmpty();
        assertThat(ask(w).complete()).isTrue();
    }

    @Test
    @DisplayName("A binding with more subjects than were read can be about anybody, and an account without a name can be in a namespace that nothing else tells of")
    void unreadable() {
        give("d:v", PODS, "b");
        RbacWorld w = world("a:s", "b:t", "d:v");
        assertThat(ask(w).complete()).isTrue();
        w.change(RbacWorld.typed(bindings.getFirst()), f -> {
            f.put("subject_count", "2");
            return f;
        });
        assertThat(ask(w).undecided()).extracting(Doubt::step, Doubt::namespace).containsExactly(org.assertj.core.groups.Tuple.tuple("create-pod-as", "b"));
        bindings.clear();
        give("a:s", PODS, null);
        RbacWorld nameless = world("a:s").account("z", "q");
        nameless.objects.keySet().stream().filter(k -> k.contains("service-account") && nameless.objects.get(k).partition().equals("namespace:z")).toList()
                .forEach(k -> nameless.change(k, f -> {
                    f.remove("name");
                    return f;
                }));
        assertThat(ask(nameless).undecided()).extracting(Doubt::namespace).containsOnly("z");
        assertThat(ask(nameless).complete()).isFalse();
    }

    @Test
    @DisplayName("Only a ServiceAccount can be asked about, and one that was not observed is said to be")
    void subject() {
        RbacWorld w = world("b:t");
        assertThatThrownBy(() -> new KubernetesStepChains().of("alice", w.facts(), RbacWorld.CONTEXT, Work.unlimited())).isInstanceOf(IllegalArgumentException.class);
        assertThat(ask(w).observed()).isFalse();
        assertThat(ask(world("a:s")).observed()).isTrue();
    }
}
