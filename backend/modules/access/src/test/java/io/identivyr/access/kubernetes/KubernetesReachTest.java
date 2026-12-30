package io.identivyr.access.kubernetes;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.assertj.core.api.Assertions.tuple;
import static org.junit.jupiter.api.Assertions.assertTimeoutPreemptively;

import io.identivyr.access.AccessResult.Currency;
import io.identivyr.access.EntityRef;
import io.identivyr.access.EvaluationRefusedException;
import io.identivyr.access.Reason;
import io.identivyr.access.Work;
import io.identivyr.access.kubernetes.GoldenCases.Binding;
import io.identivyr.access.kubernetes.GoldenCases.Rbac;
import io.identivyr.access.kubernetes.GoldenCases.Role;
import io.identivyr.access.kubernetes.GoldenCases.Rule;
import io.identivyr.access.kubernetes.KubernetesReach.Answer;
import io.identivyr.access.kubernetes.KubernetesReach.Line;
import io.identivyr.access.kubernetes.KubernetesReach.Part;
import io.identivyr.access.kubernetes.KubernetesReach.Target;
import io.identivyr.access.kubernetes.KubernetesReach.Way;
import io.identivyr.observation.projection.Projection.Applicability;
import io.identivyr.observation.projection.Projection.EntryResult;
import io.identivyr.observation.projection.ProjectionEvidence.EntryKey;
import io.identivyr.observation.projection.ProjectionEvidence.Kind;
import java.time.Duration;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;
import java.util.stream.IntStream;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

/** What a list of reach says and what it does not, case by case. Against the forward question: {@link KubernetesReachPropertiesTest}. */
class KubernetesReachTest {

    private static final String ACCOUNT = "system:serviceaccount:a:s0";
    private static final Role READER = new Role("ClusterRole", null, "reader");
    private static final Rule PODS = rule(READER, Set.of("get", "list"), "core", "pods");

    private static Rule rule(Role role, Set<String> verbs, String group, String resource, String... names) {
        return new Rule(role, verbs, Set.of(group), Set.of(resource), Set.of(names), Set.of());
    }

    /** A binding to the account of a role: in a namespace, or in the cluster if it is {@code null}. */
    private static Binding bound(String namespace, String name, Role role) {
        return bound(namespace, name, role, "ServiceAccount", "a", "s0");
    }

    private static Binding bound(String namespace, String name, Role role, String kind, String of, String subject) {
        return new Binding(namespace == null ? "ClusterRoleBinding" : "RoleBinding", namespace, name, role.kind(), role.name(), kind, of, subject);
    }

    private static RbacWorld world(List<Rule> rules, Binding... bindings) {
        return new RbacWorld(new Rbac(List.copyOf(new HashSet<>(rules.stream().map(Rule::role).toList())), rules, List.of(bindings)), "a", "b").account("a", "s0");
    }

    private static Answer ask(RbacWorld w, String within) {
        return new KubernetesReach().of(ACCOUNT, within, w.facts(), Work.unlimited());
    }

    private static Line only(Answer a) {
        assertThat(a.lines()).hasSize(1);
        return a.lines().getFirst();
    }

    private static List<String> codes(java.util.Collection<Reason> reasons) {
        return reasons.stream().map(Reason::code).distinct().sorted().toList();
    }

    @Test
    @DisplayName("One line is one rule through one binding, as it is written, and the list is complete within a namespace that was read")
    void asWritten() {
        Answer a = ask(world(List.of(PODS), bound("a", "b1", READER), bound(null, "b2", READER), bound("b", "b3", READER)), "a");
        assertThat(a.lines()).extracting(l -> l.binding().nativeId()).containsExactly("b-ClusterRoleBinding-null-b2", "b-RoleBinding-a-b1");
        assertThat(a.lines()).extracting(Line::namespace).containsExactly(null, "a");
        assertThat(a.lines()).allSatisfy(l -> {
            assertThat(l.confirmed()).isTrue();
            assertThat(l.currency()).isEqualTo(Currency.UNCERTAIN); // Three lists were read one after the other.
            assertThat(codes(l.reasons())).containsExactly("cross-consistency-scope");
            assertThat(l.written()).isEqualTo(new KubernetesReach.Written(List.of("get", "list"), List.of(""), List.of("pods"), List.of(), List.of()));
            assertThat(l.roleName()).isEqualTo("reader");
            assertThat(l.role()).isEqualTo(new EntityRef("k8s", "k8s.cluster-role", RbacWorld.id(READER)));
            assertThat(l.rule()).isEqualTo(new EntityRef("k8s", "k8s.policy-rule", RbacWorld.id(PODS)));
            assertThat(l.notGranted()).isEmpty();
            assertThat(l.undecided()).isEmpty();
        });
        assertThat(a.accountObserved()).isTrue();
        assertThat(a.why()).isEmpty();
        assertThat(a.complete()).isTrue();
        assertThat(a.notEvaluated().onlyCounted()).isFalse();
    }

    @Test
    @DisplayName("Without a namespace every binding that was read is listed, and the list never calls itself complete")
    void everywhere() {
        Answer a = ask(world(List.of(PODS), bound("b", "b3", READER), bound("a", "b1", READER), bound(null, "b2", READER)), null);
        assertThat(a.lines()).extracting(Line::namespace).containsExactly(null, "a", "b");
        assertThat(a.why()).containsExactly(Reason.of("only-configured-namespaces"));
        assertThat(a.complete()).isFalse();
    }

    @Test
    @DisplayName("Two names of the account in one binding are one line with both ways, confirmed by the one whose premises hold")
    void ways() {
        RbacWorld w = world(List.of(PODS), bound("a", "b1", READER), bound("a", "b1", READER, "Group", null, "system:serviceaccounts"),
                bound("a", "b1", READER, "User", null, ACCOUNT), bound("a", "b1", READER, "Group", null, "system:serviceaccounts:b"));
        w.state("k8s.binding-subject b-RoleBinding-a-b1:ServiceAccount-a-s0", Applicability.UNKNOWN);
        w.state("k8s.binding-subject b-RoleBinding-a-b1:User-null-" + ACCOUNT, Applicability.UNKNOWN);
        Line l = only(ask(w, "a"));
        assertThat(l.confirmed()).isTrue();
        assertThat(l.ways()).extracting(Way::kind, Way::name, Way::usable).containsExactlyInAnyOrder(
                tuple("ServiceAccount", "s0", false), tuple("User", ACCOUNT, false),
                tuple("Group", "system:serviceaccounts", true));
        assertThat(codes(l.reasons())).doesNotContain("premise-unknown");

        w.state("k8s.binding-subject b-RoleBinding-a-b1:Group-null-system:serviceaccounts", Applicability.UNKNOWN);
        l = only(ask(w, "a"));
        assertThat(l.confirmed()).isFalse();
        assertThat(l.currency()).isNull();
        assertThat(l.reasons()).hasSize(3).allMatch(r -> r.code().equals("premise-unknown"));
    }

    @Test
    @DisplayName("One name twice in a binding is one way, and the one that holds, whichever comes first")
    void oneNameTwice() {
        for (String unknown : List.of("null", "x")) {
            RbacWorld w = world(List.of(PODS), bound("a", "b1", READER, "Group", null, "system:serviceaccounts"), bound("a", "b1", READER, "Group", "x", "system:serviceaccounts"));
            String subject = "b-RoleBinding-a-b1:Group-" + unknown + "-system:serviceaccounts";
            w.state("k8s.binding-subject " + subject, Applicability.UNKNOWN);
            Line l = only(ask(w, "a"));
            assertThat(l.confirmed()).isTrue();
            assertThat(l.ways()).singleElement().satisfies(way -> {
                assertThat(way.usable()).isTrue();
                assertThat(way.subject().nativeId()).isNotEqualTo(subject);
            });
        }
    }

    @Test
    @DisplayName("What a rule for names does not give, and what nobody can say, are two different fields")
    void names() {
        Line l = only(ask(world(List.of(rule(READER, Set.of("get", "create", "deletecollection"), "core", "secrets", "n")), bound("a", "b1", READER)), "a"));
        assertThat(l.confirmed()).isTrue();
        assertThat(l.notGranted()).containsExactly(new Part(RuleParts.COLLECTION, List.of("deletecollection"), List.of(new Target("", "secrets")),
                List.of("n"), List.of()));
        assertThat(l.undecided()).containsExactly(new Part(RuleParts.NAME_NOT_KNOWN, List.of("create"), List.of(new Target("", "secrets")),
                List.of("n"), List.of()));
    }

    @Test
    @DisplayName("A rule of which only what nobody can say is left is an unknown line, and one of which nothing is left is counted")
    void onlyUndecided() {
        Role other = new Role("ClusterRole", null, "other");
        Answer a = ask(world(List.of(rule(READER, Set.of("create"), "core", "secrets", "n"), rule(READER, Set.of("deletecollection"), "core", "secrets", "n"),
                rule(other, Set.of("get"), "core", "nodes"), new Rule(other, Set.of("get"), Set.of(), Set.of(), Set.of(), Set.of("/metrics"))),
                bound("a", "b1", READER), bound("a", "b2", other)), "a");
        Line l = only(a);
        assertThat(l.confirmed()).isFalse();
        assertThat(codes(l.reasons())).containsExactly("name-not-known-when-authorized");
        assertThat(a.withoutEffect().rules()).isEqualTo(3);
        assertThat(a.withoutEffect().reasons()).isEqualTo(Map.of(RuleParts.COLLECTION, 1, RuleParts.WHOLE_CLUSTER, 1, RuleParts.URL_IN_NAMESPACE, 1));
        assertThat(a.complete()).isTrue();
    }

    @Test
    @DisplayName("Everything through a RoleBinding: the resources of the whole cluster are one entry, and a custom resource is granted but uncertain")
    void everythingInANamespace() {
        Line l = only(ask(world(List.of(rule(READER, Set.of("*"), "*", "*")), bound("a", "b1", READER)), "a"));
        assertThat(l.confirmed()).isTrue();
        assertThat(l.notGranted()).singleElement().satisfies(p -> {
            assertThat(p.reason()).isEqualTo(RuleParts.WHOLE_CLUSTER);
            assertThat(p.resources()).containsExactly(new Target("*", "*"));
            assertThat(p.verbs()).contains("create", "list", "escalate").doesNotContain("bind");
        });
        assertThat(l.uncertain()).containsExactly(new Part(RuleParts.SCOPE_NOT_OBSERVED, List.of("*"), List.of(new Target("*", "*")), List.of(), List.of()));
        assertThat(codes(l.reasons())).contains("resource-scope-not-observed");

        l = only(ask(world(List.of(rule(READER, Set.of("*"), "*", "*")), bound(null, "b1", READER)), "a"));
        assertThat(l.notGranted()).isEmpty();
        assertThat(l.uncertain()).isEmpty();
    }

    @Test
    @DisplayName("Through a RoleBinding the own namespace can be read, not another one and not the list of them")
    void ownNamespace() {
        Line l = only(ask(world(List.of(rule(READER, Set.of("get", "list"), "core", "namespaces")), bound("a", "b1", READER)), "a"));
        assertThat(l.notGranted()).containsExactly(new Part(RuleParts.WHOLE_CLUSTER, List.of("list"), List.of(new Target("", "namespaces")), List.of(), List.of()));
        Answer other = ask(world(List.of(rule(READER, Set.of("get"), "core", "namespaces", "b")), bound("a", "b1", READER)), "a");
        assertThat(other.lines()).isEmpty();
        assertThat(other.withoutEffect().reasons()).isEqualTo(Map.of(RuleParts.OTHER_NAMESPACE, 1));
    }

    @Test
    @DisplayName("What no request can have is named, but not for a wildcard")
    void noRequest() {
        Rule r = new Rule(READER, Set.of("get", "post"), Set.of("core"), Set.of("pods", "pods/*", "widgets"), Set.of(), Set.of());
        Line l = only(ask(world(List.of(r), bound(null, "b1", READER)), "a"));
        assertThat(l.notGranted()).containsExactlyInAnyOrder(
                new Part(RuleParts.NOT_A_REQUEST, List.of("get", "post"), List.of(new Target("", "pods/*"), new Target("", "widgets")), List.of(), List.of()),
                new Part(RuleParts.NOT_A_REQUEST, List.of("post"), List.of(new Target("", "pods")), List.of(), List.of()));
    }

    @Test
    @DisplayName("A URL is granted through a ClusterRoleBinding, and a method that is not one of HTTP only with a doubt")
    void urls() {
        Rule r = new Rule(READER, Set.of("get", "list"), Set.of(), Set.of(), Set.of(), Set.of("/metrics", "/x*"));
        Line l = only(ask(world(List.of(r), bound(null, "b1", READER)), "a"));
        assertThat(l.uncertain()).containsExactly(new Part(RuleParts.UNUSUAL_METHOD, List.of("list"), List.of(), List.of(), List.of("/metrics", "/x*")));
        assertThat(l.confirmed()).isTrue();
    }

    @Test
    @DisplayName("Of a URL only the verbs that a request has are given, and the doubt about a method is only about the URLs that are")
    void verbsOfUrls() {
        Rule r = new Rule(READER, Set.of("get", "GET", "list"), Set.of(), Set.of(), Set.of(), Set.of("/metrics", "/x*", "metrics"));
        Line l = only(ask(world(List.of(r), bound(null, "b1", READER)), "a"));
        assertThat(l.confirmed()).isTrue();
        assertThat(l.notGranted()).containsExactlyInAnyOrder(new Part(RuleParts.NOT_A_REQUEST, List.of("GET"), List.of(), List.of(), List.of("/metrics", "/x*")),
                new Part(RuleParts.NOT_A_REQUEST, List.of("GET", "get", "list"), List.of(), List.of(), List.of("metrics")));
        assertThat(l.uncertain()).containsExactly(new Part(RuleParts.UNUSUAL_METHOD, List.of("list"), List.of(), List.of(), List.of("/metrics", "/x*")));

        Answer none = ask(world(List.of(new Rule(READER, Set.of("GET"), Set.of(), Set.of(), Set.of(), Set.of("/metrics"))), bound(null, "b1", READER)), "a");
        assertThat(none.lines()).isEmpty();
        assertThat(none.withoutEffect().reasons()).isEqualTo(Map.of(RuleParts.NOT_A_REQUEST, 1));

        l = only(ask(world(List.of(new Rule(READER, Set.of("create", "get", "list"), Set.of(), Set.of(), Set.of(), Set.of("/metrics"))), bound(null, "b1", READER)), "a"));
        assertThat(l.uncertain()).containsExactly(new Part(RuleParts.UNUSUAL_METHOD, List.of("create", "list"), List.of(), List.of(), List.of("/metrics")));
        // A "*" stays as it is written.
        l = only(ask(world(List.of(new Rule(READER, Set.of("*"), Set.of(), Set.of(), Set.of(), Set.of("/metrics", "metrics"))), bound(null, "b1", READER)), "a"));
        assertThat(l.notGranted()).containsExactly(new Part(RuleParts.NOT_A_REQUEST, List.of("*"), List.of(), List.of(), List.of("metrics")));
    }

    @Test
    @DisplayName("That a resource belongs to the whole cluster is said also for a name that no request has")
    void clusterResourceForAnImpossibleName() {
        RuleParts parts = RuleParts.of(new RbacRule(List.of("get"), List.of(""), List.of("nodes"), List.of("x*"), List.of()), "a", Work.unlimited());
        assertThat(parts.notGranted()).containsExactly(new Part(RuleParts.WHOLE_CLUSTER, List.of("get"), List.of(new Target("", "nodes")), List.of("x*"), List.of()));
    }

    @Test
    @DisplayName("In its own namespace a rule for namespaces gives the one of that name, and not those beside it")
    void ownNamespaceBesideOthers() {
        Answer a = ask(world(List.of(rule(READER, Set.of("get"), "core", "namespaces", "a", "b")), bound("b", "b1", READER)), "b");
        assertThat(only(a).confirmed()).isTrue();
        assertThat(only(a).notGranted()).containsExactly(new Part(RuleParts.OTHER_NAMESPACE, List.of("get"), List.of(new Target("", "namespaces")), List.of("a"), List.of()));
    }

    @Test
    @DisplayName("Of two ways that hold, the one that is contemporary decides the currency of the line, whichever comes first")
    void bestWay() {
        for (String uncertain : List.of("ServiceAccount-a-s0", "User-null-" + ACCOUNT)) {
            RbacWorld w = world(List.of(PODS), bound("a", "b1", READER), bound("a", "b1", READER, "User", null, ACCOUNT));
            List.copyOf(w.coverage.keySet()).forEach(k -> w.cover(k, EntryResult.COMPLETE_ELIGIBLE, "one"));
            assertThat(only(ask(w, "a")).currency()).isEqualTo(Currency.CONTEMPORARY);
            w.state("k8s.binding-subject b-RoleBinding-a-b1:" + uncertain, Applicability.UNCERTAIN);
            assertThat(only(ask(w, "a"))).satisfies(l -> {
                assertThat(l.ways()).hasSize(2).allMatch(Way::usable);
                assertThat(l.currency()).isEqualTo(Currency.CONTEMPORARY);
                assertThat(l.reasons()).isEmpty();
            });
        }
    }

    @Test
    @DisplayName("To create anything of a name is granted only on subresources: the line is confirmed, and creating the object itself is open")
    void createForAName() {
        Line l = only(ask(world(List.of(rule(READER, Set.of("create"), "core", "*", "n")), bound("a", "b1", READER)), "a"));
        assertThat(l.confirmed()).isTrue();
        assertThat(l.undecided()).containsExactly(new Part(RuleParts.NAME_NOT_KNOWN, List.of("create"), List.of(new Target("", "*")), List.of("n"), List.of()));
        l = only(ask(world(List.of(rule(READER, Set.of("create"), "core", "pods", "n")), bound("a", "b1", READER)), "a"));
        assertThat(l.confirmed()).isFalse();
    }

    @Test
    @DisplayName("An account that was not observed is said so before the list, and the list still holds what its name is given")
    void accountNotObserved() {
        RbacWorld w = world(List.of(PODS), bound("a", "b1", READER));
        w.state("k8s.service-account sa-a-s0", Applicability.NOT_OBSERVED_IN_COMPLETE_RUN);
        Answer a = ask(w, "a");
        assertThat(a.accountObserved()).isFalse();
        assertThat(codes(only(a).reasons())).contains("service-account-not-observed");
    }

    @Test
    @DisplayName("Whatever can hide a grant is said: the list is not complete, and why")
    void notComplete() {
        RbacWorld w = world(List.of(PODS), bound("a", "b1", new Role("ClusterRole", null, "gone")));
        assertThat(ask(w, "a").why()).containsExactly(new Reason("role-not-found", "k8s.role-binding/b-RoleBinding-a-b1"));

        w = world(List.of(PODS), bound("a", "b1", READER));
        w.change("k8s.policy-rule " + RbacWorld.id(PODS), f -> {
            f.remove("verbs");
            return f;
        });
        assertThat(codes(ask(w, "a").why())).containsExactly("facts-not-readable");
        assertThat(ask(w, "a").lines()).isEmpty();

        w = world(List.of(PODS), bound("a", "b1", READER));
        w.change("k8s.cluster-role " + RbacWorld.id(READER), f -> {
            f.put("rule_count", "2");
            return f;
        });
        assertThat(codes(ask(w, "a").why())).containsExactly("facts-incomplete");
        assertThat(ask(w, "a").lines()).hasSize(1);

        // A subject that cannot be read could be this account.
        w = world(List.of(PODS), bound("a", "b1", READER, "User", null, "somebody"));
        w.change("k8s.binding-subject b-RoleBinding-a-b1:User-null-somebody", f -> {
            f.remove("name");
            return f;
        });
        assertThat(codes(ask(w, "a").why())).containsExactly("facts-not-readable");

        for (EntryKey entry : world(List.of(PODS)).coverage.keySet()) {
            w = world(List.of(PODS), bound("a", "b1", READER));
            w.cover(entry, EntryResult.PARTIAL);
            boolean asked = !entry.partition().equals("namespace:b");
            assertThat(ask(w, "a").complete()).as(entry.toString()).isEqualTo(!asked);
            assertThat(codes(ask(w, null).why())).as(entry.toString()).contains("coverage-partial");
        }
        assertThat(codes(ask(world(List.of(PODS)), "nowhere").why())).containsExactly("coverage-not-reported");
    }

    @Test
    @DisplayName("Two roles of one name: neither is said to hold")
    void ambiguous() {
        RbacWorld w = world(List.of(PODS, rule(new Role("ClusterRole", null, "twin"), Set.of("get"), "core", "nodes")), bound(null, "b1", READER));
        w.change("k8s.cluster-role r-ClusterRole-null-twin", f -> {
            f.put("name", "reader");
            return f;
        });
        assertThat(ask(w, "a").lines()).hasSize(2).allSatisfy(l -> {
            assertThat(l.confirmed()).isFalse();
            assertThat(codes(l.reasons())).containsExactly("ambiguous-name");
        });
    }

    @ParameterizedTest
    @ValueSource(strings = {"alice", "system:anonymous", "system:node:n1"})
    @DisplayName("Another user than a ServiceAccount is refused: nobody observes its groups")
    void onlyAccounts(String user) {
        assertThat(KubernetesReach.supports(user)).isFalse();
        KubernetesFacts facts = world(List.of(PODS)).facts();
        assertThatThrownBy(() -> new KubernetesReach().of(user, "a", facts, Work.unlimited())).isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    @DisplayName("A list at its bound is given, and one line or one value more refuses it whole")
    void bounds() {
        List<Rule> rules = IntStream.range(0, 10).mapToObj(i -> rule(READER, Set.of("get"), "core", "pods", "n" + i)).toList();
        KubernetesFacts facts = world(rules, bound("a", "b1", READER)).facts();
        int values = 10 * 5; // One verb, one group, one resource, one name and one way.
        assertThat(new KubernetesReach(10, values).of(ACCOUNT, "a", facts, Work.unlimited()).lines()).hasSize(10);
        assertThatThrownBy(() -> new KubernetesReach(9, values).of(ACCOUNT, "a", facts, Work.unlimited()))
                .isInstanceOfSatisfying(EvaluationRefusedException.class, e -> assertThat(e.bound()).isEqualTo("reach-max-lines"));
        assertThatThrownBy(() -> new KubernetesReach(10, values - 1).of(ACCOUNT, "a", facts, Work.unlimited()))
                .isInstanceOfSatisfying(EvaluationRefusedException.class, e -> assertThat(e.bound()).isEqualTo("reach-max-values"));
        // What a rule does not give counts too: two verbs, a group, a resource, a name, a way, and a part of a reason, a verb, a resource with its group and a name.
        KubernetesFacts parts = world(List.of(rule(READER, Set.of("get", "deletecollection"), "core", "pods", "n")), bound("a", "b1", READER)).facts();
        assertThat(new KubernetesReach(1, 11).of(ACCOUNT, "a", parts, Work.unlimited()).lines()).hasSize(1);
        assertThatThrownBy(() -> new KubernetesReach(1, 10).of(ACCOUNT, "a", parts, Work.unlimited())).isInstanceOf(EvaluationRefusedException.class);
    }

    @Test
    @DisplayName("A URL is read in a time that follows its length, whatever characters are in it many times")
    void longUrls() {
        for (String many : List.of("*", "/")) {
            String url = "/" + many.repeat(1_000_000) + "x";
            RbacRule rule = new RbacRule(List.of("get"), List.of(), List.of(), List.of(), List.of(url, url + "*"));
            assertTimeoutPreemptively(Duration.ofSeconds(10), () -> {
                assertThat(RuleParts.of(rule, null, Work.unlimited()).granted()).isFalse(); // No request is so long.
                assertThat(rule.covers(KubernetesRequest.url("get", "/metrics"))).isEqualTo(RbacRule.Covers.NO);
            });
        }
        // As long as a request can be, many times: 1,000 verbs of one rule.
        List<String> verbs = IntStream.range(0, 1_000).mapToObj(i -> "v" + i).toList();
        List<String> urls = IntStream.range(0, 100).mapToObj(i -> "/a" + "/".repeat(1_000) + "x" + i).toList();
        assertTimeoutPreemptively(Duration.ofSeconds(20), () -> assertThat(RuleParts.of(new RbacRule(verbs, List.of(), List.of(), List.of(), urls), null,
                Work.unlimited()).granted()).isTrue());
    }

    @Test
    @DisplayName("Only what is at the end of a text is taken away, all of it")
    void withoutLast() {
        assertThat(RbacRule.withoutLast('*', "/a*b**")).isEqualTo("/a*b");
        assertThat(RbacRule.withoutLast('*', "***")).isEmpty();
        assertThat(RbacRule.withoutLast('*', "")).isEmpty();
        assertThat(RbacRule.withoutLast('*', "/a")).isEqualTo("/a");
    }

    /** The least work with which the list has so many lines. */
    private static int enough(KubernetesFacts facts, int lines) {
        int few = 1;
        int enough = 10_000_000;
        while (few + 1 < enough) {
            int half = (few + enough) / 2;
            if (new KubernetesReach().of(ACCOUNT, null, facts, Work.atMost(half)).lines().size() < lines) {
                few = half;
            } else {
                enough = half;
            }
        }
        return enough;
    }

    @Test
    @DisplayName("With any amount of work, a binding is examined whole or named as not examined, and what was found stays")
    void work() {
        Role broken = new Role("ClusterRole", null, "gone");
        List<Rule> rules = List.of(PODS, rule(READER, Set.of("*"), "*", "*", "n"), rule(READER, Set.of("deletecollection"), "core", "secrets", "n"));
        List<Binding> bindings = new ArrayList<>(List.of(bound(null, "b0", READER), bound(null, "b1", broken)));
        IntStream.range(2, 8).forEach(i -> bindings.add(bound(i % 2 == 0 ? "a" : "b", "b" + i, READER)));
        KubernetesFacts facts = world(rules, bindings.toArray(Binding[]::new)).facts();
        Answer whole = new KubernetesReach().of(ACCOUNT, null, facts, Work.unlimited());
        assertThat(whole.lines()).hasSize(14);
        Set<Integer> sizes = new TreeSet<>();
        // Around the amount that is just enough for one binding more, and spread over all of them.
        Set<Integer> amounts = new TreeSet<>();
        for (int size = 2; size <= 14; size += 2) {
            int enough = enough(facts, size);
            amounts.addAll(List.of(enough - 1, enough, enough + 1));
        }
        int most = amounts.stream().max(Integer::compare).orElseThrow();
        IntStream.range(0, 200).forEach(i -> amounts.add(1 + i * (most / 200)));
        for (int steps : amounts) {
            Answer a = new KubernetesReach().of(ACCOUNT, null, facts, Work.atMost(steps));
            sizes.add(a.lines().size());
            assertThat(a.lines()).isEqualTo(whole.lines().subList(0, a.lines().size()));
            assertThat(a.lines().size() % 2).isZero();
            boolean all = a.notEvaluated().bindings().isEmpty();
            assertThat(codes(a.why()).contains("work-limit-reached")).isEqualTo(!all);
            Set<EntityRef> examined = new HashSet<>(a.lines().stream().map(Line::binding).toList());
            assertThat(a.notEvaluated().bindings()).noneMatch(examined::contains);
            int gone = codes(a.why()).contains("role-not-found") ? 1 : 0;
            assertThat(examined.size() + gone + a.notEvaluated().bindings().size()).isEqualTo(8);
            assertThat(a.withoutEffect().rules()).isEqualTo(examined.size());
            assertThat(a.notEvaluated().count().values().stream().mapToInt(Integer::intValue).sum()).isEqualTo(a.notEvaluated().bindings().size());
        }
        assertThat(sizes).containsExactly(0, 2, 4, 6, 8, 10, 12, 14);
    }

    @Test
    @DisplayName("Beyond the bound the bindings that were not examined are only counted, for each namespace, and the answer says so")
    void notEvaluated() {
        List<Binding> bindings = new ArrayList<>(List.of(bound(null, "c", READER)));
        IntStream.range(0, KubernetesReach.MAX_NOT_EVALUATED - 1).forEach(i -> bindings.add(bound("a", "x" + i, READER, "User", null, "u")));
        Answer a = new KubernetesReach().of(ACCOUNT, "a", world(List.of(PODS), bindings.toArray(Binding[]::new)).facts(), Work.atMost(1));
        assertThat(a.notEvaluated().bindings()).hasSize(KubernetesReach.MAX_NOT_EVALUATED);
        assertThat(a.notEvaluated().onlyCounted()).isFalse();
        bindings.add(bound("b", "y", READER));
        a = new KubernetesReach().of(ACCOUNT, null, world(List.of(PODS), bindings.toArray(Binding[]::new)).facts(), Work.atMost(1));
        assertThat(a.notEvaluated().bindings()).isEmpty();
        assertThat(a.notEvaluated().onlyCounted()).isTrue();
        assertThat(a.notEvaluated().count()).isEqualTo(Map.of("", 1, "a", 999, "b", 1));
        assertThat(a.complete()).isFalse();
    }

    @Test
    @DisplayName("What a rule gives is worked out once for each namespace, however many bindings name its role")
    void oneRoleManyTimes() {
        List<Rule> rules = List.of(rule(READER, Set.of("*"), "*", "*", "n"));
        KubernetesFacts one = world(rules, bound(null, "b0", READER)).facts();
        KubernetesFacts many = world(rules, IntStream.range(0, 100).mapToObj(i -> bound(null, "b" + i, READER)).toArray(Binding[]::new)).facts();
        int rule = enough(one, 1);
        assertThat(rule).isGreaterThan(5_000);
        assertThat(enough(many, 100)).isLessThan(rule + 100 * 100);
        // A RoleBinding of the same role gives something else.
        Answer both = ask(world(rules, bound(null, "b0", READER), bound("a", "b1", READER), bound(null, "b2", READER)), "a");
        assertThat(both.lines()).extracting(l -> l.notGranted().stream().anyMatch(p -> p.reason().equals(RuleParts.WHOLE_CLUSTER))).containsExactly(false, false, true);
    }

    @Test
    @DisplayName("Names that are treated alike are tried once, whatever their form: a thousand names on a hundred resources are not a hundred thousand trials")
    void manyNames() {
        for (String form : List.of("n%d", "d%d/*", "d%d/e/*", "a*%d")) {
            for (String namespace : new String[] {null, "a"}) {
                List<String> verbs = List.of("get", "create", "deletecollection", "sign");
                List<String> resources = IntStream.range(0, 100).mapToObj(i -> "r" + i).toList();
                List<String> names = IntStream.range(0, 1_000).mapToObj(form::formatted).sorted().toList();
                RuleParts parts = RuleParts.of(new RbacRule(verbs, List.of("apps"), resources, names, List.of()), namespace, Work.atMost(500_000));
                assertThat(parts.notGranted()).filteredOn(p -> p.verbs().contains("deletecollection")).as(form).isNotEmpty()
                        .allSatisfy(p -> assertThat(p.names()).isEqualTo(names));
            }
        }
    }

    @Test
    @DisplayName("To find out that there is no such request counts as the work it is: about ten times that of a request")
    void refusedRequests() {
        List<String> resources = IntStream.range(0, 1_000).mapToObj(i -> "r" + i).toList();
        for (String verb : List.of("get", "GET")) {
            RbacRule rule = new RbacRule(List.of(verb), List.of("apps"), resources, List.of(), List.of());
            if (verb.equals("get")) {
                assertThat(RuleParts.of(rule, null, Work.atMost(200_000)).granted()).isTrue();
                assertThatThrownBy(() -> RuleParts.of(rule, null, Work.atMost(15_000))).isInstanceOf(Work.ExhaustedException.class);
            } else {
                assertThatThrownBy(() -> RuleParts.of(rule, null, Work.atMost(200_000))).isInstanceOf(Work.ExhaustedException.class);
            }
        }
    }

    @Test
    @DisplayName("A kind of name does not hide another: each name of a rule gets what it gets alone")
    void kindsOfNames() {
        List<String> names = List.of("n", "m", "a", "", "*", "d/*", "e/*", "d/e/*", "/*", "//*", "x*", "x*/*", " ", "d/x", "d/", "identivyr-any");
        List<String> verbs = List.of("get", "list", "create", "deletecollection", "approve", "impersonate:associated-node", "GET");
        for (String[] of : new String[][] {{"", "pods"}, {"", "nodes"}, {"", "namespaces"}, {"certificates.k8s.io", "signers"}, {"authentication.k8s.io", "nodes"}, {"x.io", "y"}}) {
            for (String namespace : new String[] {null, "a"}) {
                RuleParts together = RuleParts.of(new RbacRule(verbs, List.of(of[0]), List.of(of[1]), names, List.of()), namespace, Work.unlimited());
                for (String name : names) {
                    // Beside the empty name a request for a collection is covered, so it stays in the rule.
                    RuleParts apart = RuleParts.of(new RbacRule(verbs, List.of(of[0]), List.of(of[1]), name.isEmpty() ? List.of("") : List.of("", name), List.of()),
                            namespace, Work.unlimited());
                    assertThat(about(together.notGranted(), name)).as(List.of(of) + " " + namespace + " '" + name + "'").isEqualTo(about(apart.notGranted(), name));
                    assertThat(about(together.undecided(), name)).as(List.of(of) + " " + namespace + " '" + name + "'").isEqualTo(about(apart.undecided(), name));
                }
            }
        }
    }

    @Test
    @DisplayName("The empty name stands for a request without a name, and no other name that nobody can ask for does")
    void emptyNameBesideAnother() {
        RuleParts parts = RuleParts.of(new RbacRule(List.of("get", "create"), List.of(""), List.of("pods"), List.of("", "x*"), List.of()), "a", Work.unlimited());
        assertThat(parts.undecided()).filteredOn(p -> p.verbs().contains("create")).singleElement().satisfies(p -> assertThat(p.names()).containsExactly("x*"));
    }

    private static Set<String> about(List<Part> parts, String name) {
        Set<String> out = new TreeSet<>();
        parts.stream().filter(p -> p.names().contains(name)).forEach(p -> p.verbs().forEach(v -> out.add(p.reason() + " " + v)));
        return out;
    }

    @Test
    @DisplayName("Fifty reasons of a kind are named, and then that there are more")
    void reasons() {
        Role gone = new Role("ClusterRole", null, "gone");
        Answer a = ask(world(List.of(PODS), IntStream.range(0, 51).mapToObj(i -> bound("a", "b" + i, gone)).toArray(Binding[]::new)), "a");
        assertThat(a.why()).filteredOn(r -> r.code().equals("role-not-found")).hasSize(50);
        assertThat(a.why()).contains(new Reason("more-reasons", "role-not-found")).hasSize(51);
    }

    @Test
    @DisplayName("The accounts themselves are not needed for the list")
    void accountsAreNotNeeded() {
        RbacWorld w = world(List.of(PODS), bound("a", "b1", READER));
        w.cover(new EntryKey("namespace:a", Kind.OBJECT, "k8s.service-account"), EntryResult.PARTIAL);
        assertThat(ask(w, "a").complete()).isTrue();
    }
}
