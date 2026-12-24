package io.identivyr.access.kubernetes;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatCode;
import static org.assertj.core.api.Assertions.assertThatIllegalArgumentException;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.identivyr.access.AccessResult.Confirmed;
import io.identivyr.access.AccessResult.Currency;
import io.identivyr.access.AccessResult.Denied;
import io.identivyr.access.AccessResult.Layer;
import io.identivyr.access.AccessResult.Outcome;
import io.identivyr.access.AccessResult.Unknown;
import io.identivyr.access.AccessResult;
import io.identivyr.access.Condition;
import io.identivyr.access.EvaluationProvenance;
import io.identivyr.access.EvaluationRefusedException;
import io.identivyr.access.Reason;
import io.identivyr.access.Witness.Step;
import io.identivyr.access.kubernetes.Agreement.Verdict;
import io.identivyr.access.kubernetes.GoldenCases.Answer;
import io.identivyr.access.kubernetes.GoldenCases.Binding;
import io.identivyr.access.kubernetes.GoldenCases.Case;
import io.identivyr.access.kubernetes.GoldenCases.Kind;
import io.identivyr.access.kubernetes.GoldenCases.Rbac;
import io.identivyr.access.kubernetes.GoldenCases.Request;
import io.identivyr.access.kubernetes.GoldenCases.Role;
import io.identivyr.access.kubernetes.GoldenCases.Rule;
import io.identivyr.observation.projection.Projection.Applicability;
import io.identivyr.observation.projection.Projection.EntryResult;
import io.identivyr.observation.projection.Projection.IdentityConfidence;
import io.identivyr.observation.projection.ProjectionEvidence.EntryKey;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.stream.Stream;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;
import org.junit.jupiter.params.provider.MethodSource;

/** The evaluator of M2-4 against the golden cases, and what it must not conclude when knowledge is taken away. */
class KubernetesRbacEvaluatorTest {

    private static final String A = "idv-m2-a";
    private static final String B = "idv-m2-b";
    private static final Set<String> NONE = Set.of();
    private static final KubernetesRequest PODS = KubernetesRequest.resource("get", "", "pods", null, A, null);

    private final RbacWorld world = RbacWorld.golden();

    static KubernetesRequest request(Request q) {
        return q.url() != null ? KubernetesRequest.url(q.verb(), q.url()) : KubernetesRequest.resource(q.verb(),
                q.apiGroup().equals("core") ? "" : q.apiGroup(), q.resource(), q.subresource(), q.namespace(), q.name());
    }

    /** The groups of a case are a hypothesis about a user; those of a ServiceAccount and of an anonymous request are not declared. */
    static Optional<Set<String>> declared(Case c) {
        return c.groupsKnown() && !c.user().startsWith("system:serviceaccount:") && !c.user().equals("system:anonymous")
                ? Optional.of(c.groups()) : Optional.empty();
    }

    private static AccessResult result(Case c) {
        return RbacWorld.golden().ask(c.user(), declared(c), request(c.request()));
    }

    static List<Case> cases() {
        return GoldenCases.all();
    }

    @ParameterizedTest
    @MethodSource("cases")
    @DisplayName("Every golden case has the expected answer, the artefacts of the oracle included")
    void golden(Case c) {
        AccessResult r = result(c);
        assertThat(r.outcome().name()).isEqualTo(c.expected().name());
        assertThat(r.layer()).isEqualTo(Layer.L1);
        assertThat(r.definitive()).as("nothing is definitive with one list per type").isFalse();
        if (r instanceof Denied) {
            assertThat(r.conditionalOn()).isEqualTo(declared(c).isPresent() ? Set.of("declared-groups") : Set.of());
        }
        if (r.outcome() != Outcome.UNKNOWN) {
            assertThat(r.currency()).contains(Currency.UNCERTAIN);
            assertThat(r.reasons()).extracting(Reason::code).contains("cross-consistency-scope");
        }
    }

    @Test
    @DisplayName("Agreement with the cluster: every decided case, and nothing else is counted as agreement")
    void agreement() {
        Agreement a = Agreement.compare(GoldenCases.all(), c -> Answer.valueOf(result(c).outcome().name()));
        assertThat(a.failures()).isEmpty();
        long decided = GoldenCases.all().stream().filter(c -> c.kind() == Kind.IN_DOMAIN && c.expected() != Answer.UNKNOWN).count();
        assertThat(a.count(Verdict.AGREE)).isEqualTo((int) decided).isGreaterThan(55);
    }

    // --- Users, groups and hypotheses ----------------------------------------------------------------

    @Test
    @DisplayName("A user whose groups nobody declared is never DENIED, and the answer names what would decide")
    void neverDeniedWithoutGroups() {
        for (Case c : GoldenCases.all()) {
            if (KubernetesUser.of(c.user()).allGroupsDerived()) {
                continue;
            }
            assertThat(world.ask(c.user(), Optional.empty(), request(c.request())).outcome()).as("%s", c).isNotEqualTo(Outcome.DENIED);
        }
        Unknown r = (Unknown) world.ask("zed", Optional.empty(), PODS);
        assertThat(r.reasons()).containsExactly(Reason.of("user-groups-not-observed"));
        assertThat(r.residual()).containsExactly(Condition.of("member-of", "corp:devs"), Condition.of("member-of", "system:masters"));
    }

    @Test
    @DisplayName("A grant to the name needs no hypothesis, even when one is made; a grant to a declared group is conditional on it")
    void hypotheses() {
        AccessResult direct = world.ask("alice", Optional.of(Set.of("corp:devs")), PODS);
        assertThat(direct.outcome()).isEqualTo(Outcome.CONFIRMED);
        assertThat(direct.conditionalOn()).isEmpty();
        AccessResult supposed = world.ask("zed", Optional.of(Set.of("corp:devs")), PODS);
        assertThat(supposed.outcome()).isEqualTo(Outcome.CONFIRMED);
        assertThat(supposed.conditionalOn()).containsExactly("declared-groups");
        assertThat(supposed.provenance().assumptions()).containsEntry("declared-groups", "[\"corp:devs\"]");
        AccessResult other = world.ask("zed", Optional.of(Set.of("corp:devs", "x")), PODS);
        assertThat(other.semanticDigest()).isNotEqualTo(supposed.semanticDigest());
        assertThat(other.contextDigest()).isNotEqualTo(supposed.contextDigest());
        AccessResult denied = world.ask("zed", Optional.of(NONE), PODS);
        assertThat(denied.outcome()).isEqualTo(Outcome.DENIED);
        assertThat(denied.conditionalOn()).containsExactly("declared-groups");
    }

    @Test
    @DisplayName("system:masters and nodes are out of domain, whatever RBAC says")
    void outOfDomain() {
        for (String user : List.of("alice", "root")) {
            AccessResult r = world.ask(user, Optional.of(Set.of("system:masters")), PODS);
            assertThat(r.reasons()).containsExactly(new Reason("out-of-domain", "subject-in-system-masters"));
        }
        assertThat(world.ask("system:node:n1", Optional.empty(), PODS).reasons()).containsExactly(new Reason("out-of-domain", "subject-is-a-node"));
        assertThat(world.ask("alice", Optional.of(Set.of("system:nodes")), PODS).reasons())
                .containsExactly(new Reason("out-of-domain", "subject-is-a-node"));
    }

    @Test
    @DisplayName("A hypothesis that the API server would contradict gives no answer")
    void incompatibleHypotheses() {
        String account = "system:serviceaccount:" + A + ":sa-app";
        for (var q : List.of(Map.entry(account, "corp:devs"), Map.entry(account, "system:serviceaccounts:" + B),
                Map.entry("system:anonymous", "system:authenticated"), Map.entry("zed", "system:serviceaccounts"),
                Map.entry("zed", "system:serviceaccounts:" + B), Map.entry("zed", "system:unauthenticated"))) {
            AccessResult r = world.ask(q.getKey(), Optional.of(Set.of(q.getValue())), PODS);
            assertThat(r.outcome()).as("%s", q).isEqualTo(Outcome.UNKNOWN);
            assertThat(r.reasons()).containsExactly(new Reason("incompatible-assumption", "declared-groups"));
        }
        assertThat(world.ask(account, Optional.of(Set.of("system:serviceaccounts")), PODS).outcome()).isEqualTo(Outcome.CONFIRMED);
        assertThat(world.ask("zed", Optional.of(Set.of("system:authenticated")), PODS).outcome()).isEqualTo(Outcome.DENIED);
    }

    @Test
    @DisplayName("A ServiceAccount is granted by name, and the answer says so if the account was not observed")
    void accounts() {
        KubernetesRequest exec = KubernetesRequest.resource("create", "", "pods", "exec", A, "p");
        assertThat(world.ask("system:serviceaccount:" + A + ":sa-missing", Optional.empty(), exec).reasons()).extracting(Reason::code)
                .contains("service-account-not-observed");
        Confirmed known = (Confirmed) world.ask("system:serviceaccount:" + B + ":sa-other", Optional.empty(), PODS);
        assertThat(known.reasons()).extracting(Reason::code).doesNotContain("service-account-not-observed");
        assertThat(known.witness().steps().getFirst()).extracting(Step::kind, Step::name)
                .containsExactly(io.identivyr.access.Witness.StepKind.RULE, "k8s.service-account-group");
        world.state("k8s.service-account sa-" + B + "-sa-other", Applicability.NOT_OBSERVED_IN_COMPLETE_RUN);
        assertThat(world.ask("system:serviceaccount:" + B + ":sa-other", Optional.empty(), PODS).reasons()).extracting(Reason::code)
                .contains("service-account-not-observed");
        for (String bad : List.of("system:serviceaccount:x", "system:serviceaccount:a:b:c", "system:serviceaccount::b")) {
            assertThatIllegalArgumentException().isThrownBy(() -> world.ask(bad, Optional.empty(), PODS));
        }
    }

    // --- Coverage and states ---------------------------------------------------------------------------

    @Test
    @DisplayName("The entries an answer depends on: the cluster always, a namespace only for a request in it")
    void dependencies() {
        KubernetesRbacEvaluator e = new KubernetesRbacEvaluator();
        assertThat(e.dependencies(PODS.askedFor("k8s", "x")).entries()).containsOnlyKeys("k8s").extractingByKey("k8s").asInstanceOf(
                org.assertj.core.api.InstanceOfAssertFactories.collection(EntryKey.class)).hasSize(12)
                .noneMatch(k -> k.type().equals("k8s.binds-role") || k.type().equals("k8s.subject-service-account"))
                .extracting(EntryKey::partition).containsOnly("cluster", "namespace:" + A);
        for (KubernetesRequest q : List.of(KubernetesRequest.url("get", "/x"), KubernetesRequest.resource("get", "", "nodes", null, null, null))) {
            assertThat(e.dependencies(q.askedFor("k8s", "x")).entries().get("k8s")).hasSize(6).extracting(EntryKey::partition).containsOnly("cluster");
        }
    }

    @Test
    @DisplayName("DENIED needs every entry it depends on, and needs no other")
    void deniedNeedsItsEntries() {
        Set<EntryKey> needed = new KubernetesRbacEvaluator().dependencies(PODS.askedFor("k8s", "x")).entries().get("k8s");
        for (EntryKey k : List.copyOf(world.coverage.keySet())) {
            for (EntryResult result : EntryResult.values()) {
                RbacWorld w = RbacWorld.golden();
                w.cover(k, result);
                assertThat(w.ask("nobody", Optional.of(NONE), PODS).outcome()).as("%s %s", k, result)
                        .isEqualTo(result == EntryResult.COMPLETE_ELIGIBLE || !needed.contains(k) ? Outcome.DENIED : Outcome.UNKNOWN);
            }
            RbacWorld w = RbacWorld.golden();
            w.coverage.remove(k);
            assertThat(w.ask("nobody", Optional.of(NONE), PODS).outcome()).as("without %s", k)
                    .isEqualTo(needed.contains(k) ? Outcome.UNKNOWN : Outcome.DENIED);
        }
    }

    @Test
    @DisplayName("A namespace outside the discovery is UNKNOWN, but a grant for the whole cluster holds there too")
    void uncoveredNamespace() {
        KubernetesRequest q = KubernetesRequest.resource("list", "apps", "deployments", null, "elsewhere", null);
        assertThat(world.ask("dave", Optional.of(NONE), q).outcome()).isEqualTo(Outcome.UNKNOWN);
        assertThat(world.ask("dave", Optional.of(NONE), q).reasons()).hasSize(6).extracting(Reason::code).containsOnly("coverage-not-reported");
        assertThat(world.ask("carol", Optional.of(NONE), q).outcome()).isEqualTo(Outcome.CONFIRMED);
    }

    @Test
    @DisplayName("A cluster whose identity is in question is never the ground of a DENIED")
    void identity() {
        for (IdentityConfidence i : IdentityConfidence.values()) {
            KubernetesFacts f = new KubernetesFacts(RbacWorld.source(i), world.objects.values(), world.relationships.values(), world.coverage.values());
            assertThat(RbacWorld.ask(f, "nobody", Optional.of(NONE), PODS).outcome()).as("%s", i)
                    .isEqualTo(i.name().contains("CONFLICT") ? Outcome.UNKNOWN : Outcome.DENIED);
        }
    }

    /** The only derivation of "alice gets pods": the six facts it needs. */
    static Stream<String> premises() {
        RbacWorld w = RbacWorld.golden();
        String binding = "b-RoleBinding-" + A + "-rb-alice-pods";
        String role = "r-Role-" + A + "-reader-pods";
        String rule = w.relationships.values().stream().filter(r -> r.type().equals("k8s.has-rule") && r.from().nativeId().equals(role))
                .findFirst().orElseThrow().to().nativeId();
        String subject = binding + ":User-null-alice";
        return Stream.of("k8s.role-binding " + binding, "k8s.role " + role, "k8s.policy-rule " + rule, "k8s.has-rule " + rule,
                "k8s.binding-subject " + subject, "k8s.has-subject " + subject);
    }

    @ParameterizedTest
    @MethodSource("premises")
    @DisplayName("Each premise in each state: used, open, or absent, and never DENIED while it is open")
    void states(String premise) {
        assertThat(world.objects.containsKey(premise) || world.relationships.containsKey(premise)).isTrue();
        for (Applicability a : Applicability.values()) {
            RbacWorld w = RbacWorld.golden();
            w.state(premise, a);
            AccessResult r = w.ask("alice", Optional.of(NONE), PODS);
            switch (a) {
                case CONTEMPORARY, UNCERTAIN -> {
                    assertThat(r.outcome()).isEqualTo(Outcome.CONFIRMED);
                    assertThat(r.reasons().stream().anyMatch(x -> x.code().equals("evidence-stale"))).isEqualTo(a == Applicability.UNCERTAIN);
                }
                case UNKNOWN, HISTORICAL_ONLY -> {
                    assertThat(r.outcome()).as("%s", a).isEqualTo(Outcome.UNKNOWN);
                    assertThat(r.reasons()).isNotEmpty().extracting(Reason::code).containsOnly("premise-unknown");
                }
                // The parent still counts its part, so a part alone that went missing is a contradiction and not an absence.
                case NOT_OBSERVED_IN_COMPLETE_RUN -> assertThat(r.outcome()).isEqualTo(
                        premise.startsWith("k8s.role") ? Outcome.DENIED : Outcome.UNKNOWN);
            }
        }
    }

    @Test
    @DisplayName("A fact that cannot be read could be anything, and prevents DENIED only where it could grant")
    void unreadable() {
        String rule = premises().filter(p -> p.startsWith("k8s.policy-rule")).findFirst().orElseThrow();
        String role = rule.replace("k8s.policy-rule", "k8s.role").replaceFirst(":[^:]*$", "");
        String binding = "k8s.role-binding b-RoleBinding-" + A + "-rb-alice-pods";
        String subject = "k8s.binding-subject b-RoleBinding-" + A + "-rb-alice-pods:User-null-alice";
        KubernetesRequest secrets = KubernetesRequest.resource("delete", "", "secrets", null, A, "s");
        // A binding or subject that cannot be read could concern anybody; a rule or role only those it is bound to.
        record Broken(String key, String fact, String value, Outcome bound, Outcome other) { }
        Outcome yes = Outcome.CONFIRMED;
        Outcome no = Outcome.DENIED;
        Outcome open = Outcome.UNKNOWN;
        for (Broken b : List.of(new Broken(rule, "verbs", "get", open, no), new Broken(rule, "verbs", null, open, no),
                new Broken(rule, "resources", "[\"pods\"", open, no), new Broken(rule, "resource_names_2", "x", open, no),
                new Broken(role, "rule_count", "2", open, no), new Broken(role, "rule_count", null, open, no),
                new Broken(role, "name", null, open, no), new Broken(binding, "role_ref_name", null, open, no),
                new Broken(binding, "role_ref_kind", "Other", open, no), new Broken(subject, "kind", "Robot", no, no),
                new Broken(subject, "name", null, no, no), new Broken(binding, "subject_count", "2", no, no))) {
            RbacWorld w = RbacWorld.golden();
            w.change(b.key(), f -> {
                f.remove(b.fact());
                if (b.value() != null) {
                    f.put(b.fact(), b.value());
                }
                return f;
            });
            assertThat(w.ask("alice", Optional.of(NONE), secrets).outcome()).as("%s, bound", b).isEqualTo(b.bound());
            assertThat(w.ask("nobody", Optional.of(NONE), secrets).outcome()).as("%s, another user", b).isEqualTo(b.other());
            assertThat(w.ask("nobody", Optional.of(NONE), PODS).outcome()).as("%s, a request the role grants", b)
                    .isEqualTo(b.key().equals(subject) || b.fact().equals("subject_count") ? open : no);
        }
        assertThat(world.ask("alice", Optional.of(NONE), PODS).outcome()).isEqualTo(yes);
    }

    @Test
    @DisplayName("Two usable roles of one name: neither is chosen")
    void ambiguousName() {
        String role = "k8s.role r-Role-" + A + "-exec-only";
        world.change(role, f -> {
            f.put("name", "reader-pods");
            return f;
        });
        AccessResult r = world.ask("alice", Optional.of(NONE), PODS);
        assertThat(r.outcome()).isEqualTo(Outcome.UNKNOWN);
        assertThat(r.reasons()).extracting(Reason::code).containsOnly("ambiguous-name");
        // A role made again: its predecessor, no longer seen but not known to be gone, does not hide it.
        world.state(role, Applicability.UNKNOWN);
        assertThat(world.ask("alice", Optional.of(NONE), PODS).outcome()).isEqualTo(Outcome.CONFIRMED);
        // The other way round only the unknown one grants this, and that prevents DENIED.
        AccessResult exec = world.ask("alice", Optional.of(NONE), KubernetesRequest.resource("create", "", "pods", "exec", A, null));
        assertThat(exec.outcome()).isEqualTo(Outcome.UNKNOWN);
        assertThat(exec.reasons()).as("the known one contradicts it").contains(new Reason("ambiguous-name", role.replace(' ', '/')));
    }

    @Test
    @DisplayName("Read under one consistency claim and contemporary, a witness is contemporary: the limit is the evidence, not the code")
    void oneScope() {
        List.copyOf(world.coverage.keySet()).forEach(k -> world.cover(k, EntryResult.COMPLETE_ELIGIBLE, "one"));
        assertThat(world.ask("alice", Optional.empty(), PODS).definitive()).isTrue();
        assertThat(world.ask("system:serviceaccount:" + A + ":sa-app", Optional.empty(), PODS.verb().equals("get")
                ? KubernetesRequest.resource("delete", "", "nodes", null, null, "n") : PODS).definitive()).isTrue();
        assertThat(world.ask("nobody", Optional.of(NONE), PODS).definitive()).as("conditional, so never definitive").isFalse();
        EntryKey one = world.coverage.keySet().stream().filter(k -> k.type().equals("k8s.role") && k.partition().endsWith(A)).findFirst().orElseThrow();
        world.cover(one, EntryResult.COMPLETE_ELIGIBLE, "other");
        assertThat(world.ask("alice", Optional.empty(), PODS).definitive()).isFalse();
    }

    // --- The request ----------------------------------------------------------------------------------------

    @Test
    @DisplayName("A name is no protection for create: a rule restricted to names decides nothing there")
    void namesAndCreate() {
        AccessResult r = world.ask("hank", Optional.of(NONE), KubernetesRequest.resource("create", "", "configmaps", null, A, "only-this"));
        assertThat(r.outcome()).isEqualTo(Outcome.UNKNOWN);
        assertThat(r.reasons()).extracting(Reason::code).containsExactly("name-not-known-when-authorized");
        assertThat(world.ask("hank", Optional.of(NONE), KubernetesRequest.resource("create", "", "configmaps", null, A, "other")).outcome())
                .isEqualTo(Outcome.DENIED);
        assertThat(world.ask("hank", Optional.of(NONE), KubernetesRequest.resource("get", "", "configmaps", null, A, "only-this")).outcome())
                .isEqualTo(Outcome.CONFIRMED);
    }

    @Test
    @DisplayName("What is not a request is refused, not answered")
    void invalidRequests() {
        for (org.assertj.core.api.ThrowableAssert.ThrowingCallable bad : List.<org.assertj.core.api.ThrowableAssert.ThrowingCallable>of(
                () -> KubernetesRequest.resource("*", "", "pods", null, A, null), () -> KubernetesRequest.resource("get", "", "*", null, A, null),
                () -> KubernetesRequest.resource("get", "", "pods/log", null, A, null), () -> KubernetesRequest.resource("get", null, "pods", null, A, null),
                () -> KubernetesRequest.resource("get", "", "pods", null, "", null), () -> KubernetesRequest.resource(" ", "", "pods", null, A, null),
                () -> KubernetesRequest.resource("get", "", "namespaces", null, null, A), () -> KubernetesRequest.resource("get", "", "pods", null, A, "a\nb"),
                () -> KubernetesRequest.url("get", "healthz"), () -> KubernetesRequest.url("get", "/healthz?verbose"),
                () -> KubernetesRequest.url("get", "/healthz#x"), () -> KubernetesRequest.url("get", "/api/v1/pods"),
                () -> KubernetesRequest.url("get", "//api/v1/namespaces/a/"), () -> KubernetesRequest.url("get", "/apis/apps/v1/deployments"),
                () -> KubernetesRequest.resource("get", "", "namespaces", null, A, null),
                () -> KubernetesRequest.resource("get", "", "namespaces", null, A, "b"),
                () -> KubernetesRequest.resource("update", "", "namespaces", "finalize", null, A),
                () -> KubernetesRequest.resource("create", "", "namespaces", null, A, A),
                () -> KubernetesRequest.resource("list", "", "namespaces", null, A, null),
                () -> KubernetesRequest.resource("watch", "", "namespaces", null, A, null),
                () -> KubernetesRequest.resource("watch", "", "namespaces", null, A, "b"),
                () -> KubernetesRequest.resource("list", "", "namespaces", null, A, A),
                () -> KubernetesRequest.resource("get", "", "namespaces", null, null, null),
                () -> KubernetesRequest.resource("update", "", "namespaces", "finalize", null, null),
                () -> KubernetesRequest.resource("deletecollection", "", "namespaces", null, A, null),
                () -> new KubernetesRequest("get", "", "pods", null, null, null, "/x"))) {
            assertThatIllegalArgumentException().isThrownBy(bad);
        }
        assertThatCode(() -> {
            KubernetesRequest.resource("get", "", "namespaces", null, A, A);
            KubernetesRequest.resource("watch", "", "namespaces", null, A, A); // /api/v1/watch/namespaces/a
            KubernetesRequest.resource("watch", "", "namespaces", null, null, A); // a field selector
            KubernetesRequest.resource("update", "", "namespaces", "finalize", A, A);
            KubernetesRequest.resource("create", "", "namespaces", "finalize", A, A); // of one namespace, not of the collection
            KubernetesRequest.resource("create", "", "namespaces", null, null, null);
            KubernetesRequest.resource("list", "", "namespaces", null, null, A); // a field selector
            KubernetesRequest.resource("create", "other.example", "namespaces", null, A, "x"); // another resource of that name
            for (String url : List.of("/", "/api", "/api/v1", "/api/v1/", "/apis", "/apis/apps", "/apis/apps/v1", "/apiserver/a/b/c", "/healthz/a/b/c")) {
                KubernetesRequest.url("get", url);
            }
        }).doesNotThrowAnyException();
        KubernetesRequest all = KubernetesRequest.resource("get", "apps", "deployments", "scale", A, "a\"b\\c");
        assertThat(KubernetesRequest.of(all.askedFor("k8s", "x"))).isEqualTo(all);
        assertThat(KubernetesRequest.of(PODS.askedFor("k8s", "x"))).isEqualTo(PODS);
    }

    private static KubernetesRequest resource(String verb, String group, String resource, String sub, String namespace, String name) {
        return KubernetesRequest.resource(verb, group, resource, sub, namespace, name);
    }

    @Test
    @DisplayName("The verb of a resource is the one the API server derives: no HTTP method, no upper case")
    void verbsOfResources() {
        for (String verb : List.of("GET", "Get", "post", "put", "head", "options", "connect", "trace")) {
            assertThatIllegalArgumentException().as(verb).isThrownBy(() -> resource(verb, "", "secrets", null, A, "x"));
        }
        for (String verb : List.of("get", "list", "watch", "create", "update", "patch", "delete", "deletecollection", "use", "approve")) {
            assertThatCode(() -> resource(verb, "", "secrets", null, A, null)).as(verb).doesNotThrowAnyException();
        }
        assertThatIllegalArgumentException().isThrownBy(() -> KubernetesRequest.url("GET", "/healthz"));
        for (String verb : List.of("get", "head", "post", "put", "patch", "delete", "options", "connect", "trace", "list")) {
            assertThatCode(() -> KubernetesRequest.url(verb, "/healthz")).as(verb).doesNotThrowAnyException();
        }
    }

    @Test
    @DisplayName("LIST /metrics is a request the server answers, and an answer about it says that the method is unusual")
    void unusualMethods() {
        AccessResult list = world.ask("yuri", Optional.of(NONE), KubernetesRequest.url("list", "/idv-exact"));
        assertThat(list.outcome()).isEqualTo(Outcome.CONFIRMED);
        assertThat(list.reasons()).extracting(Reason::code).contains("not-a-standard-http-method");
        assertThat(world.ask("yuri", Optional.of(NONE), KubernetesRequest.url("get", "/idv-exact")).outcome()).isEqualTo(Outcome.DENIED);
        assertThat(world.ask("rosa", Optional.of(NONE), KubernetesRequest.url("get", "/idv-exact")).reasons()).extracting(Reason::code)
                .doesNotContain("not-a-standard-http-method");
    }

    @Test
    @DisplayName("Names are written as the API writes them: another spelling is refused and not denied")
    void spelling() {
        for (List<String> q : List.of(List.of("", "Pods"), List.of("Apps", "deployments"), List.of("core", "pods"), List.of("apps/v1", "deployments"),
                List.of("", "deployments"), List.of("", "widgets"))) {
            assertThatIllegalArgumentException().as("%s", q).isThrownBy(() -> resource("get", q.get(0), q.get(1), null, A, "x"));
        }
        assertThatIllegalArgumentException().isThrownBy(() -> resource("get", "", "pods", "Log", A, "x"));
    }

    @Test
    @DisplayName("A resource of the whole cluster has no namespace, and one of a namespace needs it, except to be listed or watched")
    void scopes() {
        for (String verb : List.of("get", "list", "watch", "create", "update", "patch", "delete", "deletecollection", "escalate")) {
            assertThatIllegalArgumentException().as(verb).isThrownBy(() -> resource(verb, "rbac.authorization.k8s.io", "clusterroles", null, A, null));
            assertThatIllegalArgumentException().as(verb).isThrownBy(() -> resource(verb, "", "nodes", null, A, null));
            assertThatCode(() -> resource(verb, "", "nodes", null, null, null)).as(verb).doesNotThrowAnyException();
            if (verb.equals("list") || verb.equals("watch")) {
                assertThatCode(() -> resource(verb, "", "pods", null, null, null)).as(verb).doesNotThrowAnyException();
            } else {
                assertThatIllegalArgumentException().as(verb).isThrownBy(() -> resource(verb, "", "pods", null, null, "x"));
            }
        }
        assertThatIllegalArgumentException().isThrownBy(() -> resource("impersonate", "", "users", null, A, "alice"));
        assertThatIllegalArgumentException().isThrownBy(() -> resource("bind", "", "nodes", null, A, null));
        // The server asks for this one in the namespace of the RoleBinding that is written.
        assertThatCode(() -> resource("bind", "rbac.authorization.k8s.io", "clusterroles", null, A, "x")).doesNotThrowAnyException();
        assertThat(ResourceScope.of("", "secrets")).isEqualTo(ResourceScope.NAMESPACED);
        assertThat(ResourceScope.of("apps", "secrets")).isEqualTo(ResourceScope.NOT_KNOWN);
        assertThat(ResourceScope.of("storage.k8s.io", "csistoragecapacities")).isEqualTo(ResourceScope.NAMESPACED);
        assertThat(ResourceScope.of("storage.k8s.io", "storageclasses")).isEqualTo(ResourceScope.CLUSTER);
    }

    @Test
    @DisplayName("A subresource belongs to one object: it is not listed, watched or deleted together")
    void collectionsOfSubresources() {
        for (String verb : List.of("list", "watch", "deletecollection")) {
            assertThatIllegalArgumentException().as(verb).isThrownBy(() -> resource(verb, "", "pods", "log", A, "p"));
        }
        assertThatCode(() -> resource("delete", "", "pods", "proxy", A, "p")).doesNotThrowAnyException();
    }

    @Test
    @DisplayName("Where nobody knows whether a resource is namespaced, the answers that depend on it say so")
    void scopeNotObserved() {
        KubernetesRequest inside = resource("get", "example.org", "widgets", null, B, "x");
        AccessResult throughRoleBinding = world.ask("erin", Optional.of(NONE), inside);
        assertThat(throughRoleBinding.outcome()).isEqualTo(Outcome.CONFIRMED);
        assertThat(throughRoleBinding.reasons()).extracting(Reason::code).contains("resource-scope-not-observed");
        AccessResult throughClusterRoleBinding = world.ask("sam", Optional.of(NONE), inside);
        assertThat(throughClusterRoleBinding.outcome()).isEqualTo(Outcome.CONFIRMED);
        assertThat(throughClusterRoleBinding.reasons()).extracting(Reason::code).doesNotContain("resource-scope-not-observed");
        assertThat(world.ask("erin", Optional.of(NONE), resource("get", "", "secrets", null, B, "x")).reasons()).extracting(Reason::code)
                .doesNotContain("resource-scope-not-observed");
        // Without a namespace: a request for a namespaced resource would need one, and erin has the grant in B.
        KubernetesRequest outside = resource("get", "example.org", "widgets", null, null, "x");
        assertThat(world.ask("erin", Optional.of(NONE), outside).reasons()).containsExactly(Reason.of("resource-scope-not-observed"));
        assertThat(world.ask("sam", Optional.of(NONE), outside).outcome()).isEqualTo(Outcome.CONFIRMED);
        assertThat(world.ask("erin", Optional.of(NONE), resource("list", "example.org", "widgets", null, null, null)).outcome()).isEqualTo(Outcome.DENIED);
        assertThat(world.ask("nobody", Optional.of(NONE), inside).outcome()).isEqualTo(Outcome.DENIED);
        assertThat(world.ask("nobody", Optional.of(NONE), KubernetesRequest.url("get", "/idv-exact")).outcome()).isEqualTo(Outcome.DENIED);
    }

    @Test
    @DisplayName("One namespace can be watched in itself, and a RoleBinding grants that")
    void watchOneNamespace() {
        assertThat(world.ask("xena", Optional.of(NONE), resource("watch", "", "namespaces", null, A, A)).outcome()).isEqualTo(Outcome.CONFIRMED);
        assertThat(world.ask("xena", Optional.of(NONE), resource("watch", "", "namespaces", null, B, B)).outcome()).isEqualTo(Outcome.DENIED);
        assertThat(world.ask("xena", Optional.of(NONE), resource("watch", "", "namespaces", null, null, A)).outcome()).isEqualTo(Outcome.DENIED);
    }

    @Test
    @DisplayName("A rule for the empty name covers a request that is sent without a name, and no object")
    void emptyName() {
        for (List<String> names : List.of(List.of(""), List.of("", "x"))) {
            for (String verb : List.of("list", "watch", "create", "deletecollection", "escalate")) {
                RbacWorld w = small(List.of(rule(verb, "roles", Set.copyOf(names))), bound("b", "User", "u"));
                assertThat(w.ask("u", Optional.of(NONE), resource(verb, "rbac.authorization.k8s.io", "roles", null, A, null)).outcome())
                        .as("%s %s", verb, names).isEqualTo(Outcome.CONFIRMED);
            }
        }
        // bind is always checked for the role that the binding refers to.
        RbacWorld bind = small(List.of(rule("bind", "roles", Set.of(""))), bound("b", "User", "u"));
        assertThat(bind.ask("u", Optional.of(NONE), resource("bind", "rbac.authorization.k8s.io", "roles", null, A, null)).outcome())
                .isEqualTo(Outcome.UNKNOWN);
        // These cannot be sent without a name, so the rule grants nothing that could be named here; the evaluator does not go that far.
        for (String verb : List.of("get", "update", "patch", "delete")) {
            RbacWorld w = small(List.of(rule(verb, "roles", Set.of(""))), bound("b", "User", "u"));
            assertThat(w.ask("u", Optional.of(NONE), resource(verb, "rbac.authorization.k8s.io", "roles", null, A, null)).outcome()).as(verb)
                    .isEqualTo(Outcome.UNKNOWN);
        }
    }

    @Test
    @DisplayName("A name the server may not see: a rule for it or for the empty name decides nothing, also when made as somebody else")
    void nameTheServerMayNotSee() {
        for (String prefix : List.of("", "impersonate-on:user-info:")) {
            for (String verb : List.of("create", "deletecollection", "escalate")) {
                for (List<String> names : List.of(List.of(""), List.of("y"), List.of("", "y"), List.of("", "x"))) {
                    AccessResult r = asked(prefix + verb, "rbac.authorization.k8s.io", "roles", names, A, "y");
                    assertThat(r.outcome()).as("%s%s %s", prefix, verb, names).isEqualTo(Outcome.UNKNOWN);
                    assertThat(r.reasons()).extracting(Reason::code).containsExactly("name-not-known-when-authorized");
                }
                assertThat(asked(prefix + verb, "rbac.authorization.k8s.io", "roles", List.of("x"), A, "y").outcome()).as(verb).isEqualTo(Outcome.DENIED);
                assertThat(asked(prefix + verb, "rbac.authorization.k8s.io", "roles", List.of(""), A, null).outcome()).as(verb)
                        .isEqualTo(Outcome.CONFIRMED);
            }
            // The name of these is known: that of a field selector for list and watch, that of the path or of the role for the others.
            for (String verb : List.of("list", "watch", "get", "update", "patch", "delete", "bind")) {
                assertThat(asked(prefix + verb, "rbac.authorization.k8s.io", "roles", List.of(""), A, "y").outcome()).as(verb).isEqualTo(Outcome.DENIED);
                assertThat(asked(prefix + verb, "rbac.authorization.k8s.io", "roles", List.of("y"), A, "y").outcome()).as(verb).isEqualTo(Outcome.CONFIRMED);
            }
            RbacWorld exec = small(List.of(rule(prefix + "create", "pods/exec", Set.of(""))), bound("b", "User", "u"));
            assertThat(exec.ask("u", Optional.of(NONE), resource(prefix + "create", "", "pods", "exec", A, "y")).outcome()).isEqualTo(Outcome.DENIED);
        }
        assertThat(asked("impersonate-on:user-info:list", "", "pods", List.of("y"), null, null).outcome()).isEqualTo(Outcome.DENIED);
        assertThatIllegalArgumentException().isThrownBy(() -> resource("impersonate-on:user-info:create", "", "pods", null, null, "y"));
        assertThatIllegalArgumentException().isThrownBy(() -> resource("impersonate-on:user-info:post", "", "pods", null, A, "y"));
        assertThat(asked("impersonate-on:user-info:list", "example.org", "widgets", List.of("y"), null, null).outcome()).isEqualTo(Outcome.DENIED);
        assertThat(KubernetesRequest.url("impersonate-on:user-info:get", "/metrics").unusualMethod()).isFalse();
        assertThat(KubernetesRequest.url("impersonate-on:user-info:list", "/metrics").unusualMethod()).isTrue();
        // Constrained impersonation asks for these in its own API group; the checks for the identity are no requests.
        assertThat(ResourceScope.of("authentication.k8s.io", "users")).isEqualTo(ResourceScope.CLUSTER);
        assertThat(ResourceScope.of("authentication.k8s.io", "serviceaccounts")).isEqualTo(ResourceScope.NAMESPACED);
        // A mode is not a verb, whatever its name.
        assertThat(asked("impersonate:create", "authentication.k8s.io", "users", List.of("ann"), null, "ann").outcome()).isEqualTo(Outcome.CONFIRMED);
        assertThat(asked("impersonate:user-info", "authentication.k8s.io", "users", List.of("ann"), null, "ann").outcome()).isEqualTo(Outcome.CONFIRMED);
    }

    @Test
    @DisplayName("A rule without names and the same rule for the empty name are two rules")
    void sameRuleWithTheEmptyName() {
        for (List<Rule> rules : List.of(List.of(rule("get", "pods", Set.of()), rule("get", "pods", Set.of(""))),
                List.of(rule("get", "pods", Set.of("")), rule("get", "pods", Set.of())))) {
            assertThat(small(rules, bound("b", "User", "u")).ask("u", Optional.of(NONE), resource("get", "", "pods", null, A, "x")).outcome())
                    .isEqualTo(Outcome.CONFIRMED);
        }
    }

    @Test
    @DisplayName("A name the server replaces: the domain of a signer, and * for the node of the ServiceAccount itself")
    void nameTheServerReplaces() {
        for (String verb : List.of("approve", "sign", "attest")) {
            assertThat(asked(verb, "certificates.k8s.io", "signers", List.of("example.com/*"), null, "example.com/a").outcome()).as(verb)
                    .isEqualTo(Outcome.CONFIRMED);
            assertThat(asked(verb, "certificates.k8s.io", "signers", List.of("example.com/a"), null, "example.com/a").outcome()).as(verb)
                    .isEqualTo(Outcome.CONFIRMED);
            for (String other : List.of("example.org/*", "example.com/b", "example.com", "*", "")) {
                assertThat(asked(verb, "certificates.k8s.io", "signers", List.of(other), null, "example.com/a").outcome()).as("%s %s", verb, other)
                        .isEqualTo(Outcome.DENIED);
            }
        }
        // Only for signers of that API group is this a pattern.
        assertThat(asked("get", "certificates.k8s.io", "clustertrustbundles", List.of("a/*"), null, "a/b").outcome()).isEqualTo(Outcome.DENIED);
        assertThat(asked("approve", "example.org", "signers", List.of("a/*"), A, "a/b").outcome()).isEqualTo(Outcome.DENIED);
        assertThat(asked("impersonate:associated-node", "authentication.k8s.io", "nodes", List.of("*"), null, "n").outcome()).isEqualTo(Outcome.CONFIRMED);
        assertThat(asked("impersonate:associated-node", "authentication.k8s.io", "nodes", List.of("n"), null, "n").outcome()).isEqualTo(Outcome.DENIED);
        assertThat(asked("impersonate:arbitrary-node", "authentication.k8s.io", "nodes", List.of("n"), null, "n").outcome()).isEqualTo(Outcome.CONFIRMED);
        assertThat(asked("impersonate:arbitrary-node", "authentication.k8s.io", "nodes", List.of("*"), null, "n").outcome()).isEqualTo(Outcome.DENIED);
    }

    /** One rule of a ClusterRole for the whole cluster, and one question. */
    private static AccessResult asked(String verb, String group, String resource, List<String> names, String namespace, String name) {
        Role role = new Role("ClusterRole", null, "c");
        RbacWorld w = new RbacWorld(new Rbac(List.of(role), List.of(new Rule(role, Set.of(verb), Set.of("*"), Set.of(resource), Set.copyOf(names), Set.of())),
                List.of(new Binding("ClusterRoleBinding", null, "b", "ClusterRole", "c", "User", null, "u"))), A);
        return w.ask("u", Optional.of(NONE), resource(verb, group, resource, null, namespace, name));
    }

    @Test
    @DisplayName("Asked without a name, what is granted for a name is not denied; only a collection is a request without one")
    void nameNotGiven() {
        for (String verb : List.of("get", "update", "patch", "delete", "create", "bind")) {
            RbacWorld w = small(List.of(rule(verb, "roles", Set.of("x"))), bound("b", "User", "u"));
            AccessResult r = w.ask("u", Optional.of(NONE), resource(verb, "rbac.authorization.k8s.io", "roles", null, A, null));
            assertThat(r.outcome()).as(verb).isEqualTo(Outcome.UNKNOWN);
            assertThat(r.reasons()).as(verb).extracting(Reason::code).containsExactly("request-name-not-given");
            assertThat(w.ask("v", Optional.of(NONE), resource(verb, "rbac.authorization.k8s.io", "roles", null, A, null)).outcome()).as(verb)
                    .isEqualTo(Outcome.DENIED);
        }
        for (String verb : List.of("list", "watch", "deletecollection")) {
            RbacWorld w = small(List.of(rule(verb, "roles", Set.of("x"))), bound("b", "User", "u"));
            assertThat(w.ask("u", Optional.of(NONE), resource(verb, "rbac.authorization.k8s.io", "roles", null, A, null)).outcome()).as(verb)
                    .isEqualTo(Outcome.DENIED);
        }
        RbacWorld exec = small(List.of(rule("create", "pods/exec", Set.of("p", ""))), bound("b", "User", "u"));
        assertThat(exec.ask("u", Optional.of(NONE), resource("create", "", "pods", "exec", A, null)).reasons()).extracting(Reason::code)
                .containsExactly("request-name-not-given");
    }

    @Test
    @DisplayName("What is supposed about ServiceAccounts is part of the context of every answer")
    void serviceAccountsUseTheirTokens() {
        assertThat(world.ask("alice", Optional.empty(), PODS).provenance().domain()).containsEntry("service-accounts", "authenticated-by-their-own-tokens");
    }

    @Test
    @DisplayName("Provenance, facts and query must belong together")
    void mismatches() {
        KubernetesRbacEvaluator e = new KubernetesRbacEvaluator();
        EvaluationProvenance p = KubernetesRbacEvaluator.provenance(RbacWorld.CONTEXT, "k8s", Optional.empty());
        for (EvaluationProvenance other : List.of(
                new EvaluationProvenance(p.evaluatedAt(), "c", p.epochs(), "x", p.evaluatorVersion(), p.domain(), Map.of()),
                new EvaluationProvenance(p.evaluatedAt(), "c", p.epochs(), p.evaluator(), "0", p.domain(), Map.of()),
                new EvaluationProvenance(p.evaluatedAt(), "c", p.epochs(), p.evaluator(), p.evaluatorVersion(), Map.of(), Map.of()),
                new EvaluationProvenance(p.evaluatedAt(), "c", p.epochs(), p.evaluator(), p.evaluatorVersion(), p.domain(), Map.of("x", "y")),
                new EvaluationProvenance(p.evaluatedAt(), "c", p.epochs(), p.evaluator(), p.evaluatorVersion(), p.domain(),
                        Map.of("declared-groups", "corp:devs")))) {
            assertThatIllegalArgumentException().isThrownBy(() -> e.evaluate(PODS.askedFor("k8s", "x"), world.facts(), other));
        }
        assertThatIllegalArgumentException().isThrownBy(() -> e.evaluate(PODS.askedFor("other", "x"), world.facts(), p));
    }

    @Test
    @DisplayName("A bound that is exceeded is a refusal, not an answer")
    void bound() {
        assertThatThrownBy(() -> new KubernetesRbacEvaluator(3).evaluate(PODS.askedFor("k8s", "alice"), world.facts(),
                KubernetesRbacEvaluator.provenance(RbacWorld.CONTEXT, "k8s", Optional.empty()))).isInstanceOf(EvaluationRefusedException.class);
        assertThatIllegalArgumentException().isThrownBy(() -> new KubernetesRbacEvaluator(0));
    }

    @ParameterizedTest
    @EnumSource(names = {"UNKNOWN", "HISTORICAL_ONLY"}, value = Applicability.class)
    @DisplayName("An open premise never hides a derivation that needs none")
    void openPremiseBesideAWitness(Applicability a) {
        world.state("k8s.cluster-role r-ClusterRole-null-idv-get-everything", a);
        assertThat(world.ask("alice", Optional.empty(), PODS).outcome()).isEqualTo(Outcome.CONFIRMED);
        assertThat(world.ask("sam", Optional.of(NONE), PODS).outcome()).isEqualTo(Outcome.UNKNOWN);
    }

    @Test
    @DisplayName("Lists of names: read exactly or not at all")
    void lists() {
        for (List<String> v : List.of(List.<String>of(), List.of(""), List.of("a", "b"), List.of("CN=a,OU=b", "x\"y", "\\", "\u0001é"))) {
            assertThat(JsonStrings.read(JsonStrings.write(v))).contains(v);
        }
        assertThat(JsonStrings.read(" [ \"a\" , \"\\u0062\\n\" ] ")).contains(List.of("a", "b\n"));
        for (String bad : List.of("", "a", "[", "[\"a\"", "[\"a]", "[1]", "[\"a\"]x", "[\"a\",]", "[\"\\u00g0\"]", "[\"\\q\"]", "[\"a\" \"b\"]", "null", "[\"\n\"]")) {
            assertThat(JsonStrings.read(bad)).as(bad).isEmpty();
        }
    }

    @Test
    @DisplayName("A list split over several facts is read whole, and a missing piece is noticed")
    void splitLists() {
        assertThat(RbacRule.of(Map.of("verbs", "[\"ge", "verbs_2", "t\"]"))).get().extracting(RbacRule::verbs).isEqualTo(List.of("get"));
        assertThat(RbacRule.of(Map.of("verbs", "[\"ge"))).isEmpty();
        assertThat(RbacRule.of(Map.of("verbs", "[\"get\"]", "resources_2", "t\"]"))).isEmpty();
        Set<Outcome> seen = new HashSet<>();
        for (String url : List.of("/a", "/a/b", "/ab")) {
            seen.add(RbacRule.of(Map.of("verbs", "[\"get\"]", "non_resource_urls", "[\"/a/**\"]")).orElseThrow()
                    .covers(KubernetesRequest.url("get", url)) == RbacRule.Covers.YES ? Outcome.CONFIRMED : Outcome.DENIED);
        }
        assertThat(seen).hasSize(2);
    }

    // --- What mutation testing found untested -------------------------------------------------------------

    private static final Role R = new Role("Role", A, "r");

    private static RbacWorld small(List<Rule> rules, Binding... bindings) {
        return new RbacWorld(new Rbac(List.of(R), rules, List.of(bindings)), A);
    }

    private static Rule rule(String verb, String resource, Set<String> names) {
        return new Rule(R, Set.of(verb), Set.of(resource.equals("roles") ? "rbac.authorization.k8s.io" : "core"), Set.of(resource), names, Set.of());
    }

    private static Binding bound(String name, String kind, String subject) {
        return new Binding("RoleBinding", A, name, "Role", "r", kind, null, subject);
    }

    @Test
    @DisplayName("An UNKNOWN names what was not covered beside what else is open")
    void unknownNamesTheCoverageToo() {
        EntryKey roles = world.coverage.keySet().stream().filter(k -> k.type().equals("k8s.role") && k.partition().endsWith(A)).findFirst().orElseThrow();
        world.coverage.remove(roles);
        assertThat(world.ask("nobody", Optional.empty(), PODS).reasons()).extracting(Reason::code)
                .containsExactly("coverage-not-reported", "user-groups-not-observed");
    }

    @Test
    @DisplayName("Which verbs do not know the name: create and deletecollection, and on a subresource the name is the parent's")
    void whereTheNameIsKnown() {
        RbacWorld w = small(List.of(rule("create", "pods/exec", Set.of("p")), rule("deletecollection", "pods", Set.of("p")),
                rule("create", "pods", Set.of("p"))), bound("b", "User", "u"));
        assertThat(w.ask("u", Optional.of(NONE), KubernetesRequest.resource("create", "", "pods", "exec", A, "p")).outcome()).isEqualTo(Outcome.CONFIRMED);
        for (String verb : List.of("create", "deletecollection")) {
            assertThat(w.ask("u", Optional.of(NONE), KubernetesRequest.resource(verb, "", "pods", null, A, "p")).reasons()).as(verb)
                    .extracting(Reason::code).containsExactly("name-not-known-when-authorized");
        }
    }

    @Test
    @DisplayName("A rule written twice in a role is one item that counts twice")
    void repeatedRules() {
        Rule twice = rule("get", "pods", Set.of());
        RbacWorld w = small(List.of(twice, twice), bound("b", "User", "u"));
        assertThat(w.objects.values().stream().filter(o -> o.type().equals("k8s.policy-rule"))).hasSize(1);
        KubernetesRequest secrets = KubernetesRequest.resource("get", "", "secrets", null, A, null);
        assertThat(w.ask("u", Optional.of(NONE), secrets).outcome()).isEqualTo(Outcome.DENIED);
        w.change("k8s.policy-rule " + RbacWorld.id(twice), f -> {
            f.remove("occurrences");
            return f;
        });
        assertThat(w.ask("u", Optional.of(NONE), secrets).reasons()).extracting(Reason::code).containsExactly("facts-incomplete");
    }

    @Test
    @DisplayName("A ClusterRoleBinding to a Role, which the API server never accepts, is not understood and not harmless")
    void clusterBindingToARole() {
        Role c = new Role("ClusterRole", null, "c");
        Binding b = new Binding("ClusterRoleBinding", null, "b", "ClusterRole", "c", "User", null, "u");
        RbacWorld w = new RbacWorld(new Rbac(List.of(c), List.of(), List.of(b)), A);
        assertThat(w.ask("u", Optional.of(NONE), PODS).outcome()).isEqualTo(Outcome.DENIED);
        w.change(RbacWorld.typed(b), f -> {
            f.put("role_ref_kind", "Role");
            return f;
        });
        assertThat(w.ask("u", Optional.of(NONE), PODS).reasons()).extracting(Reason::code).containsExactly("facts-not-readable");
    }

    @Test
    @DisplayName("Of several derivations the one that supposes least is reported, whatever its name and its place")
    void preferredDerivation() {
        List<Rule> pods = List.of(rule("get", "pods", Set.of()));
        for (String direct : List.of("a", "z")) {
            RbacWorld w = small(pods, bound(direct, "User", "u"), bound("m", "Group", "g"));
            assertThat(w.ask("u", Optional.of(Set.of("g")), PODS).conditionalOn()).as(direct).isEmpty();
            w.state("k8s.role-binding b-RoleBinding-" + A + "-" + direct, Applicability.UNCERTAIN);
            assertThat(w.ask("u", Optional.of(Set.of("g")), PODS).conditionalOn()).as("a fact in doubt before a supposition").isEmpty();
        }
    }
}
