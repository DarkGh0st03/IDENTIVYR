package io.identivyr.access.kubernetes;

import static org.assertj.core.api.Assertions.assertThat;

import io.identivyr.access.AccessQuery;
import io.identivyr.access.AccessResult;
import io.identivyr.access.EntityRef;
import io.identivyr.access.Reason;
import io.identivyr.access.inverse.InverseAnswer;
import io.identivyr.access.inverse.InverseAnswer.Line;
import io.identivyr.access.inverse.InverseChecks;
import io.identivyr.access.inverse.InverseEvaluator;
import io.identivyr.access.kubernetes.GoldenCases.Binding;
import io.identivyr.access.kubernetes.GoldenCases.Rbac;
import io.identivyr.access.kubernetes.GoldenCases.Request;
import io.identivyr.access.kubernetes.GoldenCases.Role;
import io.identivyr.access.kubernetes.GoldenCases.Rule;
import io.identivyr.access.kubernetes.KubernetesPropertiesTest.Observed;
import io.identivyr.observation.projection.Projection.Applicability;
import io.identivyr.observation.projection.Projection.EntryResult;
import io.identivyr.observation.projection.Projection.IdentityConfidence;
import io.identivyr.observation.projection.Projection.SourceState;
import io.identivyr.observation.projection.ProjectionEvidence.EntryKey;
import io.identivyr.observation.projection.ProjectionEvidence.Kind;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Random;
import java.util.Set;
import java.util.stream.Collectors;
import java.util.stream.IntStream;
import java.util.stream.Stream;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/** "Who may make this request?" (M2-9). */
class KubernetesSubjectsTest {

    private static final Role READER = new Role("ClusterRole", null, "reader");
    private static final KubernetesRequest READ = KubernetesRequest.resource("get", "", "secrets", null, "a", "n");
    private static final Set<String> NONE = Set.of();

    private static InverseAnswer whoCan(RbacWorld w, KubernetesRequest q) {
        return whoCan(w, q, InverseEvaluator.MAX_WORK);
    }

    private static InverseAnswer whoCan(RbacWorld w, KubernetesRequest q, long work) {
        AccessQuery asked = q.askedFor(RbacWorld.SOURCE, "nobody");
        return new InverseEvaluator<>(new KubernetesRbacEvaluator(), new KubernetesSubjects(RbacWorld.source(IdentityConfidence.CONFIRMED), RbacWorld.CONTEXT),
                InverseEvaluator.MAX_CANDIDATES, work).whoCan(asked.action(), asked.resource(), w.facts());
    }

    private static EntityRef user(String name) {
        return new EntityRef(RbacWorld.SOURCE, "k8s.user", name);
    }

    private static EntityRef group(String name) {
        return new EntityRef(RbacWorld.SOURCE, "k8s.group", name);
    }

    private static Binding bound(String name, String kind, String namespace, String subject) {
        return new Binding("ClusterRoleBinding", null, name, "ClusterRole", "reader", kind, namespace, subject);
    }

    /** Whoever is bound may get every secret. The ServiceAccounts are listed too. */
    private static RbacWorld world(Binding... bindings) {
        RbacWorld w = new RbacWorld(new Rbac(List.of(READER), List.of(new Rule(READER, Set.of("get"), Set.of("core"), Set.of("secrets"), NONE, NONE)),
                List.of(bindings)), "a", "b");
        List.of("a", "b").forEach(n -> w.cover(new EntryKey("namespace:" + n, Kind.OBJECT, "k8s.service-account"), EntryResult.COMPLETE_ELIGIBLE));
        w.cover(new EntryKey("cluster", Kind.OBJECT, "k8s.binding-subject"), EntryResult.COMPLETE_ELIGIBLE);
        return w;
    }

    private static Line line(List<Line> lines, EntityRef who) {
        return lines.stream().filter(l -> l.subject().equals(who)).findFirst().orElseThrow(() -> new AssertionError(who + " is not in " + lines));
    }

    @Test
    @DisplayName("Accounts, users and groups have a line each; an account that does not exist is marked; the set is never complete")
    void answer() {
        RbacWorld w = world(bound("b1", "ServiceAccount", "a", "app"), bound("b2", "ServiceAccount", "a", "gone"), bound("b3", "User", null, "ann"),
                bound("b4", "Group", null, "team"), bound("b5", "User", null, "system:serviceaccount:a:app")).account("a", "app").account("b", "idle");
        InverseAnswer a = whoCan(w, READ);
        assertThat(a.confirmed()).extracting(Line::subject).containsExactly(group("team"), user("ann"), user("system:serviceaccount:a:app"),
                user("system:serviceaccount:a:gone"));
        assertThat(line(a.confirmed(), user("system:serviceaccount:a:gone")).notes()).containsExactly(Reason.of("service-account-not-observed"));
        assertThat(line(a.confirmed(), user("system:serviceaccount:a:app")).notes()).isEmpty();
        assertThat(line(a.confirmed(), group("team")).result().conditionalOn()).containsExactly("declared-groups");
        assertThat(a.denied()).as("the idle account").isEqualTo(1);
        assertThat(a.notEnumerable()).containsExactly(Reason.of("user-groups-not-observed"));
        // The users could be in the group: that is why they are not denied anything.
        assertThat(whoCan(w, KubernetesRequest.resource("delete", "", "secrets", null, "a", "n")).unknown()).extracting(Line::subject).containsExactly(user("ann"));
    }

    @Test
    @DisplayName("A group is answered by what every member has, also the groups that the API server gives by its own rules")
    void groups() {
        for (String g : List.of("team", "system:authenticated", "system:unauthenticated", "system:serviceaccounts", "system:serviceaccounts:a")) {
            assertThat(whoCan(world(bound("b", "Group", null, g)), READ).confirmed()).as(g).extracting(Line::subject).containsExactly(group(g));
            // Bound somewhere else, a group gives nothing here.
            RbacWorld w = world(new Binding("RoleBinding", "b", "b", "ClusterRole", "reader", "Group", null, g));
            assertThat(whoCan(w, READ).denied()).as(g).isEqualTo(1);
        }
        // What the accounts of one namespace may do, those of another may not.
        InverseAnswer a = whoCan(world(bound("b1", "Group", null, "system:serviceaccounts:a"), new Binding("RoleBinding", "b", "b2", "ClusterRole", "reader", "Group",
                null, "system:serviceaccounts")).account("a", "x").account("b", "y"), READ);
        assertThat(a.confirmed()).extracting(Line::subject).containsExactly(group("system:serviceaccounts:a"), user("system:serviceaccount:a:x"));
        assertThat(a.denied()).isEqualTo(2);
        assertThat(whoCan(world(bound("b", "Group", null, "system:masters")), READ).unknown()).singleElement()
                .satisfies(l -> assertThat(l.result().reasons()).extracting(Reason::code).containsExactly("out-of-domain"));
        assertThat(whoCan(world(bound("b", "Group", null, "system:authenticated")), READ).notEnumerable())
                .contains(new Reason("access-of-unlisted-subjects", "k8s.user/unlisted"));
    }

    @Test
    @DisplayName("The invented member of a group has the name of nobody in a binding")
    void inventedName() {
        String taken = KubernetesSubjects.MEMBER;
        for (Binding b : List.of(bound("b", "User", null, taken), bound("b", "Group", null, "system:serviceaccounts:" + taken), bound("b", "ServiceAccount", taken, "x"),
                bound("b", "ServiceAccount", "a", taken), bound("b", "User", null, "system:serviceaccount:a:" + taken))) {
            RbacWorld w = world(b, new Binding("RoleBinding", "b", "b2", "ClusterRole", "reader", "Group", null, "team"),
                    new Binding("RoleBinding", "b", "b3", "ClusterRole", "reader", "Group", null, "system:serviceaccounts"),
                    new Binding("RoleBinding", "b", "b4", "ClusterRole", "reader", "Group", null, "system:serviceaccounts:a"));
            InverseAnswer a = whoCan(w, READ);
            assertThat(a.confirmed()).as("%s", b).hasSize(1);
            assertThat(a.denied()).as("%s", b).isEqualTo(3);
        }
    }

    @Test
    @DisplayName("A name that no ServiceAccount can have is in the list as UNKNOWN; one that cannot be read is in the notice")
    void names() {
        InverseAnswer a = whoCan(world(bound("b1", "User", null, "system:serviceaccount:a"), bound("b2", "Group", null, "system:serviceaccounts:a:b")), READ);
        assertThat(a.unknown()).extracting(l -> l.result().reasons().iterator().next()).containsExactly(new Reason("subject-not-evaluable", "service-account-group"),
                new Reason("subject-not-evaluable", "service-account-name"));
        RbacWorld blank = world(bound("b1", "User", null, " "));
        assertThat(whoCan(blank, READ).candidates()).isZero();
        assertThat(whoCan(blank, READ).notEnumerable()).extracting(Reason::code).contains("subject-not-readable");
        RbacWorld unread = world(bound("b1", "User", null, "ann")).account("a", "x");
        String subject = unread.objects.keySet().stream().filter(k -> k.startsWith("k8s.binding-subject")).findFirst().orElseThrow();
        unread.change(subject, f -> Map.of());
        unread.change("k8s.service-account sa-a-x", f -> Map.of());
        assertThat(whoCan(unread, READ).notEnumerable()).extracting(r -> r.code() + " " + r.detail().split("/")[0])
                .contains("subject-not-readable k8s.binding-subject", "subject-not-readable k8s.service-account");
    }

    @Test
    @DisplayName("What was not read whole is reported: accounts, bindings of any namespace, a binding with fewer subjects than it declares")
    void gaps() {
        RbacWorld w = world(bound("b1", "User", null, "ann"));
        w.cover(new EntryKey("namespace:b", Kind.OBJECT, "k8s.service-account"), EntryResult.FAILED);
        w.cover(new EntryKey("namespace:b", Kind.RELATIONSHIP, "k8s.has-subject"), EntryResult.PARTIAL);
        w.change("k8s.cluster-role-binding b-ClusterRoleBinding-null-b1", f -> {
            f.put("subject_count", "2");
            return f;
        });
        assertThat(whoCan(w, READ).notEnumerable()).contains(new Reason("coverage-failed", "k8s/namespace:b/k8s.service-account"),
                new Reason("coverage-partial", "k8s/namespace:b/k8s.has-subject"),
                new Reason("subjects-incomplete", "k8s.cluster-role-binding/b-ClusterRoleBinding-null-b1"));
    }

    @Test
    @DisplayName("Every entry that names subjects counts: of the cluster, of a namespace that was read, and of one that only the configuration names")
    void entriesOfSubjects() {
        for (EntryKey k : List.of(new EntryKey("cluster", Kind.OBJECT, "k8s.binding-subject"), new EntryKey("cluster", Kind.RELATIONSHIP, "k8s.has-subject"),
                new EntryKey("namespace:b", Kind.OBJECT, "k8s.binding-subject"), new EntryKey("namespace:b", Kind.RELATIONSHIP, "k8s.has-subject"),
                new EntryKey("namespace:b", Kind.OBJECT, "k8s.service-account"))) {
            RbacWorld w = world(bound("b1", "User", null, "ann"));
            w.coverage.remove(k);
            assertThat(whoCan(w, READ).notEnumerable()).as("%s", k).contains(new Reason("coverage-not-reported", "k8s/" + k.partition() + "/" + k.type()));
        }
        RbacWorld w = world(bound("b1", "User", null, "ann"));
        RbacWorld namespaces = world(bound("b1", "User", null, "ann"));
        namespaces.coverage.keySet().removeIf(k -> k.partition().equals("cluster"));
        SourceState s = RbacWorld.source(IdentityConfidence.CONFIRMED);
        SourceState configured = new SourceState(s.source(), true, null, s.connectorType(), List.of(new EntryKey("namespace:c", Kind.OBJECT, "k8s.role")), null, null,
                null, null, null, null, null, List.of(), 0, false, null, List.of(), IdentityConfidence.CONFIRMED, List.of(), null, null, List.of(), "e1");
        KubernetesSubjects catalog = new KubernetesSubjects(configured, RbacWorld.CONTEXT);
        assertThat(catalog.gaps(w.facts())).contains(new Reason("coverage-not-reported", "k8s/namespace:c/k8s.service-account"));
        assertThat(catalog.gaps(namespaces.facts())).as("no entry of the cluster was ever reported").contains(new Reason("coverage-not-reported", "k8s/cluster/k8s.binding-subject"));
    }

    @Test
    @DisplayName("An account of unknown state is not left out, and is not said to exist")
    void unknownAccount() {
        RbacWorld w = world().account("a", "x");
        w.state("k8s.service-account sa-a-x", Applicability.UNKNOWN);
        InverseAnswer a = whoCan(w, READ);
        assertThat(a.candidates()).isEqualTo(1);
        w = world(bound("b", "ServiceAccount", "a", "x")).account("a", "x");
        w.state("k8s.service-account sa-a-x", Applicability.UNKNOWN);
        assertThat(whoCan(w, READ).confirmed()).singleElement().satisfies(l -> assertThat(l.notes()).containsExactly(Reason.of("service-account-not-observed")));
        w = world().account("a", "x");
        w.state("k8s.service-account sa-a-x", Applicability.NOT_OBSERVED_IN_COMPLETE_RUN);
        assertThat(whoCan(w, READ).candidates()).isZero();
    }

    @Test
    @DisplayName("A derivation counts for twenty steps more than the subject and the rule it was found with")
    void weight() {
        RbacWorld w = world(bound("b", "User", null, "ann"));
        // Two evaluations, the first with the coverage; one step for the subject that nobody observed, three for ann, the role and the rule.
        int least = 2 * 50 + w.facts().entries().size() / 2 + 1 + 3 + 20;
        assertThat(whoCan(w, READ, least).confirmed()).hasSize(1);
        assertThat(whoCan(w, READ, least - 1).notEvaluated()).containsExactly(user("ann"));
    }

    /** Without the search for the coverage. */
    private static long work(RbacWorld w) {
        KubernetesFacts facts = w.facts();
        var p = KubernetesRbacEvaluator.provenance(RbacWorld.CONTEXT, RbacWorld.SOURCE, Optional.of(Set.of()));
        assertThat(facts.entries().size()).isGreaterThan(3);
        return InverseChecks.work(work -> new KubernetesRbacEvaluator().evaluate(READ.askedFor(RbacWorld.SOURCE, "ann"), facts, p, work)) - facts.entries().size() / 2;
    }

    @Test
    @DisplayName("What takes time at every binding counts at every binding: reasons, roles without a readable name, roles of one name; a long rule counts once")
    void hiddenWork() {
        Binding[] many = IntStream.range(0, 20).mapToObj(i -> bound("b" + i, "User", null, "ann")).toArray(Binding[]::new);
        Role reader = new Role("ClusterRole", null, "reader");
        List<Role> roles = new ArrayList<>(List.of(reader));
        IntStream.range(0, 10).forEach(i -> roles.add(new Role("ClusterRole", null, "x" + i)));
        Rule other = new Rule(reader, Set.of("list"), Set.of("core"), Set.of("secrets"), Set.of(), Set.of());
        RbacWorld named = new RbacWorld(new Rbac(roles, List.of(other), List.of(many)), "a", "b");
        // A subject, a role and a rule at each of the twenty.
        assertThat(work(named)).isEqualTo(50 + 20 * 3);
        for (Role r : roles.subList(1, 11)) {
            named.change(RbacWorld.typed(r), f -> {
                f.remove("name");
                return f;
            });
        }
        assertThat(work(named)).isEqualTo(50 + 20 * (3 + 10));
        RbacWorld same = new RbacWorld(new Rbac(roles, List.of(other), List.of(many)), "a", "b");
        for (Role r : roles.subList(1, 11)) {
            same.change(RbacWorld.typed(r), f -> {
                f.put("name", "reader");
                return f;
            });
        }
        assertThat(work(same)).isEqualTo(50 + 20 * (3 + 10));
        Rule names = new Rule(reader, Set.of("get"), Set.of("core"), Set.of("secrets"), IntStream.range(0, 1_600).mapToObj(i -> "n" + i).collect(Collectors.toSet()), Set.of());
        assertThat(work(new RbacWorld(new Rbac(List.of(reader), List.of(names), List.of(many)), "a", "b"))).isBetween(50L + 20 * 3 + 100, 50L + 20 * 4 + 101);
    }

    @Test
    @DisplayName("Generated clusters: the list equals the forward answers subject by subject, and nobody with the access goes without a word")
    void generated() {
        Random r = new Random(KubernetesPropertiesTest.SEED * 31 + 9);
        int holders = 0;
        int listed = 0;
        int stopped = 0;
        for (int i = 0; i < 250; i++) {
            boolean whole = i % 3 == 0;
            Observed o = KubernetesPropertiesTest.observe(r, KubernetesPropertiesTest.cluster(r, 1 + r.nextInt(6)), whole ? 0 : .3, .4, .2, whole ? 0 : .08);
            o.world().account("a", "s0").account("a", "s1");
            // The names the bindings give, read from the observation: a group by its name, everybody else by the name of a user.
            Map<EntityRef, Optional<Set<String>>> named = new HashMap<>(Map.of(user("system:serviceaccount:a:s0"), Optional.empty(), user("system:serviceaccount:a:s1"),
                    Optional.empty()));
            o.seen().bindings().forEach(b -> named.put(b.subjectKind().equals("Group") ? group(b.subject())
                    : user(b.subjectKind().equals("User") ? b.subject() : "system:serviceaccount:" + b.subjectNamespace() + ":" + b.subject()),
                    b.subjectKind().equals("Group") && !b.subject().contains("serviceaccounts") ? Optional.of(Set.of(b.subject())) : Optional.empty()));
            KubernetesFacts facts = o.world().facts();
            for (Request request : KubernetesPropertiesTest.requests()) {
                KubernetesRequest q = KubernetesRbacEvaluatorTest.request(request);
                InverseAnswer a = whoCan(o.world(), q);
                Map<EntityRef, AccessResult> forward = new HashMap<>();
                named.forEach((who, groups) -> forward.put(who, RbacWorld.ask(facts, asked(who), groups, q)));
                InverseChecks.equalsForward(a, forward);
                if (i % 10 == 0) {
                    stopped += InverseChecks.stopped(a, work -> whoCan(o.world(), q, work));
                }
                assertThat(a.enumerable()).isFalse();
                for (EntityRef who : Stream.concat(named.keySet().stream(), Stream.of(user("u0"), user("u1"))).toList()) {
                    boolean may = KubernetesPropertiesTest.allowed(o.truth(), asked(who), named.getOrDefault(who, Optional.empty()).orElse(Set.of()), request);
                    if (may) {
                        holders++;
                        listed += InverseChecks.names(InverseChecks.lines(a), who) ? 1 : 0;
                        assertThat(InverseChecks.names(InverseChecks.lines(a), who) || !named.containsKey(who)).as("%s %s", who, request).isTrue();
                    } else {
                        assertThat(InverseChecks.names(a.confirmed(), who)).as("%s %s", who, request).isFalse();
                    }
                }
            }
        }
        assertThat(listed).isGreaterThan(1_000);
        assertThat(stopped).isGreaterThan(100);
        assertThat(holders).as("some have the access by a binding that was not seen").isGreaterThan(listed);
    }

    /** The invented member of a group, as the documentation describes it. */
    private static String asked(EntityRef who) {
        return who.type().equals("k8s.user") ? who.nativeId()
                : who.nativeId().startsWith("system:serviceaccounts:") ? who.nativeId().replace("accounts", "account") + ":" + KubernetesSubjects.MEMBER
                : KubernetesSubjects.MEMBER;
    }
}
