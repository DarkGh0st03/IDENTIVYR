package io.identivyr.access.kubernetes;

import static org.assertj.core.api.Assertions.assertThat;

import io.identivyr.access.AccessResult;
import io.identivyr.access.AccessResult.Confirmed;
import io.identivyr.access.AccessResult.Outcome;
import io.identivyr.access.EvaluationRefusedException;
import io.identivyr.access.Reason;
import io.identivyr.access.Witness.Step;
import io.identivyr.access.Witness.StepKind;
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
import io.identivyr.observation.projection.Projection.ObjectState;
import io.identivyr.observation.projection.Projection.RelationshipState;
import io.identivyr.observation.projection.ProjectionEvidence.EntryKey;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Random;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.stream.Collectors;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

/**
 * P1 to P9 of OD-13 for the evaluator of M2-4, over generated clusters. The kit of M2-3 is about a generic model in
 * which groups nest; RBAC has none of that and has rules, namespaces and references by name instead, so the
 * properties are the same and the cases are generated here. The oracle is {@link MatchingRules}, written before
 * the evaluator and sharing nothing with it. Every property rejects a wrong evaluator, or it proves nothing.
 */
class KubernetesPropertiesTest {

    static final long SEED = Long.getLong("identivyr.access.properties.seed", 20261222L);
    private static final List<String> USERS = List.of("u0", "u1", "system:serviceaccount:a:s0");
    private static final List<String> GROUPS = List.of("g0", "g1");
    private static final List<String> NAMESPACES = List.of("a", "b");
    private static final Map<Property, String> REPORT = new TreeMap<>();

    /** What was observed of a cluster that is {@code truth}. */
    record Observed(Rbac truth, RbacWorld world, Rbac seen, Set<String> incomplete) {
    }

    record Question(String user, Optional<Set<String>> groups, Request request) {
    }

    interface Evaluator {
        AccessResult ask(Observed o, Question q);
    }

    private static AccessResult real(Observed o, Question q) {
        return o.world().ask(q.user(), q.groups(), KubernetesRbacEvaluatorTest.request(q.request()));
    }

    /** The real evaluator, on an observation that says something else. */
    private static Evaluator misled(java.util.function.Consumer<RbacWorld> lie) {
        return (o, q) -> {
            RbacWorld w = copy(o.world());
            lie.accept(w);
            return w.ask(q.user(), q.groups(), KubernetesRbacEvaluatorTest.request(q.request()));
        };
    }

    static RbacWorld copy(RbacWorld w) {
        RbacWorld c = new RbacWorld(new Rbac(List.of(), List.of(), List.of()));
        c.objects.putAll(w.objects);
        c.relationships.putAll(w.relationships);
        c.coverage.clear();
        c.coverage.putAll(w.coverage);
        return c;
    }

    static void all(RbacWorld w, Applicability from, Applicability to) {
        List.copyOf(w.objects.entrySet()).stream().filter(e -> e.getValue().applicability() == from).forEach(e -> w.state(e.getKey(), to));
        List.copyOf(w.relationships.entrySet()).stream().filter(e -> e.getValue().applicability() == from).forEach(e -> w.state(e.getKey(), to));
    }

    static void closed(RbacWorld w) {
        all(w, Applicability.UNKNOWN, Applicability.NOT_OBSERVED_IN_COMPLETE_RUN);
        List.copyOf(w.coverage.keySet()).forEach(k -> w.cover(k, EntryResult.COMPLETE_ELIGIBLE));
    }

    static void onlyTheLastBinding(RbacWorld w) {
        List<String> bindings = w.objects.keySet().stream().filter(k -> k.contains("role-binding ")).sorted(
                java.util.Comparator.comparing(k -> k.substring(k.lastIndexOf('-')))).toList();
        bindings.stream().limit(Math.max(0, bindings.size() - 1)).forEach(k -> w.state(k, Applicability.NOT_OBSERVED_IN_COMPLETE_RUN));
    }

    private static final Evaluator CLOSED_WORLD = misled(KubernetesPropertiesTest::closed);
    private static final Evaluator OPTIMISTIC = misled(w -> all(w, Applicability.UNKNOWN, Applicability.UNCERTAIN));
    private static final Evaluator IGNORES_UNCERTAIN = misled(w -> all(w, Applicability.UNCERTAIN, Applicability.NOT_OBSERVED_IN_COMPLETE_RUN));

    private interface Check {
        int violations(KubernetesPropertiesTest t, Evaluator e, Random r, int cases);
    }

    enum Property {
        P1("every witness is a derivation from observed facts", KubernetesPropertiesTest::p1, 150, OPTIMISTIC, "CONFIRMED", "conditional", "uncertain-fact"),
        P2("exact on complete observations", KubernetesPropertiesTest::p2, 200, IGNORES_UNCERTAIN, "CONFIRMED", "DENIED", "UNKNOWN", "uncertain-fact",
                "request-not-complete"),
        P3("true in every possible cluster", KubernetesPropertiesTest::p3, 200, CLOSED_WORLD, "CONFIRMED", "DENIED", "UNKNOWN", "incomplete-entry",
                "unknown-fact", "groups-unknown", "enumerated"),
        P4("no false answer against the hidden truth", KubernetesPropertiesTest::p4, 80, CLOSED_WORLD, "CONFIRMED", "DENIED", "UNKNOWN",
                "incomplete-entry", "unknown-fact"),
        P5("an added grant never lowers an outcome", KubernetesPropertiesTest::p5, 120, misled(KubernetesPropertiesTest::onlyTheLastBinding),
                "CONFIRMED", "DENIED", "UNKNOWN"),
        P6("more knowledge never reverses a decision", KubernetesPropertiesTest::p6, 200, OPTIMISTIC, "CONFIRMED", "DENIED", "UNKNOWN",
                "unknown-fact", "incomplete-entry"),
        P7("granting again what was confirmed changes nothing", KubernetesPropertiesTest::p7, 60, misled(KubernetesPropertiesTest::onlyTheLastBinding),
                "CONFIRMED", "DENIED"),
        P8("ends within the number of subjects and rules", KubernetesPropertiesTest::p8, 2, (o, q) -> {
            throw new EvaluationRefusedException("always");
        }, "large"),
        P9("independent of the order of arrival", KubernetesPropertiesTest::p9, 60, (o, q) -> {
            // Believes the facts that came first.
            List<ObjectState> half = shuffled(o.world().objects.values(), System.identityHashCode(o));
            RbacWorld w = o.world();
            return RbacWorld.ask(new KubernetesFacts(RbacWorld.source(IdentityConfidence.CONFIRMED), half.subList(0, half.size() / 2),
                    w.relationships.values(), w.coverage.values()), q.user(), q.groups(), KubernetesRbacEvaluatorTest.request(q.request()));
        }, "CONFIRMED", "DENIED", "UNKNOWN");

        final String title;
        final Check check;
        final int cases;
        final Evaluator control;
        final Set<String> required;

        Property(String title, Check check, int cases, Evaluator control, String... required) {
            this.title = title;
            this.check = check;
            this.cases = cases;
            this.control = control;
            this.required = Set.of(required);
        }
    }

    private final Map<String, Integer> seen = new TreeMap<>();

    @ParameterizedTest
    @EnumSource(Property.class)
    @DisplayName("The evaluator holds the property, and a wrong one does not")
    void property(Property p) {
        long seed = SEED * 31 + p.ordinal();
        int violations = p.check.violations(this, KubernetesPropertiesTest::real, new Random(seed), p.cases);
        Map<String, Integer> counted = new TreeMap<>(seen);
        int control = p.check.violations(this, p.control, new Random(seed), p.cases);
        REPORT.put(p, "| %s | %s | %d | %d | %d | %s |%n".formatted(p, p.title, p.cases, violations, control, counted));
        assertThat(violations).as("%s: %s, seed %s", p, p.title, SEED).isZero();
        assertThat(counted.keySet()).as("%s: classes of cases that must occur", p).containsAll(p.required);
        assertThat(control).as("%s accepts its negative control: it checks nothing", p).isPositive();
    }

    @AfterAll
    static void report() throws IOException {
        Files.writeString(Path.of("target", "kubernetes-properties.md"), "# Properties of the Kubernetes RBAC evaluator (M2-4)\n\nSeed: " + SEED
                + "\n\n| Property | What it says | Generated clusters | Violations | Violations of the negative control | Questions |\n"
                + "| --- | --- | --- | --- | --- | --- |\n" + String.join("", REPORT.values()));
    }

    // --- Generators -----------------------------------------------------------------------------------------

    static <T> T pick(Random r, List<T> from) {
        return from.get(r.nextInt(from.size()));
    }

    static Set<String> some(Random r, String... from) {
        Set<String> out = new TreeSet<>();
        for (String s : from) {
            if (r.nextInt(from.length) == 0) {
                out.add(s);
            }
        }
        return out.isEmpty() ? Set.of(pick(r, List.of(from))) : out;
    }

    static Rbac cluster(Random r, int bindings) {
        List<Role> roles = new ArrayList<>();
        List<Rule> rules = new ArrayList<>();
        for (String name : List.of("r0", "r1")) {
            for (String ns : new String[] {null, "a", "b"}) {
                if (r.nextInt(4) > 0) {
                    Role role = new Role(ns == null ? "ClusterRole" : "Role", ns, name);
                    roles.add(role);
                    for (int i = r.nextInt(3); i > 0; i--) {
                        Rule rule = r.nextInt(8) == 0 && ns == null
                                ? new Rule(role, Set.of("get"), Set.of(), Set.of(), Set.of(), some(r, "/x", "/x/*"))
                                : new Rule(role, some(r, "get", "list", "create", "*"), some(r, "core", "apps", "*"),
                                        some(r, "pods", "pods/log", "secrets", "nodes", "*/log", "*"),
                                        r.nextInt(3) == 0 ? some(r, "n", "") : Set.of(), Set.of());
                        if (!rules.contains(rule)) {
                            rules.add(rule);
                        }
                    }
                }
            }
        }
        List<Binding> out = new ArrayList<>();
        for (int i = 0; i < bindings; i++) {
            out.add(binding(r, "b%03d".formatted(i)));
        }
        return new Rbac(roles, rules, out);
    }

    private static Binding binding(Random r, String name) {
        String ns = pick(r, List.of("", "a", "b"));
        boolean cluster = ns.isEmpty();
        String roleKind = cluster || r.nextBoolean() ? "ClusterRole" : "Role";
        String[] who = pick(r, List.of(new String[] {"User", null, "u0"}, new String[] {"User", null, "u1"}, new String[] {"Group", null, "g0"},
                new String[] {"Group", null, "g1"}, new String[] {"ServiceAccount", "a", "s0"}, new String[] {"ServiceAccount", "b", "s0"},
                new String[] {"Group", null, "system:serviceaccounts:a"}, new String[] {"Group", null, "system:authenticated"}));
        return new Binding(cluster ? "ClusterRoleBinding" : "RoleBinding", cluster ? null : ns, name, roleKind, pick(r, List.of("r0", "r1")),
                who[0], who[1], who[2]);
    }

    static List<Request> requests() {
        List<Request> out = new ArrayList<>();
        for (String ns : List.of("a", "b")) {
            out.add(new Request("get", "core", "pods", null, ns, "n", null));
            out.add(new Request("get", "core", "secrets", null, ns, null, null));
            out.add(new Request("get", "core", "pods", "log", ns, "m", null));
            out.add(new Request("create", "apps", "deployments", null, ns, null, null));
            out.add(new Request("create", "core", "pods", null, ns, "n", null));
        }
        for (String ns : new String[] {null, "a", "b"}) {
            out.add(new Request("list", "core", "secrets", null, ns, null, null));
            out.add(new Request("get", "apps", "widgets", null, ns, "n", null));
        }
        out.add(new Request("list", "core", "secrets", null, "a", "n", null));
        out.add(new Request("deletecollection", "core", "secrets", null, "a", "n", null));
        out.add(new Request("escalate", "rbac.authorization.k8s.io", "roles", null, "b", "n", null));
        out.add(new Request("bind", "rbac.authorization.k8s.io", "clusterroles", null, "b", null, null));
        out.add(new Request("get", "core", "nodes", null, null, "n", null));
        out.add(new Request("create", "core", "nodes", null, null, null, null));
        out.add(new Request("get", null, null, null, null, null, "/x/y"));
        return out;
    }

    private static List<Question> questions() {
        List<Question> out = new ArrayList<>();
        for (Request q : requests()) {
            for (String u : USERS) {
                out.add(new Question(u, Optional.empty(), q));
                if (u.startsWith("u")) {
                    out.add(new Question(u, Optional.of(Set.of()), q));
                    out.add(new Question(u, Optional.of(Set.of("g0")), q));
                }
            }
        }
        return out;
    }

    /** The two sides of a partition that one list each fills: roles with their rules, bindings with their subjects. */
    private static String side(String namespace, boolean roles) {
        return (namespace == null ? "cluster" : "namespace:" + namespace) + (roles ? " roles" : " bindings");
    }

    private static boolean of(EntryKey k, String side) {
        boolean roles = k.type().equals("k8s.role") || k.type().equals("k8s.cluster-role") || k.type().equals("k8s.policy-rule")
                || k.type().equals("k8s.has-rule");
        return side.equals(k.partition() + (roles ? " roles" : " bindings"));
    }

    static Observed observe(Random r, Rbac truth, double incomplete, double hidden, double uncertain, double unknown) {
        Set<String> lost = new TreeSet<>();
        for (String ns : new String[] {null, "a", "b"}) {
            for (boolean roles : new boolean[] {true, false}) {
                if (r.nextDouble() < incomplete) {
                    lost.add(side(ns, roles));
                }
            }
        }
        List<Role> roles = truth.roles().stream().filter(x -> !lost.contains(side(x.namespace(), true)) || r.nextDouble() >= hidden).toList();
        Rbac seen = new Rbac(roles, truth.rules().stream().filter(x -> roles.contains(x.role())).toList(),
                truth.bindings().stream().filter(b -> !lost.contains(side(b.namespace(), false)) || r.nextDouble() >= hidden).toList());
        RbacWorld w = world(seen, lost);
        for (String key : List.copyOf(w.objects.keySet())) {
            double x = r.nextDouble();
            if (x < unknown) {
                w.state(key, Applicability.UNKNOWN);
            } else if (x < unknown + uncertain) {
                w.state(key, Applicability.UNCERTAIN);
            }
        }
        return new Observed(truth, w, seen, lost);
    }

    private static RbacWorld world(Rbac seen, Set<String> lost) {
        RbacWorld w = new RbacWorld(seen, NAMESPACES.toArray(String[]::new));
        List.copyOf(w.coverage.keySet()).stream().filter(k -> lost.stream().anyMatch(s -> of(k, s))).forEach(k -> w.cover(k, EntryResult.PARTIAL));
        return w;
    }

    // --- Oracle ------------------------------------------------------------------------------------------------

    /** {@code groups} are those the user has besides the ones that follow from its name. */
    static boolean allowed(Rbac rbac, String user, Set<String> groups, Request q) {
        return groups.contains("system:masters") || answer(rbac, user, groups, q) == Answer.CONFIRMED;
    }

    static Answer answer(Rbac rbac, String user, Set<String> groups, Request q) {
        Set<String> all = new TreeSet<>(groups);
        all.add("system:authenticated");
        if (user.startsWith("system:serviceaccount:")) {
            all.addAll(List.of("system:serviceaccounts", "system:serviceaccounts:" + user.split(":")[2]));
        }
        return new MatchingRules(rbac).answer(new Case("generated", Kind.IN_DOMAIN, Answer.UNKNOWN, false, true, user, all, q, "generated"));
    }

    private AccessResult ask(Evaluator e, Observed o, Question q) {
        AccessResult a = e.ask(o, q);
        seen.merge("questions", 1, Integer::sum);
        seen.merge(a.outcome().name(), 1, Integer::sum);
        count(!a.conditionalOn().isEmpty(), "conditional");
        count(!o.incomplete().isEmpty(), "incomplete-entry");
        count(q.groups().isEmpty() && q.user().startsWith("u"), "groups-unknown");
        count(o.world().objects.values().stream().anyMatch(x -> x.applicability() == Applicability.UNKNOWN), "unknown-fact");
        count(o.world().objects.values().stream().anyMatch(x -> x.applicability() == Applicability.UNCERTAIN), "uncertain-fact");
        return a;
    }

    private void count(boolean when, String what) {
        if (when) {
            seen.merge(what, 1, Integer::sum);
        }
    }

    // --- Properties ----------------------------------------------------------------------------------------------

    private int p1(Evaluator e, Random r, int n) {
        int v = 0;
        for (int i = 0; i < n; i++) {
            Observed o = observe(r, cluster(r, 6), .3, .3, .2, .1);
            for (Question q : questions()) {
                v += !(ask(e, o, q) instanceof Confirmed c) || holds(o, q, c) ? 0 : 1;
            }
        }
        return v;
    }

    /** The binding, role and rule a witness names are usable, and they alone allow the request. */
    private static boolean holds(Observed o, Question q, Confirmed c) {
        Set<String> named = c.witness().steps().stream().map(s -> s.to().type() + " " + s.to().nativeId()).collect(Collectors.toSet());
        for (Step s : c.witness().steps()) {
            if (s.kind() != StepKind.DECLARATION) {
                continue;
            }
            ObjectState object = o.world().objects.get(s.to().type() + " " + s.to().nativeId());
            RelationshipState link = o.world().relationships.get(s.name() + " " + (s.name().equals("k8s.has-subject") ? s.from() : s.to()).nativeId());
            boolean usable = object == null || Set.of(Applicability.CONTEMPORARY, Applicability.UNCERTAIN).contains(object.applicability());
            if (!usable || s.name().startsWith("k8s.has-") && link == null) {
                return false;
            }
        }
        Rbac alone = new Rbac(o.seen().roles().stream().filter(x -> named.contains(RbacWorld.typed(x))).toList(),
                o.seen().rules().stream().filter(x -> named.contains("k8s.policy-rule " + RbacWorld.id(x))).toList(),
                o.seen().bindings().stream().filter(x -> named.contains(RbacWorld.typed(x))).toList());
        Set<String> groups = c.conditionalOn().isEmpty() ? Set.of() : q.groups().orElseThrow();
        return alone.roles().size() == 1 && alone.rules().size() == 1 && alone.bindings().size() == 1 && allowed(alone, q.user(), groups, q.request());
    }

    private int p2(Evaluator e, Random r, int n) {
        int v = 0;
        for (int i = 0; i < n; i++) {
            Observed o = observe(r, cluster(r, 6), 0, 0, .3, 0);
            for (Question q : questions()) {
                Answer right = answer(o.truth(), q.user(), q.groups().orElse(Set.of()), q.request());
                count(right == Answer.UNKNOWN, "request-not-complete");
                boolean known = q.groups().isPresent() || !q.user().startsWith("u");
                v += ask(e, o, q).outcome() == (right != Answer.DENIED || known ? Outcome.valueOf(right.name()) : Outcome.UNKNOWN) ? 0 : 1;
            }
        }
        return v;
    }

    /**
     * Every cluster that fits the observation: what is only possible is there or not, a list that is not complete hides
     * a role for every reference or a grant of everything to everybody, and unknown groups are any groups.
     */
    private int p3(Evaluator e, Random r, int n) {
        int v = 0;
        for (int i = 0; i < n; i++) {
            Observed o = observe(r, cluster(r, 1 + r.nextInt(4)), .1, .5, .2, .12);
            Predicates open = new Predicates(o);
            List<Object> optional = open.optional();
            count(optional.size() > 9, "not-enumerated");
            count(optional.size() <= 9, "enumerated");
            if (optional.size() > 9) {
                continue;
            }
            List<Rbac> worlds = new ArrayList<>();
            for (int bits = 0; bits < 1 << optional.size(); bits++) {
                Set<Object> absent = Collections.newSetFromMap(new java.util.IdentityHashMap<>());
                for (int k = 0; k < optional.size(); k++) {
                    if ((bits >> k & 1) == 0) {
                        absent.add(optional.get(k));
                    }
                }
                worlds.add(open.without(absent));
            }
            for (Question q : questions()) {
                Outcome a = ask(e, o, q).outcome();
                if (a == Outcome.UNKNOWN) {
                    continue;
                }
                List<Set<String>> groups = q.groups().isPresent() ? List.of(q.groups().get()) : !q.user().startsWith("u") ? List.of(Set.of())
                        : List.of(Set.of(), Set.of("g0"), Set.of("g1"), Set.of("g0", "g1"), Set.of("system:masters"));
                boolean wrong = worlds.stream().anyMatch(w -> groups.stream().anyMatch(g ->
                        allowed(w, q.user(), g, q.request()) != (a == Outcome.CONFIRMED)));
                v += wrong ? 1 : 0;
            }
        }
        return v;
    }

    private record Predicates(Observed o) {

        private boolean unknown(String key) {
            return o.world().objects.get(key).applicability() == Applicability.UNKNOWN;
        }

        private String subject(Binding b) {
            return "k8s.binding-subject " + RbacWorld.id(b) + ":" + b.subjectKind() + "-" + b.subjectNamespace() + "-" + b.subject();
        }

        List<Object> optional() {
            List<Object> out = new ArrayList<>();
            o.seen().bindings().stream().filter(b -> unknown(RbacWorld.typed(b)) || unknown(subject(b))).forEach(out::add);
            o.seen().roles().stream().filter(x -> unknown(RbacWorld.typed(x))).forEach(out::add);
            o.seen().rules().stream().filter(x -> unknown("k8s.policy-rule " + RbacWorld.id(x))).forEach(out::add);
            out.addAll(hidden());
            return out;
        }

        private List<String> hidden() {
            return List.copyOf(o.incomplete());
        }

        Rbac without(Set<Object> absent) {
            List<Role> roles = new ArrayList<>(o.seen().roles().stream().filter(x -> !absent.contains(x)).toList());
            List<Rule> rules = new ArrayList<>(o.seen().rules().stream().filter(x -> !absent.contains(x)
                    && roles.stream().anyMatch(role -> role.equals(x.role()))).toList());
            List<Binding> bindings = new ArrayList<>(o.seen().bindings().stream().filter(x -> !absent.contains(x)).toList());
            for (String side : hidden()) {
                if (absent.stream().anyMatch(x -> x == side)) {
                    continue;
                }
                String ns = side.startsWith("cluster") ? null : side.substring("namespace:".length(), side.indexOf(' '));
                if (side.endsWith("roles")) {
                    for (String name : List.of("r0", "r1")) {
                        Role role = new Role(ns == null ? "ClusterRole" : "Role", ns, name);
                        if (o.seen().roles().stream().noneMatch(role::equals)) {
                            roles.add(role);
                            rules.add(new Rule(role, Set.of("*"), Set.of("*"), Set.of("*"), Set.of(), Set.of("*")));
                        }
                    }
                } else {
                    for (String user : List.of("u0", "u1")) {
                        for (String name : List.of("r0", "r1")) {
                            bindings.add(new Binding(ns == null ? "ClusterRoleBinding" : "RoleBinding", ns, "hidden", "ClusterRole", name, "User", null, user));
                        }
                    }
                    bindings.add(new Binding(ns == null ? "ClusterRoleBinding" : "RoleBinding", ns, "hidden", "ClusterRole", "r0", "ServiceAccount", "a", "s0"));
                }
            }
            return new Rbac(roles, rules, bindings);
        }
    }

    private int p4(Evaluator e, Random r, int n) {
        int v = 0;
        for (int i = 0; i < n; i++) {
            Observed o = observe(r, cluster(r, 12), .2, .4, .1, .05);
            for (Question q : questions()) {
                Outcome a = ask(e, o, q).outcome();
                Set<String> real = q.groups().orElse(!q.user().startsWith("u") ? Set.of() : Set.of(pick(r, GROUPS)));
                v += a != Outcome.UNKNOWN && allowed(o.truth(), q.user(), real, q.request()) != (a == Outcome.CONFIRMED) ? 1 : 0;
            }
        }
        return v;
    }

    private static int rank(Outcome o) {
        return List.of(Outcome.DENIED, Outcome.UNKNOWN, Outcome.CONFIRMED).indexOf(o);
    }

    private int p5(Evaluator e, Random r, int n) {
        int v = 0;
        for (int i = 0; i < n; i++) {
            Observed before = observe(r, cluster(r, 5), .2, .3, .2, .1);
            List<Binding> more = new ArrayList<>(before.seen().bindings());
            more.add(binding(r, "zz"));
            Observed after = again(before, new Rbac(before.seen().roles(), before.seen().rules(), more));
            for (Question q : questions()) {
                v += rank(ask(e, after, q).outcome()) < rank(ask(e, before, q).outcome()) ? 1 : 0;
            }
        }
        return v;
    }

    /** The same observation with other objects; what was there keeps its state. */
    private static Observed again(Observed o, Rbac seen) {
        RbacWorld w = world(seen, o.incomplete());
        o.world().objects.forEach((k, x) -> w.state(k, x.applicability()));
        return new Observed(o.truth(), w, seen, o.incomplete());
    }

    /** One list becomes complete, or every open state is settled as it is in the cluster. */
    private int p6(Evaluator e, Random r, int n) {
        int v = 0;
        for (int i = 0; i < n; i++) {
            Rbac truth = cluster(r, 6);
            Observed before = observe(r, truth, .3, .4, .1, .12);
            // Something that was observed once and is gone: not known now, absent once it is looked for again.
            List<Binding> withGone = new ArrayList<>(before.seen().bindings());
            Binding gone = binding(r, "gone");
            withGone.add(gone);
            Observed unsettled = again(before, new Rbac(before.seen().roles(), before.seen().rules(), withGone));
            unsettled.world().state(RbacWorld.typed(gone), Applicability.UNKNOWN);
            Observed after = r.nextBoolean() ? new Observed(truth, world(truth, Set.of()), truth, Set.of()) : settled(unsettled, gone);
            for (Question q : questions()) {
                Outcome a = ask(e, unsettled, q).outcome();
                v += a != Outcome.UNKNOWN && ask(e, after, q).outcome() != a ? 1 : 0;
            }
        }
        return v;
    }

    private static Observed settled(Observed o, Binding gone) {
        RbacWorld w = copy(o.world());
        w.state(RbacWorld.typed(gone), Applicability.NOT_OBSERVED_IN_COMPLETE_RUN);
        all(w, Applicability.UNKNOWN, Applicability.CONTEMPORARY);
        return new Observed(o.truth(), w, o.seen(), o.incomplete());
    }

    private int p7(Evaluator e, Random r, int n) {
        int v = 0;
        for (int i = 0; i < n; i++) {
            Observed o = observe(r, cluster(r, 5), 0, 0, 0, 0);
            Map<Question, Outcome> before = new java.util.LinkedHashMap<>();
            questions().forEach(q -> before.put(q, ask(e, o, q).outcome()));
            List<Role> roles = new ArrayList<>(o.seen().roles());
            List<Rule> rules = new ArrayList<>(o.seen().rules());
            List<Binding> bindings = new ArrayList<>(o.seen().bindings());
            int k = 0;
            for (var x : before.entrySet()) {
                Request q = x.getKey().request();
                if (x.getValue() != Outcome.CONFIRMED || !x.getKey().groups().equals(Optional.empty()) || q.url() != null) {
                    continue;
                }
                String name = "zz%03d".formatted(k++);
                Role role = new Role("ClusterRole", null, name);
                roles.add(role);
                // Without a name, granted is the request without one: a rule for every name would grant more.
                rules.add(new Rule(role, Set.of(q.verb()), Set.of(q.apiGroup()), Set.of(q.resource() + (q.subresource() == null ? "" : "/" + q.subresource())),
                        Set.of(q.name() == null ? "" : q.name()), Set.of()));
                bindings.add(new Binding(q.namespace() == null ? "ClusterRoleBinding" : "RoleBinding", q.namespace(), name, "ClusterRole", name, "User", null,
                        x.getKey().user()));
            }
            Rbac closed = new Rbac(roles, rules, bindings);
            Observed after = new Observed(closed, world(closed, Set.of()), closed, Set.of());
            for (var x : before.entrySet()) {
                v += ask(e, after, x.getKey()).outcome() == x.getValue() ? 0 : 1;
            }
        }
        return v;
    }

    private int p8(Evaluator e, Random r, int n) {
        int v = 0;
        for (int i = 0; i < n; i++) {
            Rbac rbac = cluster(r, 4_000);
            Observed o = new Observed(rbac, world(rbac, Set.of()), rbac, Set.of());
            int size = rbac.bindings().stream().mapToInt(b -> 1 + (int) rbac.rules().stream().filter(x -> x.role().name().equals(b.role())
                    && x.role().kind().equals(b.roleKind()) && (b.roleKind().equals("ClusterRole") || b.namespace().equals(x.role().namespace()))).count()).sum();
            KubernetesFacts facts = o.world().facts();
            for (Question q : questions()) {
                seen.merge("large", 1, Integer::sum);
                try {
                    if (e == p(Property.P8)) {
                        e.ask(o, q);
                    }
                    new KubernetesRbacEvaluator(size).evaluate(KubernetesRbacEvaluatorTest.request(q.request()).askedFor("k8s", q.user()), facts,
                            KubernetesRbacEvaluator.provenance(RbacWorld.CONTEXT, "k8s", q.groups()));
                } catch (EvaluationRefusedException refused) {
                    v++;
                }
            }
        }
        return v;
    }

    private static Evaluator p(Property p) {
        return p.control;
    }

    static <T> List<T> shuffled(Collection<T> items, long seed) {
        List<T> out = new ArrayList<>(items);
        Collections.shuffle(out, new Random(seed));
        return out;
    }

    private int p9(Evaluator e, Random r, int n) {
        int v = 0;
        for (int i = 0; i < n; i++) {
            Observed o = observe(r, cluster(r, 10), .2, .3, .2, .05);
            long seed = r.nextLong();
            RbacWorld w = o.world();
            KubernetesFacts other = new KubernetesFacts(RbacWorld.source(IdentityConfidence.CONFIRMED), shuffled(w.objects.values(), seed),
                    shuffled(w.relationships.values(), seed), shuffled(w.coverage.values(), seed));
            for (Question q : questions()) {
                AccessResult a = ask(e, o, q);
                AccessResult b = RbacWorld.ask(other, q.user(), q.groups(), KubernetesRbacEvaluatorTest.request(q.request()));
                v += a.contentDigest().equals(b.contentDigest()) && a.reasons().stream().map(Reason::code).toList()
                        .equals(b.reasons().stream().map(Reason::code).toList()) ? 0 : 1;
            }
        }
        return v;
    }
}
