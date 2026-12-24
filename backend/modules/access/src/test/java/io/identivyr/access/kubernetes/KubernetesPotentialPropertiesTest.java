package io.identivyr.access.kubernetes;

import static io.identivyr.access.kubernetes.KubernetesPropertiesTest.all;
import static io.identivyr.access.kubernetes.KubernetesPropertiesTest.allowed;
import static io.identivyr.access.kubernetes.KubernetesPropertiesTest.answer;
import static io.identivyr.access.kubernetes.KubernetesPropertiesTest.copy;
import static io.identivyr.access.kubernetes.KubernetesPropertiesTest.pick;
import static io.identivyr.access.kubernetes.KubernetesPropertiesTest.shuffled;
import static io.identivyr.access.kubernetes.KubernetesPropertiesTest.some;
import static org.assertj.core.api.Assertions.assertThat;

import io.identivyr.access.AccessResult;
import io.identivyr.access.AccessResult.Confirmed;
import io.identivyr.access.AccessResult.Denied;
import io.identivyr.access.AccessResult.Outcome;
import io.identivyr.access.AccessResult.Potential;
import io.identivyr.access.EvaluationRefusedException;
import io.identivyr.access.Reason;
import io.identivyr.access.Witness.Step;
import io.identivyr.access.Witness.StepKind;
import io.identivyr.access.kubernetes.GoldenCases.Answer;
import io.identivyr.access.kubernetes.GoldenCases.Binding;
import io.identivyr.access.kubernetes.GoldenCases.Rbac;
import io.identivyr.access.kubernetes.GoldenCases.Request;
import io.identivyr.access.kubernetes.GoldenCases.Role;
import io.identivyr.access.kubernetes.GoldenCases.Rule;
import io.identivyr.access.kubernetes.potential.KubernetesPotentialEvaluator;
import io.identivyr.observation.projection.Projection.Applicability;
import io.identivyr.observation.projection.Projection.EntryResult;
import io.identivyr.observation.projection.Projection.IdentityConfidence;
import io.identivyr.observation.projection.ProjectionEvidence.EntryKey;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Collections;
import java.util.IdentityHashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Random;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.stream.Collectors;
import java.util.stream.Stream;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

/**
 * P1 to P9 of OD-13 for the evaluator of M2-10, and that it never changes a direct answer but from DENIED or UNKNOWN to POTENTIAL.
 * The clusters are generated so that steps occur; who may take one is decided by {@link MatchingRules}, asked twice.
 */
class KubernetesPotentialPropertiesTest {

    private static final long SEED = KubernetesPropertiesTest.SEED + 10;
    private static final List<String> USERS = List.of("u0", "u1", "system:serviceaccount:a:s0");
    /** The first two are observed; the third only appears in bindings. */
    private static final List<String> ACCOUNTS = List.of("system:serviceaccount:a:s0", "system:serviceaccount:b:s0", "system:serviceaccount:a:s1");
    private static final Map<Property, String> REPORT = new TreeMap<>();

    record Observed(Rbac truth, RbacWorld world, Rbac seen, Set<String> incomplete) {
    }

    record Question(String user, Optional<Set<String>> groups, Request request) {
    }

    interface Evaluator {
        AccessResult ask(Observed o, Question q);
    }

    private interface Check {
        int violations(KubernetesPotentialPropertiesTest t, Evaluator e, Random r, int cases);
    }

    static AccessResult ask(KubernetesPotentialEvaluator e, KubernetesFacts facts, String user, Optional<Set<String>> groups, KubernetesRequest q) {
        return e.evaluate(q.askedFor(RbacWorld.SOURCE, user), facts, KubernetesPotentialEvaluator.provenance(RbacWorld.CONTEXT, RbacWorld.SOURCE, groups));
    }

    private static AccessResult real(Observed o, Question q) {
        return ask(new KubernetesPotentialEvaluator(), o.world().facts(), q.user(), q.groups(), KubernetesRbacEvaluatorTest.request(q.request()));
    }

    private static AccessResult direct(Observed o, Question q) {
        return o.world().ask(q.user(), q.groups(), KubernetesRbacEvaluatorTest.request(q.request()));
    }

    private static Evaluator misled(java.util.function.Consumer<RbacWorld> lie) {
        return (o, q) -> {
            RbacWorld w = copy(o.world());
            lie.accept(w);
            return real(new Observed(o.truth(), w, o.seen(), o.incomplete()), q);
        };
    }

    private static final Evaluator CLOSED_WORLD = misled(KubernetesPropertiesTest::closed);
    private static final Evaluator OPTIMISTIC = misled(w -> all(w, Applicability.UNKNOWN, Applicability.UNCERTAIN));
    private static final Evaluator LAST_BINDING = misled(KubernetesPropertiesTest::onlyTheLastBinding);

    enum Property {
        P1("both halves of a step are derivations from observed facts", KubernetesPotentialPropertiesTest::p1, 100, OPTIMISTIC, "POTENTIAL", "uncertain-fact"),
        P2("exact on complete observations", KubernetesPotentialPropertiesTest::p2, 150, KubernetesPotentialPropertiesTest::direct, "CONFIRMED",
                "POTENTIAL", "DENIED", "UNKNOWN"),
        P3("true in every possible cluster", KubernetesPotentialPropertiesTest::p3, 250, CLOSED_WORLD, "CONFIRMED", "POTENTIAL", "DENIED", "UNKNOWN",
                "step-not-decided", "enumerated", "incomplete-entry"),
        P4("no false answer against the hidden truth", KubernetesPotentialPropertiesTest::p4, 100, CLOSED_WORLD, "CONFIRMED", "POTENTIAL", "DENIED",
                "UNKNOWN", "step-not-decided", "incomplete-entry"),
        P5("an added grant never lowers an outcome", KubernetesPotentialPropertiesTest::p5, 100, LAST_BINDING, "CONFIRMED", "POTENTIAL", "DENIED", "UNKNOWN"),
        P6("more knowledge never reverses a decision", KubernetesPotentialPropertiesTest::p6, 150, OPTIMISTIC, "CONFIRMED", "POTENTIAL", "DENIED", "UNKNOWN",
                "step-not-decided"),
        P7("granting again what was confirmed changes nothing", KubernetesPotentialPropertiesTest::p7, 60, LAST_BINDING, "CONFIRMED", "POTENTIAL", "DENIED"),
        P8("ends within the number of accounts", KubernetesPotentialPropertiesTest::p8, 2, (o, q) -> {
            throw new EvaluationRefusedException("always");
        }, "large"),
        P9("independent of the order of arrival", KubernetesPotentialPropertiesTest::p9, 60, LAST_BINDING, "CONFIRMED", "POTENTIAL", "DENIED", "UNKNOWN"),
        DIRECT("the direct answer changes only to POTENTIAL", KubernetesPotentialPropertiesTest::direct, 100, CLOSED_WORLD, "CONFIRMED", "POTENTIAL",
                "DENIED", "UNKNOWN", "step-not-decided");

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
        int violations = p.check.violations(this, KubernetesPotentialPropertiesTest::real, new Random(seed), p.cases);
        Map<String, Integer> counted = new TreeMap<>(seen);
        int control = p.check.violations(this, p.control, new Random(seed), p.cases);
        REPORT.put(p, "| %s | %s | %d | %d | %d | %s |%n".formatted(p, p.title, p.cases, violations, control, counted));
        assertThat(violations).as("%s: %s, seed %s", p, p.title, SEED).isZero();
        assertThat(counted.keySet()).as("%s: classes of cases that must occur", p).containsAll(p.required);
        assertThat(control).as("%s accepts its negative control: it checks nothing", p).isPositive();
    }

    @AfterAll
    static void report() throws IOException {
        Files.writeString(Path.of("target", "kubernetes-potential-properties.md"), "# Properties of the potential access of Kubernetes (M2-10)\n\nSeed: "
                + SEED + "\n\n| Property | What it says | Generated clusters | Violations | Violations of the negative control | Questions |\n"
                + "| --- | --- | --- | --- | --- | --- |\n" + String.join("", REPORT.values()));
    }

    // --- Generators -----------------------------------------------------------------------------------------

    private static Rbac cluster(Random r, int bindings) {
        List<Role> roles = new ArrayList<>();
        List<Rule> rules = new ArrayList<>();
        for (String name : List.of("r0", "r1", "r2")) {
            for (String ns : new String[] {null, "a", "b"}) {
                if (r.nextInt(5) > 0) {
                    Role role = new Role(ns == null ? "ClusterRole" : "Role", ns, name);
                    roles.add(role);
                    for (int i = 1 + r.nextInt(2); i > 0; i--) {
                        Rule rule = rule(r, role);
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

    /** What makes a step possible, what looks like it and is not, and what is worth taking one for. */
    private static Rule rule(Random r, Role role) {
        Set<String> core = Set.of("core");
        return switch (r.nextInt(9)) {
            case 0, 1 -> new Rule(role, Set.of("create"), core, Set.of("pods"), Set.of(), Set.of());
            case 2 -> new Rule(role, Set.of("impersonate"), core, Set.of("serviceaccounts"), Set.of(), Set.of());
            case 3 -> new Rule(role, Set.of("impersonate"), core, some(r, "serviceaccounts", "users"), some(r, "s0", "s1", "s2", "n"), Set.of());
            case 4 -> new Rule(role, some(r, "create", "update", "delete", "get"), core, some(r, "serviceaccounts", "pods/exec", "users"), Set.of(), Set.of());
            case 5 -> new Rule(role, some(r, "get", "*"), some(r, "core", "*"), some(r, "secrets", "nodes", "*"), Set.of(), Set.of());
            default -> new Rule(role, Set.of("get"), core, some(r, "secrets", "nodes"), r.nextInt(3) == 0 ? Set.of("n") : Set.of(), Set.of());
        };
    }

    private static Binding binding(Random r, String name) {
        String ns = pick(r, List.of("", "a", "b"));
        boolean cluster = ns.isEmpty();
        String[] who = pick(r, List.of(new String[] {"User", null, "u0"}, new String[] {"User", null, "u1"}, new String[] {"Group", null, "g0"},
                new String[] {"ServiceAccount", "a", "s0"}, new String[] {"ServiceAccount", "a", "s1"}, new String[] {"ServiceAccount", "b", "s0"},
                new String[] {"User", null, "system:serviceaccount:b:s0"}, new String[] {"User", null, "system:serviceaccount:a:s1"},
                new String[] {"Group", null, "system:serviceaccounts:zz"}, new String[] {"Group", null, "system:serviceaccounts:a"},
                new String[] {"Group", null, "system:serviceaccounts"}));
        return new Binding(cluster ? "ClusterRoleBinding" : "RoleBinding", cluster ? null : ns, name, cluster || r.nextBoolean() ? "ClusterRole" : "Role",
                pick(r, List.of("r0", "r1", "r2")), who[0], who[1], who[2]);
    }

    private static List<Question> questions() {
        List<Question> out = new ArrayList<>();
        for (Request q : List.of(new Request("get", "core", "secrets", null, "a", "n", null), new Request("get", "core", "secrets", null, "b", "m", null),
                new Request("get", "core", "nodes", null, null, "n", null), new Request("get", "core", "secrets", null, "b", null, null),
                new Request("impersonate", "core", "users", null, null, "n", null))) {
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

    private static String side(String namespace, String what) {
        return (namespace == null ? "cluster" : "namespace:" + namespace) + " " + what;
    }

    private static boolean of(EntryKey k, String side) {
        String what = switch (k.type()) {
            case "k8s.role", "k8s.cluster-role", "k8s.policy-rule", "k8s.has-rule" -> "roles";
            case "k8s.service-account" -> "accounts";
            default -> "bindings";
        };
        return side.equals(k.partition() + " " + what);
    }

    private static Observed observe(Random r, Rbac truth, double incomplete, double hidden, double uncertain, double unknown) {
        Set<String> lost = new TreeSet<>();
        for (String ns : new String[] {null, "a", "b"}) {
            for (String what : List.of("roles", "bindings", "accounts")) {
                if ((ns != null || !what.equals("accounts")) && r.nextDouble() < incomplete) {
                    lost.add(side(ns, what));
                }
            }
        }
        List<Role> roles = truth.roles().stream().filter(x -> !lost.contains(side(x.namespace(), "roles")) || r.nextDouble() >= hidden).toList();
        Rbac seen = new Rbac(roles, truth.rules().stream().filter(x -> roles.contains(x.role())).toList(),
                truth.bindings().stream().filter(b -> !lost.contains(side(b.namespace(), "bindings")) || r.nextDouble() >= hidden).toList());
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
        RbacWorld w = new RbacWorld(seen, "a", "b").account("a", "s0").account("b", "s0").accounts(EntryResult.COMPLETE_ELIGIBLE, "a", "b");
        List.copyOf(w.coverage.keySet()).stream().filter(k -> lost.stream().anyMatch(s -> of(k, s))).forEach(k -> w.cover(k, EntryResult.PARTIAL));
        return w;
    }

    /** The same observation with other objects; what was there keeps its state. */
    private static Observed again(Observed o, Rbac seen) {
        RbacWorld w = world(seen, o.incomplete());
        o.world().objects.forEach((k, x) -> w.state(k, x.applicability()));
        return new Observed(o.truth(), w, seen, o.incomplete());
    }

    // --- Oracle ------------------------------------------------------------------------------------------------

    /** Whether one step gives the access: what the subject may do and what the account has, asked apart. Only a pod needs the account to exist. */
    private static boolean step(Rbac rbac, String user, Set<String> groups, Request q, List<String> accounts) {
        return to(rbac, user, q, accounts).anyMatch(a -> allowed(rbac, user, groups, new Request("create", "core", "pods", null, a[2], null, null)))
                || !q.verb().equals("impersonate") && Stream.of("a", "b", "zz").anyMatch(ns -> to(rbac, user, q, Stream.of("s0", "s1", "s2", "n", "whoever")
                        .map(n -> "system:serviceaccount:" + ns + ":" + n).toList())
                        .anyMatch(a -> allowed(rbac, user, groups, new Request("impersonate", "core", "serviceaccounts", null, a[2], a[3], null))));
    }

    private static Stream<String[]> to(Rbac rbac, String user, Request q, List<String> accounts) {
        return accounts.stream().filter(a -> !a.equals(user) && answer(rbac, a, Set.of(), q) == Answer.CONFIRMED).map(a -> a.split(":"));
    }

    /** Whether an answer is false of a cluster. A DENIED is about the direct access, and about the steps unless one is named as open. */
    private static boolean wrong(AccessResult a, Rbac rbac, Question q, Set<String> groups, List<String> accounts) {
        boolean direct = allowed(rbac, q.user(), groups, q.request());
        return switch (a.outcome()) {
            case CONFIRMED -> !direct;
            case POTENTIAL -> !direct && !step(rbac, q.user(), groups, q.request(), accounts);
            case DENIED -> direct || !open(a) && step(rbac, q.user(), groups, q.request(), accounts);
            case UNKNOWN -> false;
        };
    }

    private static boolean open(AccessResult a) {
        return a.reasons().stream().anyMatch(r -> r.code().equals("step-not-decided"));
    }

    private AccessResult ask(Evaluator e, Observed o, Question q) {
        AccessResult a = e.ask(o, q);
        seen.merge("questions", 1, Integer::sum);
        seen.merge(a.outcome().name(), 1, Integer::sum);
        count(open(a), "step-not-decided");
        count(!o.incomplete().isEmpty(), "incomplete-entry");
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
            Observed o = observe(r, cluster(r, 8), .3, .3, .2, .1);
            for (Question q : questions()) {
                v += !(ask(e, o, q) instanceof Potential p) || holds(o, q, p) ? 0 : 1;
            }
        }
        return v;
    }

    /** The facts named before the switch alone allow the step, and those named after it alone give the account the access. */
    private static boolean holds(Observed o, Question q, Potential p) {
        List<Step> steps = p.enabling().steps();
        List<Step> switches = steps.stream().filter(s -> s.kind() == StepKind.IDENTITY_SWITCH).toList();
        if (switches.size() != 1 || p.openPreconditions().isEmpty()) {
            return false;
        }
        int at = steps.indexOf(switches.getFirst());
        String account = steps.get(at).to().nativeId();
        String[] a = account.split(":");
        Request ability = steps.get(at).name().equals("create-pod-as") ? new Request("create", "core", "pods", null, a[2], null, null)
                : new Request("impersonate", "core", "serviceaccounts", null, a[2], a[3], null);
        return steps.stream().filter(s -> s.kind() == StepKind.DECLARATION).allMatch(s -> usable(o, s))
                && allowed(only(o, steps.subList(0, at)), q.user(), q.groups().orElse(Set.of()), ability)
                && allowed(only(o, steps.subList(at + 1, steps.size())), account, Set.of(), q.request());
    }

    private static boolean usable(Observed o, Step s) {
        var object = o.world().objects.get(s.to().type() + " " + s.to().nativeId());
        return object == null || Set.of(Applicability.CONTEMPORARY, Applicability.UNCERTAIN).contains(object.applicability());
    }

    private static Rbac only(Observed o, List<Step> steps) {
        Set<String> named = steps.stream().map(s -> s.to().type() + " " + s.to().nativeId()).collect(Collectors.toSet());
        return new Rbac(o.seen().roles().stream().filter(x -> named.contains(RbacWorld.typed(x))).toList(),
                o.seen().rules().stream().filter(x -> named.contains("k8s.policy-rule " + RbacWorld.id(x))).toList(),
                o.seen().bindings().stream().filter(x -> named.contains(RbacWorld.typed(x))).toList());
    }

    private int p2(Evaluator e, Random r, int n) {
        int v = 0;
        for (int i = 0; i < n; i++) {
            Observed o = observe(r, cluster(r, 7), 0, 0, .3, 0);
            for (Question q : questions()) {
                Set<String> groups = q.groups().orElse(Set.of());
                Answer now = answer(o.truth(), q.user(), groups, q.request());
                boolean known = q.groups().isPresent() || !q.user().startsWith("u");
                // A pod as an account that nothing names is not known to the evaluator.
                Outcome right = now == Answer.CONFIRMED ? Outcome.CONFIRMED : step(o.truth(), q.user(), groups, q.request(), known(o)) ? Outcome.POTENTIAL
                        : now == Answer.DENIED && known ? Outcome.DENIED : Outcome.UNKNOWN;
                v += ask(e, o, q).outcome() == right ? 0 : 1;
            }
        }
        return v;
    }

    private static List<String> known(Observed o) {
        return ACCOUNTS.stream().filter(a -> !a.endsWith("a:s1") || o.seen().bindings().stream().anyMatch(b -> b.subject().endsWith("s1"))).toList();
    }

    private int p3(Evaluator e, Random r, int n) {
        int v = 0;
        for (int i = 0; i < n; i++) {
            Observed o = observe(r, cluster(r, 2 + r.nextInt(5)), .08, .5, .1, .08);
            List<Object> optional = optional(o);
            count(optional.size() > 8, "not-enumerated");
            if (optional.size() > 8) {
                continue;
            }
            seen.merge("enumerated", 1, Integer::sum);
            List<Rbac> worlds = new ArrayList<>();
            List<List<String>> accounts = new ArrayList<>();
            for (int bits = 0; bits < 1 << optional.size(); bits++) {
                Set<Object> absent = Collections.newSetFromMap(new IdentityHashMap<>());
                for (int k = 0; k < optional.size(); k++) {
                    if ((bits >> k & 1) == 0) {
                        absent.add(optional.get(k));
                    }
                }
                worlds.add(without(o, absent));
                accounts.add(accounts(o, absent));
            }
            for (Question q : questions()) {
                AccessResult a = ask(e, o, q);
                List<Set<String>> groups = q.groups().isPresent() ? List.of(q.groups().get()) : !q.user().startsWith("u") ? List.of(Set.of())
                        : List.of(Set.of(), Set.of("g0"), Set.of("system:masters"));
                boolean wrong = false;
                for (int w = 0; w < worlds.size() && !wrong; w++) {
                    for (Set<String> g : groups) {
                        wrong |= wrong(a, worlds.get(w), q, g, accounts.get(w));
                    }
                }
                v += wrong ? 1 : 0;
            }
        }
        return v;
    }

    private static List<Object> optional(Observed o) {
        List<Object> out = new ArrayList<>();
        o.seen().bindings().stream().filter(b -> unknown(o, RbacWorld.typed(b)) || unknown(o, "k8s.binding-subject " + RbacWorld.id(b) + ":" + b.subjectKind()
                + "-" + b.subjectNamespace() + "-" + b.subject())).forEach(out::add);
        o.seen().roles().stream().filter(x -> unknown(o, RbacWorld.typed(x))).forEach(out::add);
        o.seen().rules().stream().filter(x -> unknown(o, "k8s.policy-rule " + RbacWorld.id(x))).forEach(out::add);
        out.addAll(o.incomplete());
        return out;
    }

    private static boolean unknown(Observed o, String key) {
        return o.world().objects.get(key).applicability() == Applicability.UNKNOWN;
    }

    /** In a namespace whose list is not complete there can be an account that nothing names. */
    private static List<String> accounts(Observed o, Set<Object> absent) {
        List<String> out = new ArrayList<>(ACCOUNTS);
        o.incomplete().stream().filter(s -> s.endsWith(" accounts") && absent.stream().noneMatch(x -> x == s))
                .forEach(s -> out.add("system:serviceaccount:" + s.substring("namespace:".length(), s.indexOf(' ')) + ":hidden"));
        return out;
    }

    private static Rbac without(Observed o, Set<Object> absent) {
        List<Role> roles = new ArrayList<>(o.seen().roles().stream().filter(x -> !absent.contains(x)).toList());
        List<Rule> rules = new ArrayList<>(o.seen().rules().stream().filter(x -> !absent.contains(x) && roles.contains(x.role())).toList());
        List<Binding> bindings = new ArrayList<>(o.seen().bindings().stream().filter(x -> !absent.contains(x)).toList());
        for (String side : o.incomplete()) {
            if (absent.stream().anyMatch(x -> x == side)) {
                continue;
            }
            String ns = side.startsWith("cluster") ? null : side.substring("namespace:".length(), side.indexOf(' '));
            for (String name : List.of("r0", "r1", "r2")) {
                Role role = new Role(ns == null ? "ClusterRole" : "Role", ns, name);
                if (side.endsWith(" roles") && !o.seen().roles().contains(role)) {
                    roles.add(role);
                    rules.add(new Rule(role, Set.of("*"), Set.of("*"), Set.of("*"), Set.of(), Set.of("*")));
                } else if (side.endsWith(" bindings")) {
                    String kind = ns == null ? "ClusterRoleBinding" : "RoleBinding";
                    USERS.forEach(u -> bindings.add(new Binding(kind, ns, "hidden", "ClusterRole", name, "User", null, u)));
                    ACCOUNTS.forEach(a -> bindings.add(new Binding(kind, ns, "hidden", "ClusterRole", name, "User", null, a)));
                }
            }
        }
        return new Rbac(roles, rules, bindings);
    }

    private int p4(Evaluator e, Random r, int n) {
        int v = 0;
        for (int i = 0; i < n; i++) {
            Observed o = observe(r, cluster(r, 12), .15, .4, .1, .05);
            for (Question q : questions()) {
                Set<String> groups = q.groups().orElse(!q.user().startsWith("u") ? Set.of() : pick(r, List.of(Set.of(), Set.of("g0"))));
                v += wrong(ask(e, o, q), o.truth(), q, groups, known(new Observed(o.truth(), o.world(), o.truth(), Set.of()))) ? 1 : 0;
            }
        }
        return v;
    }

    private static int rank(AccessResult a) {
        return List.of(Outcome.DENIED, Outcome.UNKNOWN, Outcome.POTENTIAL, Outcome.CONFIRMED).indexOf(a.outcome());
    }

    private int p5(Evaluator e, Random r, int n) {
        int v = 0;
        for (int i = 0; i < n; i++) {
            Observed before = observe(r, cluster(r, 6), .15, .3, .2, .08);
            List<Binding> more = new ArrayList<>(before.seen().bindings());
            more.add(binding(r, "zz"));
            Observed after = again(before, new Rbac(before.seen().roles(), before.seen().rules(), more));
            for (Question q : questions()) {
                v += rank(ask(e, after, q)) < rank(ask(e, before, q)) ? 1 : 0;
            }
        }
        return v;
    }

    /** Everything becomes known, as it is. */
    private int p6(Evaluator e, Random r, int n) {
        int v = 0;
        for (int i = 0; i < n; i++) {
            Rbac truth = cluster(r, 8);
            Observed before = observe(r, truth, .15, .4, .1, .08);
            Binding gone = binding(r, "gone");
            List<Binding> withGone = new ArrayList<>(before.seen().bindings());
            withGone.add(gone);
            before = again(before, new Rbac(before.seen().roles(), before.seen().rules(), withGone));
            before.world().state(RbacWorld.typed(gone), Applicability.UNKNOWN);
            Observed after = new Observed(truth, world(truth, Set.of()), truth, Set.of());
            for (Question q : questions()) {
                AccessResult a = ask(e, before, q);
                Outcome then = ask(e, after, q).outcome();
                v += switch (a.outcome()) {
                    case CONFIRMED -> then == Outcome.CONFIRMED;
                    case POTENTIAL -> then == Outcome.POTENTIAL || then == Outcome.CONFIRMED;
                    case DENIED -> then == Outcome.DENIED || open(a) && then == Outcome.POTENTIAL;
                    case UNKNOWN -> true;
                } ? 0 : 1;
            }
        }
        return v;
    }

    private int p7(Evaluator e, Random r, int n) {
        int v = 0;
        for (int i = 0; i < n; i++) {
            Observed o = observe(r, cluster(r, 7), 0, 0, 0, 0);
            Map<Question, Outcome> before = new LinkedHashMap<>();
            questions().forEach(q -> before.put(q, ask(e, o, q).outcome()));
            List<Role> roles = new ArrayList<>(o.seen().roles());
            List<Rule> rules = new ArrayList<>(o.seen().rules());
            List<Binding> bindings = new ArrayList<>(o.seen().bindings());
            for (var x : before.entrySet()) {
                Request q = x.getKey().request();
                if (x.getValue() != Outcome.CONFIRMED || x.getKey().groups().isPresent() || q.name() == null) {
                    continue;
                }
                String name = "zz%03d".formatted(roles.size());
                Role role = new Role("ClusterRole", null, name);
                roles.add(role);
                rules.add(new Rule(role, Set.of(q.verb()), Set.of(q.apiGroup()), Set.of(q.resource()), Set.of(q.name()), Set.of()));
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

    /** As many accounts as the bound allows are looked at; one more is refused, before any is. */
    private int p8(Evaluator e, Random r, int n) {
        int v = 0;
        for (int i = 0; i < n; i++) {
            Observed o = observe(r, cluster(r, 10), 0, 0, 0, 0);
            int accounts = 1_000;
            for (int k = o.world().facts().serviceAccounts().users().size(); k < accounts; k++) {
                o.world().account(k % 2 == 0 ? "a" : "b", "more-" + k);
            }
            KubernetesFacts facts = o.world().facts();
            for (Question q : questions()) {
                seen.merge("large", 1, Integer::sum);
                KubernetesRequest asked = KubernetesRbacEvaluatorTest.request(q.request());
                try {
                    if (e == Property.P8.control) {
                        e.ask(o, q);
                    }
                    AccessResult a = ask(new KubernetesPotentialEvaluator(new KubernetesRbacEvaluator(), accounts), facts, q.user(), q.groups(), asked);
                    v += a.outcome() == Outcome.CONFIRMED || refuses(facts, q, asked, accounts - 1) ? 0 : 1;
                } catch (EvaluationRefusedException refused) {
                    v++;
                }
            }
        }
        return v;
    }

    private static boolean refuses(KubernetesFacts facts, Question q, KubernetesRequest asked, int bound) {
        try {
            ask(new KubernetesPotentialEvaluator(new KubernetesRbacEvaluator(), bound), facts, q.user(), q.groups(), asked);
            return false;
        } catch (EvaluationRefusedException refused) {
            return true;
        }
    }

    private int p9(Evaluator e, Random r, int n) {
        int v = 0;
        for (int i = 0; i < n; i++) {
            Observed o = observe(r, cluster(r, 10), .15, .3, .2, .05);
            long seed = r.nextLong();
            RbacWorld w = o.world();
            KubernetesFacts other = new KubernetesFacts(RbacWorld.source(IdentityConfidence.CONFIRMED), shuffled(w.objects.values(), seed),
                    shuffled(w.relationships.values(), seed), shuffled(w.coverage.values(), seed));
            for (Question q : questions()) {
                AccessResult a = ask(e, o, q);
                AccessResult b = ask(new KubernetesPotentialEvaluator(), other, q.user(), q.groups(), KubernetesRbacEvaluatorTest.request(q.request()));
                v += a.contentDigest().equals(b.contentDigest()) && a.reasons().equals(b.reasons()) ? 0 : 1;
            }
        }
        return v;
    }

    /** Gate 4 of the mandate: against the evaluator of M2-4 on the same facts. */
    private int direct(Evaluator e, Random r, int n) {
        int v = 0;
        for (int i = 0; i < n; i++) {
            Observed o = observe(r, cluster(r, 8), .15, .3, .2, .08);
            for (Question q : questions()) {
                AccessResult now = direct(o, q);
                AccessResult a = ask(e, o, q);
                boolean kept = switch (a) {
                    case Potential p -> now.outcome() == Outcome.DENIED || now.outcome() == Outcome.UNKNOWN;
                    case Confirmed c -> now instanceof Confirmed was && was.witness().equals(c.witness());
                    case Denied d -> now instanceof Denied was && d.coverage().equals(was.coverage()) && d.limits().containsAll(was.limits());
                    default -> now.outcome() == a.outcome() && a.reasons().stream().map(Reason::code).toList().containsAll(
                            now.reasons().stream().map(Reason::code).toList());
                };
                v += kept ? 0 : 1;
            }
        }
        return v;
    }
}
