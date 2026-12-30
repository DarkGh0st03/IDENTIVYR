package io.identivyr.access.kubernetes;

import static io.identivyr.access.kubernetes.KubernetesPropertiesTest.allowed;
import static io.identivyr.access.kubernetes.KubernetesPropertiesTest.pick;
import static io.identivyr.access.kubernetes.KubernetesPropertiesTest.some;
import static org.assertj.core.api.Assertions.assertThat;

import io.identivyr.access.AccessResult;
import io.identivyr.access.AccessResult.Outcome;
import io.identivyr.access.Reason;
import io.identivyr.access.Work;
import io.identivyr.access.kubernetes.GoldenCases.Binding;
import io.identivyr.access.kubernetes.GoldenCases.Rbac;
import io.identivyr.access.kubernetes.GoldenCases.Request;
import io.identivyr.access.kubernetes.GoldenCases.Role;
import io.identivyr.access.kubernetes.GoldenCases.Rule;
import io.identivyr.access.kubernetes.KubernetesStepChains.Answer;
import io.identivyr.access.kubernetes.KubernetesStepChains.As;
import io.identivyr.access.kubernetes.KubernetesStepChains.Doubt;
import io.identivyr.access.kubernetes.KubernetesStepChains.Line;
import io.identivyr.access.kubernetes.potential.KubernetesPotentialEvaluator;
import io.identivyr.observation.projection.Projection.Applicability;
import io.identivyr.observation.projection.Projection.EntryResult;
import io.identivyr.observation.projection.ProjectionEvidence.EntryKey;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Random;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/**
 * The chains of steps against a search that knows nothing of namespaces as a whole or of accounts that are alike: it takes every
 * account by itself and tries every step to every other one. Who may take a step is decided by {@link MatchingRules} where all is
 * observed, and by the evaluator of M2-4, asked each question alone, where it is not.
 */
class KubernetesStepChainsPropertiesTest {

    private static final long SEED = KubernetesPropertiesTest.SEED + 48;
    private static final List<String> NAMESPACES = List.of("a", "b", "c", "d");
    private static final List<String> OBSERVED = List.of("a:s0", "a:s1", "b:s0", "b:s2", "c:s0", "c:s1");
    /** Those that a rule or a binding can name, and one that nothing names. */
    private static final List<String> NAMES = List.of("n", "s0", "s1", "s2", "whoever");
    private static final Map<String, Integer> SEEN = new TreeMap<>();

    /** Whether one account may take a step, or {@code null} if it is not known. */
    private interface Judge {
        Boolean may(String user, String verb, String namespace, String name);
    }

    private record Way(String user, As as) {
    }

    private static Rbac cluster(Random r) {
        List<Role> roles = new ArrayList<>();
        List<Rule> rules = new ArrayList<>();
        for (String name : List.of("r0", "r1", "r2", "r3")) {
            for (String ns : new String[] {null, "a", "b", "c", "d"}) {
                if (r.nextInt(6) > 0) {
                    Role role = new Role(ns == null ? "ClusterRole" : "Role", ns, name);
                    roles.add(role);
                    for (int i = r.nextInt(3); i > 0; i--) {
                        Rule rule = rule(r, role);
                        if (!rules.contains(rule)) {
                            rules.add(rule);
                        }
                    }
                }
            }
        }
        List<Binding> out = new ArrayList<>();
        for (int i = 5 + r.nextInt(5); i > 0; i--) {
            String ns = r.nextInt(8) == 0 ? null : pick(r, NAMESPACES);
            String[] who = pick(r, List.of(new String[] {"ServiceAccount", "a", "s0"}, new String[] {"ServiceAccount", "a", "s1"},
                    new String[] {"ServiceAccount", "b", "s0"}, new String[] {"ServiceAccount", "c", "s0"}, new String[] {"ServiceAccount", "c", "s2"},
                    new String[] {"User", null, "system:serviceaccount:b:s1"}, new String[] {"User", null, "system:serviceaccount:a:s0"},
                    new String[] {"User", null, "u0"}, new String[] {"Group", null, "system:serviceaccounts:a"},
                    new String[] {"Group", null, "system:serviceaccounts:b"}, new String[] {"Group", null, "system:serviceaccounts:d"},
                    new String[] {"Group", null, i % 4 == 0 ? "system:serviceaccounts" : "system:serviceaccounts:c"}));
            out.add(new Binding(ns == null ? "ClusterRoleBinding" : "RoleBinding", ns, "b%03d".formatted(i), ns == null || r.nextBoolean() ? "ClusterRole"
                    : "Role", pick(r, List.of("r0", "r1", "r2", "r3")), who[0], who[1], who[2]));
        }
        return new Rbac(roles, rules, out);
    }

    private static Rule rule(Random r, Role role) {
        Set<String> core = Set.of("core");
        return switch (r.nextInt(8)) {
            case 0, 1 -> new Rule(role, Set.of("create"), core, Set.of("pods"), Set.of(), Set.of());
            case 2 -> new Rule(role, Set.of("impersonate"), core, Set.of("serviceaccounts"), Set.of(), Set.of());
            case 3, 4 -> new Rule(role, Set.of("impersonate"), core, some(r, "serviceaccounts", "users"), some(r, "s0", "s1", "s2", "n"), Set.of());
            case 5 -> new Rule(role, some(r, "get", "*"), some(r, "core", "*"), some(r, "secrets", "nodes", "*"), Set.of(), Set.of());
            case 6 -> new Rule(role, Set.of("create"), core, some(r, "pods/exec", "serviceaccounts/token"), Set.of(), Set.of());
            default -> new Rule(role, Set.of("get"), core, Set.of("secrets"), Set.of(), Set.of());
        };
    }

    private static RbacWorld world(Rbac rbac) {
        RbacWorld w = new RbacWorld(rbac, NAMESPACES.toArray(String[]::new));
        OBSERVED.forEach(a -> w.account(a.split(":")[0], a.split(":")[1]));
        return w.accounts(EntryResult.COMPLETE_ELIGIBLE, NAMESPACES.toArray(String[]::new));
    }

    /** Takes away knowledge: lists that are not whole, with items missing, and items whose state is in doubt. */
    private static RbacWorld less(Random r, Rbac truth) {
        Set<String> partial = new TreeSet<>();
        Rbac seen = truth;
        if (r.nextInt(3) == 0) {
            String ns = pick(r, NAMESPACES);
            partial.add("namespace:" + ns);
            seen = new Rbac(truth.roles(), truth.rules(), truth.bindings().stream().filter(b -> !ns.equals(b.namespace()) || r.nextBoolean()).toList());
        }
        RbacWorld w = world(seen);
        for (EntryKey k : List.copyOf(w.coverage.keySet())) {
            if (partial.contains(k.partition())) {
                w.cover(k, EntryResult.PARTIAL);
            }
        }
        for (String key : List.copyOf(w.objects.keySet())) {
            int x = r.nextInt(30);
            if (x < 2) {
                w.state(key, x == 0 ? Applicability.UNKNOWN : Applicability.UNCERTAIN);
            }
        }
        return w;
    }

    private static Answer ask(KubernetesFacts facts, String user) {
        return new KubernetesStepChains().of(user, facts, RbacWorld.CONTEXT, Work.unlimited());
    }

    private static Judge truth(Rbac rbac) {
        return (user, verb, namespace, name) -> allowed(rbac, user, Set.of(),
                new Request(verb, "core", verb.equals("create") ? "pods" : "serviceaccounts", null, namespace, name, null));
    }

    private static Judge evaluator(KubernetesFacts facts) {
        Map<String, Optional<Boolean>> known = new TreeMap<>();
        return (user, verb, namespace, name) -> known.computeIfAbsent(user + " " + verb + " " + namespace + " " + name, k -> {
            Outcome o = question(facts, user, verb, namespace, name).outcome();
            return o == Outcome.UNKNOWN ? Optional.empty() : Optional.of(o == Outcome.CONFIRMED);
        }).orElse(null);
    }

    private static AccessResult question(KubernetesFacts facts, String user, String verb, String namespace, String name) {
        return RbacWorld.ask(facts, user, Optional.empty(),
                KubernetesRequest.resource(verb, "", verb.equals("create") ? "pods" : "serviceaccounts", null, namespace, name));
    }

    private static String user(String namespace, String name) {
        return "system:serviceaccount:" + namespace + ":" + name;
    }

    /** Every step from everybody who is reached, one account at a time. {@code open} takes what is not known. */
    private static Map<Way, Integer> search(Judge judge, Set<String> known, String start, boolean twice, Set<String> open) {
        Map<Way, Integer> out = new java.util.HashMap<>();
        Deque<Way> todo = new ArrayDeque<>(List.of(new Way(start, As.TOKEN)));
        out.put(todo.peek(), 0);
        while (!todo.isEmpty()) {
            Way w = todo.poll();
            int length = out.get(w) + 1;
            if (length > KubernetesStepChains.MAX_LENGTH) {
                continue;
            }
            for (String ns : NAMESPACES) {
                for (String name : NAMES) {
                    String to = user(ns, name);
                    if (to.equals(start)) {
                        continue;
                    }
                    if (known.contains(to)) {
                        step(judge.may(w.user(), "create", ns, null), new Way(to, As.TOKEN), length, out, todo, open);
                    }
                    if (w.as() == As.TOKEN || twice) {
                        step(judge.may(w.user(), "impersonate", ns, name), new Way(to, As.IMPERSONATION), length, out, todo, open);
                    }
                }
            }
        }
        out.remove(new Way(start, As.TOKEN));
        return out;
    }

    private static void step(Boolean may, Way to, int length, Map<Way, Integer> out, Deque<Way> todo, Set<String> open) {
        if (may == null) {
            open.add(to.as() + " " + to.user());
        } else if (may && out.putIfAbsent(to, length) == null) {
            todo.add(to);
        }
    }

    /** What the answer says of every account that the search knows. */
    private static Map<Way, Integer> written(Answer a, Set<String> known, String start) {
        Map<Way, Integer> out = new java.util.HashMap<>();
        for (Line l : a.lines()) {
            for (String name : l.account() == null ? NAMES : List.of(l.account())) {
                String to = user(l.namespace(), name);
                if (!to.equals(start) && (l.as() == As.IMPERSONATION || known.contains(to))) {
                    out.merge(new Way(to, l.as()), l.length(), Math::min);
                }
            }
        }
        return out;
    }

    private static boolean doubted(Answer a, String asAndUser) {
        String[] parts = asAndUser.split(" ");
        String[] account = parts[1].split(":");
        String step = parts[0].equals("TOKEN") ? KubernetesStepChains.CREATE_POD_AS : KubernetesStepChains.IMPERSONATE;
        return a.undecided().stream().anyMatch(d -> d.step().equals(step) && d.namespace().equals(account[2])
                && (d.account() == null || d.account().equals(account[3])));
    }

    private static List<String> subjects() {
        return List.of(user("a", "s0"), user("a", "s1"), user("b", "s0"), user("b", "s2"), user("c", "s0"), user("d", "s0"));
    }

    private static void count(String what, long n) {
        SEEN.merge(what, (int) n, Integer::sum);
    }

    @Test
    @DisplayName("Where everything is observed, the lines are the accounts that a search by hand reaches, with the shortest length")
    void completeObservation() {
        Random r = new Random(SEED);
        int wrong = 0;
        for (int i = 0; i < 400; i++) {
            Rbac rbac = cluster(r);
            KubernetesFacts facts = world(rbac).facts();
            Set<String> known = facts.serviceAccounts().users();
            for (String start : subjects()) {
                Answer a = ask(facts, start);
                Map<Way, Integer> expected = search(truth(rbac), known, start, false, new TreeSet<>());
                assertThat(written(a, known, start)).as("cluster %s, %s", i, start).isEqualTo(expected);
                assertThat(a.undecided()).isEmpty();
                assertThat(a.complete()).as("%s", a.why()).isTrue();
                sound(facts, a, start);
                wrong += written(a, known, start).equals(search(truth(rbac), known, start, true, new TreeSet<>())) ? 0 : 1;
                count("subjects, everything observed", 1);
                expected.values().forEach(n -> count("accounts at length " + n, 1));
                count("lines for a whole namespace", a.lines().stream().filter(l -> l.account() == null).count());
                count("lines for one account", a.lines().stream().filter(l -> l.account() != null).count());
                count("steps taken by somebody impersonated", a.lines().stream().filter(l -> l.before() >= 0
                        && a.lines().get(l.before()).as() == As.IMPERSONATION).count());
            }
        }
        count("differences if one could impersonate twice", wrong);
        assertThat(wrong).as("a search that lets somebody impersonated impersonate again is not told apart").isPositive();
        assertThat(SEEN.keySet()).contains("accounts at length 3", "accounts at length 4", "lines for one account", "steps taken by somebody impersonated");
    }

    /** Each line holds by itself: it starts where one is, and the evaluator allows its step to who takes it. */
    private static void sound(KubernetesFacts facts, Answer a, String start) {
        for (int i = 0; i < a.lines().size(); i++) {
            Line l = a.lines().get(i);
            assertThat(l.before()).isLessThan(i);
            assertThat(l.open()).isNotEmpty();
            assertThat(l.enabling().getFirst().from().nativeId()).isEqualTo(l.by());
            String[] by = l.by().split(":");
            if (l.before() < 0) {
                assertThat(l.by()).isEqualTo(start);
                assertThat(l.length()).isEqualTo(1);
            } else {
                Line before = a.lines().get(l.before());
                assertThat(before.namespace()).isEqualTo(by[2]);
                assertThat(before.account()).isIn(null, by[3]);
                assertThat(l.length()).isEqualTo(before.length() + 1);
                assertThat(before.as() == As.IMPERSONATION && l.as() == As.IMPERSONATION).isFalse();
                assertThat(before.as() == As.IMPERSONATION || facts.serviceAccounts().users().contains(l.by())).isTrue();
            }
            AccessResult can = question(facts, l.by(), l.as() == As.TOKEN ? "create" : "impersonate", l.namespace(), l.account());
            assertThat(can.outcome()).isEqualTo(Outcome.CONFIRMED);
        }
    }

    @Test
    @DisplayName("Where something is not observed, no line is invented and every step in doubt is said")
    void incompleteObservation() {
        Random r = new Random(SEED + 1);
        int lost = 0;
        for (int i = 0; i < 300; i++) {
            Rbac rbac = cluster(r);
            RbacWorld w = less(r, rbac);
            KubernetesFacts facts = w.facts();
            Set<String> known = facts.serviceAccounts().users();
            for (String start : subjects()) {
                Answer a = ask(facts, start);
                Set<String> open = new TreeSet<>();
                Map<Way, Integer> expected = search(evaluator(facts), known, start, false, open);
                assertThat(written(a, known, start)).as("cluster %s, %s", i, start).isEqualTo(expected);
                expected.keySet().forEach(x -> open.remove(x.as() + " " + x.user()));
                assertThat(open).as("cluster %s, %s: steps in doubt that are not said", i, start).allMatch(x -> doubted(a, x));
                sound(facts, a, start);
                assertThat(a.complete()).isEqualTo(a.why().isEmpty()).isEqualTo(a.undecided().isEmpty());
                for (Doubt d : a.undecided()) {
                    assertThat(d.reasons()).isNotEmpty();
                    assertThat(d.by()).isPositive();
                }
                // Nothing is claimed to be all that is not: whoever really is reached is written, or the answer is not complete.
                Map<Way, Integer> really = search(truth(rbac), known, start, false, new TreeSet<>());
                boolean missing = !written(a, known, start).keySet().containsAll(really.keySet());
                assertThat(missing && a.complete()).as("cluster %s, %s", i, start).isFalse();
                lost += missing ? 1 : 0;
                count("subjects, something not observed", 1);
                count("steps in doubt", a.undecided().size());
                count("steps in doubt to one account", a.undecided().stream().filter(d -> d.account() != null).count());
            }
        }
        count("subjects that really reach more than is written", lost);
        assertThat(lost).as("nothing was ever hidden: the test checks nothing").isPositive();
    }

    @Test
    @DisplayName("The first steps are those of the evaluator of one step")
    void firstStepAsTheEvaluatorOfOneStep() {
        Random r = new Random(SEED + 2);
        KubernetesRequest q = KubernetesRequest.resource("get", "", "secrets", null, "a", null);
        int potential = 0;
        for (int i = 0; i < 300; i++) {
            KubernetesFacts facts = less(r, cluster(r)).facts();
            for (String start : subjects()) {
                AccessResult one = KubernetesPotentialPropertiesTest.ask(new KubernetesPotentialEvaluator(), facts, start, Optional.empty(), q);
                if (one.outcome() == Outcome.CONFIRMED) {
                    continue;
                }
                boolean chain = ask(facts, start).lines().stream().filter(l -> l.length() == 1).anyMatch(l -> (l.account() == null ? NAMES : List.of(l.account()))
                        .stream().map(n -> user(l.namespace(), n)).filter(u -> !u.equals(start))
                        .filter(u -> l.as() == As.IMPERSONATION || facts.serviceAccounts().users().contains(u))
                        .anyMatch(u -> RbacWorld.ask(facts, u, Optional.empty(), q).outcome() == Outcome.CONFIRMED));
                assertThat(chain).as("cluster %s, %s: %s", i, start, one).isEqualTo(one.outcome() == Outcome.POTENTIAL);
                potential += chain ? 1 : 0;
            }
        }
        count("subjects with a potential access by one step", potential);
        assertThat(potential).isPositive();
    }

    @AfterAll
    static void report() throws IOException {
        StringBuilder out = new StringBuilder("# Chains of steps in Kubernetes against a search by hand (FR-048)\n\nSeed: " + SEED + "\n\n| What | How many |\n| --- | --- |\n");
        SEEN.forEach((k, v) -> out.append("| ").append(k).append(" | ").append(v).append(" |\n"));
        Files.writeString(Path.of("target", "kubernetes-step-chains.md"), out.toString());
    }
}
