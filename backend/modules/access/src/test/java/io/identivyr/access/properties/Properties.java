package io.identivyr.access.properties;

import io.identivyr.access.AccessResult;
import io.identivyr.access.AccessResult.Confirmed;
import io.identivyr.access.AccessResult.Outcome;
import io.identivyr.access.Witness.Step;
import io.identivyr.access.properties.Graphs.Edge;
import io.identivyr.access.properties.Graphs.Fact;
import io.identivyr.access.properties.Graphs.Loss;
import io.identivyr.access.properties.Graphs.Observation;
import io.identivyr.access.properties.Graphs.StepBudgetExceeded;
import io.identivyr.access.properties.Graphs.World;
import io.identivyr.observation.projection.Projection.Applicability;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Collections;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Random;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;

/**
 * P1 to P9 (M2-3, OD-13) for any evaluator of the generic model. Each property counts violations over cases
 * generated from a seed, against an oracle that shares no code with an evaluator, and is worth something only
 * because its negative control is rejected: {@link Property#control()} is wrong on purpose, and
 * {@link PropertyKitTest} fails if a property accepts it.
 */
final class Properties {

    /** The adapter: how an evaluator is asked. */
    @FunctionalInterface
    interface Evaluator {
        AccessResult evaluate(Observation o, String subject, String permission);
    }

    private interface Check {
        int violations(Properties run, Evaluator e, Random r, int cases);
    }

    /**
     * One property. {@code required} are the classes of cases that must occur, otherwise the run proves
     * less than it says.
     */
    enum Property {
        P1("every witness is an observed path from the subject to the grant", Properties::p1, 300,
                BrokenEvaluators::shortcutWitness, "CONFIRMED", "UNKNOWN", "DENIED", "cycle", "uncertain-fact", "definitive"),
        P2("exact on complete observations", Properties::p2, 400,
                BrokenEvaluators::ignoresUncertain, "CONFIRMED", "DENIED", "cycle", "uncertain-fact"),
        P3("true in every possible world", Properties::p3, 400,
                BrokenEvaluators::closedWorld, "CONFIRMED", "UNKNOWN", "DENIED", "incomplete-entry", "incomplete-grants",
                "parents-not-observed", "unknown-fact", "cycle", "enumerated"),
        P4("no false answer against the hidden truth", Properties::p4, 60,
                BrokenEvaluators::closedWorld, "CONFIRMED", "UNKNOWN", "DENIED", "incomplete-entry", "incomplete-grants",
                "parents-not-observed", "unknown-fact", "cycle"),
        P5("an added fact never lowers an outcome", Properties::p5, 400,
                BrokenEvaluators::twoPathsConflict, "CONFIRMED", "UNKNOWN", "DENIED", "cycle"),
        P6("more knowledge never reverses a decision", Properties::p6, 500,
                BrokenEvaluators::optimistic, "CONFIRMED", "UNKNOWN", "DENIED", "unknown-fact", "incomplete-entry"),
        P7("the closure is idempotent", Properties::p7, 60,
                BrokenEvaluators::twoLevels, "CONFIRMED", "DENIED", "cycle"),
        P8("terminates on cycles within a step bound", Properties::p8, 1,
                BrokenEvaluators::noVisitedSet, "DENIED", "cycle"),
        P9("independent of the order of arrival and of repetition", Properties::p9, 40,
                BrokenEvaluators::arrivalOrder, "CONFIRMED", "UNKNOWN", "DENIED", "cycle");

        final String title;
        private final Check check;
        final int cases;
        private final Evaluator control;
        final Set<String> required;

        Property(String title, Check check, int cases, Evaluator control, String... required) {
            this.title = title;
            this.check = check;
            this.cases = cases;
            this.control = control;
            this.required = new TreeSet<>(List.of(required));
        }

        Evaluator control() {
            return control;
        }

        Run run(Evaluator e, long seed) {
            Properties p = new Properties();
            int violations = check.violations(p, e, new Random(seed * 31 + ordinal()), cases);
            return new Run(violations, p.seen);
        }
    }

    /** Violations, and the questions asked by outcome and by class of case. */
    record Run(int violations, Map<String, Integer> seen) {
    }

    private final Map<String, Integer> seen = new TreeMap<>();

    private Properties() {
    }

    private AccessResult ask(Evaluator e, Observation o, String s, String p) {
        AccessResult r = e.evaluate(o, s, p);
        seen.merge("questions", 1, Integer::sum);
        seen.merge(r.outcome().name(), 1, Integer::sum);
        if (r.definitive()) {
            seen.merge("definitive", 1, Integer::sum);
        }
        o.classes().forEach(c -> seen.merge(c, 1, Integer::sum));
        return r;
    }

    interface Case {
        int violations(Observation o, String subject, String permission);
    }

    private static int each(Observation o, Case c) {
        int v = 0;
        for (String s : o.subjects()) {
            for (String p : o.aclComplete.keySet()) {
                v += c.violations(o, s, p);
            }
        }
        return v;
    }

    private static World usual(Random r) {
        return Graphs.world(r, 6, 12, 3, 3, 2, 3, 2, 2);
    }

    /** P1. Oracle: every step is looked up in the observation; the currency is recomputed from the steps. */
    private int p1(Evaluator e, Random r, int n) {
        int v = 0;
        for (int i = 0; i < n; i++) {
            v += each(Graphs.observe(r, usual(r), Loss.USUAL), (o, s, p) ->
                    !(ask(e, o, s, p) instanceof Confirmed c) || witnessHolds(o, s, p, c) ? 0 : 1);
        }
        return v;
    }

    private static boolean witnessHolds(Observation o, String s, String p, Confirmed c) {
        boolean current = c.witness().steps().stream().allMatch(x -> x.applicability() == Applicability.CONTEMPORARY);
        if (c.definitive() != current) {
            return false;
        }
        String at = s;
        Set<String> visited = new HashSet<>(Set.of(s));
        for (Step step : c.witness().steps()) {
            boolean last = step == c.witness().steps().getLast();
            String from = step.from().nativeId();
            String to = step.to().nativeId();
            Applicability observed = (last ? o.grants : o.members).get(new Edge(from, to));
            if (!from.equals(at) || observed != step.applicability() || !visited.add(to)) {
                return false;
            }
            at = to;
        }
        return at.equals(p);
    }

    /** P2. Oracle: brute-force closure of the world over a boolean matrix, on complete observations. */
    private int p2(Evaluator e, Random r, int n) {
        int v = 0;
        for (int i = 0; i < n; i++) {
            World w = Graphs.world(r, 2 + r.nextInt(9), 2 + r.nextInt(19), 3, 2, r.nextInt(3), r.nextInt(7), 1 + r.nextInt(3), 2);
            Set<Edge> truth = Graphs.truth(w.nodes(), w.members(), w.grants());
            v += each(Graphs.observe(r, w, Loss.NONE), (o, s, p) -> ask(e, o, s, p).outcome()
                    == (truth.contains(new Edge(s, p)) ? Outcome.CONFIRMED : Outcome.DENIED) ? 0 : 1);
        }
        return v;
    }

    /** P3. Oracle: exhaustive enumeration of the possible worlds of small observations. */
    private int p3(Evaluator e, Random r, int n) {
        int v = 0;
        for (int i = 0; i < n; i++) {
            Observation o = Graphs.observe(r, Graphs.world(r, 1 + r.nextInt(3), 1 + r.nextInt(4), 2, 2, r.nextInt(2), r.nextInt(3), 1, 1),
                    new Loss(.3, .5, .2, .2, 1, .1, .2));
            Set<Edge> maybeMember = new TreeSet<>();
            Set<Edge> maybeGrant = new TreeSet<>();
            o.members.forEach((k, s) -> { if (s == Applicability.UNKNOWN) maybeMember.add(k); });
            o.grants.forEach((k, s) -> { if (s == Applicability.UNKNOWN) maybeGrant.add(k); });
            for (String x : o.nodes) {
                for (String g : o.groups()) {
                    if ((!o.covered(g) || o.parentsNotObserved.contains(x)) && !o.members.containsKey(new Edge(x, g))) {
                        maybeMember.add(new Edge(x, g));
                    }
                }
                o.aclComplete.forEach((p, ok) -> {
                    if (!ok && !o.grants.containsKey(new Edge(x, p))) {
                        maybeGrant.add(new Edge(x, p));
                    }
                });
            }
            List<Edge> optional = new ArrayList<>(maybeMember);
            optional.addAll(maybeGrant);
            // Too many worlds to enumerate: not checked, and counted, so that the report says how many were.
            seen.merge(optional.size() > 11 ? "not-enumerated" : "enumerated", 1, Integer::sum);
            if (optional.size() > 11) {
                continue;
            }
            Set<Edge> always = null;
            Set<Edge> sometimes = new HashSet<>();
            for (int bits = 0; bits < 1 << optional.size(); bits++) {
                List<Edge> members = new ArrayList<>(sure(o.members));
                List<Edge> grants = new ArrayList<>(sure(o.grants));
                for (int k = 0; k < optional.size(); k++) {
                    if ((bits >> k & 1) == 1) {
                        (k < maybeMember.size() ? members : grants).add(optional.get(k));
                    }
                }
                Set<Edge> t = Graphs.truth(o.nodes, members, grants);
                sometimes.addAll(t);
                if (always == null) {
                    always = new HashSet<>(t);
                } else {
                    always.retainAll(t);
                }
            }
            Set<Edge> every = always;
            v += each(o, (x, s, p) -> switch (ask(e, x, s, p).outcome()) {
                case CONFIRMED -> every.contains(new Edge(s, p)) ? 0 : 1;
                case DENIED -> sometimes.contains(new Edge(s, p)) ? 1 : 0;
                default -> 0;
            });
        }
        return v;
    }

    private static List<Edge> sure(Map<Edge, Applicability> m) {
        return m.entrySet().stream().filter(x -> x.getValue() != Applicability.UNKNOWN).map(Map.Entry::getKey).toList();
    }

    /** P4. Oracle: the hidden world the observation was taken from. */
    private int p4(Evaluator e, Random r, int n) {
        int v = 0;
        for (int i = 0; i < n; i++) {
            World w = Graphs.world(r, 20, 40, 4, 4, 2, 8, 3, 3);
            Set<Edge> truth = Graphs.truth(w.nodes(), w.members(), w.grants());
            v += each(Graphs.observe(r, w, new Loss(.25, .4, .1, .05, 5, .03, .25)), (o, s, p) -> {
                Outcome out = ask(e, o, s, p).outcome();
                boolean access = truth.contains(new Edge(s, p));
                return out == Outcome.CONFIRMED && !access || out == Outcome.DENIED && access ? 1 : 0;
            });
        }
        return v;
    }

    /** P5. Metamorphic: one contemporary fact is added; no outcome may fall in DENIED, UNKNOWN, CONFIRMED. */
    private int p5(Evaluator e, Random r, int n) {
        int v = 0;
        for (int i = 0; i < n; i++) {
            Observation before = Graphs.observe(r, usual(r), Loss.USUAL);
            List<Fact> m = new ArrayList<>(before.memberFacts);
            List<Fact> g = new ArrayList<>(before.grantFacts);
            String any = pick(r, before.nodes);
            if (r.nextBoolean()) {
                m.add(new Fact(new Edge(any, pick(r, before.groups())), Applicability.CONTEMPORARY));
            } else {
                g.add(new Fact(new Edge(any, pick(r, before.aclComplete.keySet())), Applicability.CONTEMPORARY));
            }
            Observation after = before.with(m, g);
            v += each(before, (o, s, p) -> rank(ask(e, after, s, p)) < rank(ask(e, o, s, p)) ? 1 : 0);
        }
        return v;
    }

    private static int rank(AccessResult r) {
        return List.of(Outcome.DENIED, Outcome.UNKNOWN, Outcome.CONFIRMED).indexOf(r.outcome());
    }

    private static String pick(Random r, Collection<String> from) {
        return List.copyOf(from).get(r.nextInt(from.size()));
    }

    /** P6. Metamorphic: learning more about the same world never reverses a decision. */
    private int p6(Evaluator e, Random r, int n) {
        int v = 0;
        for (int i = 0; i < n; i++) {
            World w = usual(r);
            Observation before = Graphs.observe(r, w, new Loss(.4, .4, .1, .15, 3, .1, .3));
            Observation after = refine(r, w, before);
            v += each(before, (o, s, p) -> {
                Outcome a = ask(e, o, s, p).outcome();
                return a != Outcome.UNKNOWN && ask(e, after, s, p).outcome() != a ? 1 : 0;
            });
        }
        return v;
    }

    private static Observation refine(Random r, World w, Observation o) {
        List<Fact> m = new ArrayList<>(o.memberFacts);
        List<Fact> g = new ArrayList<>(o.grantFacts);
        Map<String, Boolean> entries = new TreeMap<>(o.entryComplete);
        Map<String, Boolean> acl = new TreeMap<>(o.aclComplete);
        Set<String> noParents = new TreeSet<>(o.parentsNotObserved);
        switch (r.nextInt(4)) {
            case 0 -> {
                String e = pick(r, entries.keySet());
                entries.put(e, true);
                w.members().stream().filter(x -> w.entryOf().get(x.to()).equals(e) && !noParents.contains(x.from()))
                        .forEach(x -> m.add(new Fact(x, Applicability.CONTEMPORARY)));
            }
            case 1 -> {
                m.removeIf(f -> f.state() == Applicability.UNKNOWN && !w.members().contains(f.edge()));
                m.replaceAll(Properties::settled);
                g.replaceAll(Properties::settled);
            }
            case 2 -> {
                if (!noParents.isEmpty()) {
                    String x = pick(r, noParents);
                    noParents.remove(x);
                    w.members().stream().filter(k -> k.from().equals(x))
                            .forEach(k -> m.add(new Fact(k, Applicability.CONTEMPORARY)));
                }
            }
            default -> {
                String p = pick(r, acl.keySet());
                acl.put(p, true);
                w.grants().stream().filter(k -> k.to().equals(p)).forEach(k -> g.add(new Fact(k, Applicability.CONTEMPORARY)));
            }
        }
        return new Observation(o.nodes, m, g, o.entryOf, entries, noParents, acl);
    }

    private static Fact settled(Fact f) {
        return f.state() == Applicability.UNKNOWN ? new Fact(f.edge(), Applicability.CONTEMPORARY) : f;
    }

    /** P7. Metamorphic: adding the closure as memberships changes neither the closure nor any outcome. */
    private int p7(Evaluator e, Random r, int n) {
        int v = 0;
        for (int i = 0; i < n; i++) {
            Observation o = Graphs.observe(r, Graphs.world(r, 4, 10, 3, 1, 1, 2, 1, 2), new Loss(0, 0, 0, 0, 0, 0, 0));
            Set<Edge> closure = closure(e, o);
            List<Fact> m = new ArrayList<>(o.memberFacts);
            closure.forEach(c -> m.add(new Fact(c, Applicability.CONTEMPORARY)));
            Observation closed = o.with(m, o.grantFacts);
            v += closure(e, closed).equals(closure) ? 0 : 1;
            v += each(o, (x, s, p) -> ask(e, x, s, p).outcome() == ask(e, closed, s, p).outcome() ? 0 : 1);
        }
        return v;
    }

    private static Set<Edge> closure(Evaluator e, Observation o) {
        Set<Edge> out = new TreeSet<>();
        for (String g : o.groups()) {
            Observation probe = new Observation(o.nodes, o.memberFacts,
                    List.of(new Fact(new Edge(g, "probe"), Applicability.CONTEMPORARY)), o.entryOf, o.entryComplete, List.of(),
                    Map.of("probe", true));
            o.nodes.stream().filter(n -> !n.equals(g) && e.evaluate(probe, n, "probe").outcome() == Outcome.CONFIRMED)
                    .forEach(n -> out.add(new Edge(n, g)));
        }
        return out;
    }

    /** P8. Oracle: a budget of memberships read. Termination on cycles: at most three passes over the memberships. */
    private int p8(Evaluator e, Random r, int n) {
        List<List<Edge>> graphs = new ArrayList<>();
        List<Edge> ring = new ArrayList<>(List.of(new Edge("s000", "g0")));
        for (int i = 0; i < 2000; i++) {
            ring.add(new Edge("g" + i, "g" + (i + 1) % 2000));
            if (i % 50 == 0) {
                ring.add(new Edge("g" + i, "g" + i));
            }
        }
        graphs.add(ring);
        List<Edge> clique = new ArrayList<>(List.of(new Edge("s000", "g0")));
        for (int i = 0; i < 60; i++) {
            for (int j = 0; j < 60; j++) {
                clique.add(new Edge("g" + i, "g" + j));
            }
        }
        graphs.add(clique);
        int v = 0;
        for (List<Edge> g : graphs) {
            Set<String> nodes = new TreeSet<>(List.of("s000", "g-unreached"));
            g.forEach(x -> nodes.addAll(List.of(x.from(), x.to())));
            Map<String, String> entryOf = new TreeMap<>();
            nodes.stream().filter(x -> x.startsWith("g")).forEach(x -> entryOf.put(x, "e0"));
            Observation o = new Observation(nodes, g.stream().map(x -> new Fact(x, Applicability.CONTEMPORARY)).toList(),
                    List.of(new Fact(new Edge("g-unreached", "p"), Applicability.CONTEMPORARY)), entryOf, Map.of("e0", true),
                    List.of(), Map.of("p", true));
            o.budget = 3L * o.members.size();
            try {
                v += ask(e, o, "s000", "p").outcome() == Outcome.DENIED ? 0 : 1;
            } catch (StepBudgetExceeded x) {
                v++;
            }
        }
        return v;
    }

    /** P9. Metamorphic: facts shuffled and repeated with weaker evidence; every content digest stays the same. */
    private int p9(Evaluator e, Random r, int n) {
        int v = 0;
        for (int i = 0; i < n; i++) {
            Observation o = Graphs.observe(r, Graphs.world(r, 8, 20, 3, 3, 2, 6, 2, 2), Loss.USUAL);
            Set<String> digests = new HashSet<>();
            for (int k = 0; k < 4; k++) {
                List<Fact> m = new ArrayList<>(o.memberFacts);
                Collections.shuffle(m, r);
                new ArrayList<>(m).subList(0, m.size() / 5).forEach(f -> m.add(new Fact(f.edge(), Applicability.UNKNOWN)));
                List<Fact> g = new ArrayList<>(o.grantFacts);
                Collections.shuffle(g, r);
                Observation x = o.with(m, g);
                StringBuilder all = new StringBuilder();
                each(x, (y, s, p) -> {
                    all.append(ask(e, y, s, p).contentDigest());
                    return 0;
                });
                digests.add(all.toString());
            }
            v += digests.size() > 1 ? 1 : 0;
        }
        return v;
    }
}
