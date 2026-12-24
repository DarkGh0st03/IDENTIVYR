package io.identivyr.access.properties;

import io.identivyr.observation.projection.Projection.Applicability;
import java.util.ArrayList;
import java.util.Collection;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Random;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;

/**
 * The generic model of the property kit (M2-3): nodes, memberships, grants, and coverage entries that are
 * complete or not. It has no semantics of Kubernetes, PostgreSQL or a directory. Worlds and observations are
 * generated from a seeded {@link Random} and nothing else, so a seed gives the same cases everywhere.
 */
final class Graphs {

    private Graphs() {
    }

    record Edge(String from, String to) implements Comparable<Edge> {
        public int compareTo(Edge o) {
            int c = from.compareTo(o.from);
            return c != 0 ? c : to.compareTo(o.to);
        }
    }

    record Fact(Edge edge, Applicability state) {
    }

    /** The evaluator read more memberships than its budget allows (P8). */
    static final class StepBudgetExceeded extends RuntimeException {
    }

    /** What was observed. Repeated facts keep their strongest evidence. */
    static final class Observation {
        final TreeSet<String> nodes;
        final List<Fact> memberFacts;
        final List<Fact> grantFacts;
        final TreeMap<Edge, Applicability> members = new TreeMap<>();
        final TreeMap<Edge, Applicability> grants = new TreeMap<>();  // holder to permission
        final TreeMap<String, String> entryOf;
        final TreeMap<String, Boolean> entryComplete;
        final TreeSet<String> parentsNotObserved;
        final TreeMap<String, Boolean> aclComplete;
        private final Map<String, List<Fact>> out = new HashMap<>();
        private Set<String> classes;
        long budget = Long.MAX_VALUE;

        Observation(Collection<String> nodes, List<Fact> memberFacts, List<Fact> grantFacts, Map<String, String> entryOf,
                Map<String, Boolean> entryComplete, Collection<String> parentsNotObserved, Map<String, Boolean> aclComplete) {
            this.nodes = new TreeSet<>(nodes);
            this.memberFacts = List.copyOf(memberFacts);
            this.grantFacts = List.copyOf(grantFacts);
            this.entryOf = new TreeMap<>(entryOf);
            this.entryComplete = new TreeMap<>(entryComplete);
            this.parentsNotObserved = new TreeSet<>(parentsNotObserved);
            this.aclComplete = new TreeMap<>(aclComplete);
            memberFacts.forEach(f -> members.merge(f.edge(), f.state(), Observation::strongest));
            grantFacts.forEach(f -> grants.merge(f.edge(), f.state(), Observation::strongest));
            members.forEach((e, s) -> out.computeIfAbsent(e.from(), k -> new ArrayList<>()).add(new Fact(e, s)));
        }

        private static Applicability strongest(Applicability a, Applicability b) {
            return a.compareTo(b) <= 0 ? a : b;  // CONTEMPORARY, UNCERTAIN, UNKNOWN: declared strongest first
        }

        /** Memberships of a node, sorted. Handing them out uses the step budget. */
        List<Fact> out(String node) {
            List<Fact> r = out.getOrDefault(node, List.of());
            budget -= r.size();
            if (budget < 0) {
                throw new StepBudgetExceeded();
            }
            return r;
        }

        Set<String> groups() {
            return entryOf.keySet();
        }

        List<String> subjects() {
            return nodes.stream().filter(n -> n.startsWith("s")).toList();
        }

        boolean covered(String group) {
            return entryComplete.get(entryOf.get(group));
        }

        /** The classes of cases this observation belongs to, for the record of what was generated. */
        Set<String> classes() {
            if (classes == null) {
                classes = new TreeSet<>();
                add(entryComplete.containsValue(false), "incomplete-entry");
                add(aclComplete.containsValue(false), "incomplete-grants");
                add(!parentsNotObserved.isEmpty(), "parents-not-observed");
                add(members.containsValue(Applicability.UNKNOWN) || grants.containsValue(Applicability.UNKNOWN), "unknown-fact");
                add(members.containsValue(Applicability.UNCERTAIN) || grants.containsValue(Applicability.UNCERTAIN), "uncertain-fact");
                add(cyclic(), "cycle");
            }
            return classes;
        }

        private void add(boolean when, String name) {
            if (when) {
                classes.add(name);
            }
        }

        /** Removes nodes without outgoing memberships until none is left (no cycle) or none can go. */
        private boolean cyclic() {
            Set<Edge> left = new HashSet<>(members.keySet());
            while (true) {
                Set<String> from = new HashSet<>();
                left.forEach(e -> from.add(e.from()));
                if (!left.removeIf(e -> !from.contains(e.to()))) {
                    return !left.isEmpty();
                }
            }
        }

        Observation with(List<Fact> m, List<Fact> g) {
            return new Observation(nodes, m, g, entryOf, entryComplete, parentsNotObserved, aclComplete);
        }
    }

    // --- Generators ---------------------------------------------------------------------------------

    record World(List<String> nodes, Set<Edge> members, Set<Edge> grants, Map<String, String> entryOf, List<String> permissions) {
    }

    static World world(Random r, int subjects, int groups, int permissions, int entries, int nesting, int back, int perSubject,
            int perPermission) {
        List<String> s = names("s", subjects);
        List<String> g = names("g", groups);
        Set<Edge> members = new TreeSet<>();
        for (String x : s) {
            for (int i = 0; i < perSubject; i++) {
                members.add(new Edge(x, g.get(r.nextInt(groups))));
            }
        }
        for (int i = 0; i + 1 < groups; i++) {
            for (int k = 0; k < nesting; k++) {
                members.add(new Edge(g.get(i), g.get(i + 1 + r.nextInt(groups - i - 1))));
            }
        }
        for (int k = 0; k < back; k++) {
            int i = r.nextInt(groups);
            members.add(new Edge(g.get(i), g.get(r.nextInt(i + 1))));  // cycles, also of length one
        }
        List<String> nodes = new ArrayList<>(s);
        nodes.addAll(g);
        List<String> perms = names("p", permissions);
        Set<Edge> grants = new TreeSet<>();
        for (String p : perms) {
            for (int k = 0; k < perPermission; k++) {
                grants.add(new Edge(nodes.get(r.nextInt(nodes.size())), p));
            }
        }
        Map<String, String> entryOf = new TreeMap<>();
        g.forEach(x -> entryOf.put(x, "e" + r.nextInt(entries)));
        return new World(nodes, members, grants, entryOf, perms);
    }

    private static List<String> names(String prefix, int n) {
        List<String> out = new ArrayList<>();
        for (int i = 0; i < n; i++) {
            out.add(String.format("%s%03d", prefix, i));
        }
        return out;
    }

    record Loss(double incomplete, double hidden, double uncertain, double unknown, int phantoms, double noParents,
            double aclIncomplete) {
        static final Loss NONE = new Loss(0, 0, .3, 0, 0, 0, 0);
        static final Loss USUAL = new Loss(.3, .3, .2, .1, 2, .1, .2);
    }

    /** An observation of which the world is one of the possible worlds. */
    static Observation observe(Random r, World w, Loss l) {
        Map<String, Boolean> complete = new TreeMap<>();
        new TreeSet<>(w.entryOf().values()).forEach(e -> complete.put(e, r.nextDouble() >= l.incomplete()));
        Set<String> noParents = new TreeSet<>();
        w.nodes().stream().filter(n -> r.nextDouble() < l.noParents()).forEach(noParents::add);
        List<Fact> members = new ArrayList<>();
        for (Edge e : w.members()) {
            boolean lost = noParents.contains(e.from()) && r.nextBoolean()
                    || !complete.get(w.entryOf().get(e.to())) && r.nextDouble() < l.hidden();
            if (!lost) {
                members.add(new Fact(e, state(r, l)));
            }
        }
        List<String> groups = new ArrayList<>(w.entryOf().keySet());
        for (int i = 0; i < l.phantoms(); i++) {
            Edge e = new Edge(w.nodes().get(r.nextInt(w.nodes().size())), groups.get(r.nextInt(groups.size())));
            if (!w.members().contains(e)) {
                members.add(new Fact(e, Applicability.UNKNOWN));
            }
        }
        Map<String, Boolean> acl = new TreeMap<>();
        w.permissions().forEach(p -> acl.put(p, r.nextDouble() >= l.aclIncomplete()));
        List<Fact> grants = new ArrayList<>();
        for (Edge g : w.grants()) {
            if (acl.get(g.to()) || r.nextDouble() >= l.hidden()) {
                grants.add(new Fact(g, state(r, l)));
            }
        }
        return new Observation(w.nodes(), members, grants, w.entryOf(), complete, noParents, acl);
    }

    private static Applicability state(Random r, Loss l) {
        double x = r.nextDouble();
        return x < l.unknown() ? Applicability.UNKNOWN
                : x < l.unknown() + l.uncertain() ? Applicability.UNCERTAIN : Applicability.CONTEMPORARY;
    }

    /** Brute force, sharing no code with the evaluator: transitive closure over a boolean matrix. */
    static Set<Edge> truth(Collection<String> nodes, Collection<Edge> members, Collection<Edge> grants) {
        List<String> n = List.copyOf(nodes);
        Map<String, Integer> at = new HashMap<>();
        n.forEach(x -> at.put(x, at.size()));
        boolean[][] reach = new boolean[n.size()][n.size()];
        for (int i = 0; i < n.size(); i++) {
            reach[i][i] = true;
        }
        members.forEach(e -> reach[at.get(e.from())][at.get(e.to())] = true);
        for (int k = 0; k < n.size(); k++) {
            for (int i = 0; i < n.size(); i++) {
                if (reach[i][k]) {
                    for (int j = 0; j < n.size(); j++) {
                        reach[i][j] |= reach[k][j];
                    }
                }
            }
        }
        Set<Edge> access = new HashSet<>();
        for (Edge g : grants) {
            for (int i = 0; i < n.size(); i++) {
                if (reach[i][at.get(g.from())]) {
                    access.add(new Edge(n.get(i), g.to()));
                }
            }
        }
        return access;
    }
}
