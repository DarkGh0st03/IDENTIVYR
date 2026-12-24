package io.identivyr.access.properties;

import static io.identivyr.access.properties.ReferenceEvaluator.CONTEXT;
import static io.identivyr.access.properties.ReferenceEvaluator.absence;
import static io.identivyr.access.properties.ReferenceEvaluator.confirmed;
import static io.identivyr.access.properties.ReferenceEvaluator.noPath;
import static io.identivyr.access.properties.ReferenceEvaluator.query;
import static io.identivyr.access.properties.ReferenceEvaluator.reference;
import static io.identivyr.access.properties.ReferenceEvaluator.shortest;
import static io.identivyr.access.properties.ReferenceEvaluator.step;
import static io.identivyr.access.properties.ReferenceEvaluator.unknown;

import io.identivyr.access.AccessResult;
import io.identivyr.access.AccessResult.Confirmed;
import io.identivyr.access.AccessResult.Denied;
import io.identivyr.access.AccessResult.Layer;
import io.identivyr.access.AccessResult.Unknown;
import io.identivyr.access.DependencySet;
import io.identivyr.access.Witness.Step;
import io.identivyr.access.Witness.StepKind;
import io.identivyr.access.properties.Graphs.Edge;
import io.identivyr.access.properties.Graphs.Fact;
import io.identivyr.access.properties.Graphs.Observation;
import io.identivyr.observation.projection.Projection.Applicability;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/** Evaluators that are wrong on purpose: the negative control of each property (OD-13). */
final class BrokenEvaluators {

    private BrokenEvaluators() {
    }

    /** P1: leaves the intermediate groups out of the witness. */
    static AccessResult shortcutWitness(Observation o, String s, String p) {
        AccessResult r = reference(o, s, p);
        if (r instanceof Confirmed c && c.witness().steps().size() > 2) {
            Step last = c.witness().steps().getLast();
            return confirmed(s, p, List.of(step(StepKind.MEMBERSHIP, s, last.from().nativeId(), last.applicability()), last));
        }
        return r;
    }

    /** P2: treats qualified evidence as if it did not exist. */
    static AccessResult ignoresUncertain(Observation o, String s, String p) {
        List<Step> w = shortest(o, s, p, Applicability.CONTEMPORARY);
        return w != null ? confirmed(s, p, w)
                : noPath(s, p, List.of(absence("acl:" + p, true)));
    }

    /** P3 and P4: takes what it did not see as absent. The types refuse a DENIED over a partial entry, so it must lie. */
    static AccessResult closedWorld(Observation o, String s, String p) {
        AccessResult r = reference(o, s, p);
        return r instanceof Unknown ? new Denied(query(s, p), Layer.L1, DependencySet.of(List.of(absence("acl:" + p, true))), CONTEXT) : r;
    }

    /** P5: reads a second path as a conflict. */
    static AccessResult twoPathsConflict(Observation o, String s, String p) {
        AccessResult r = reference(o, s, p);
        if (r instanceof Confirmed) {
            Set<String> seen = new HashSet<>(Set.of(s));
            Deque<String> queue = new ArrayDeque<>(seen);
            int holders = 0;
            while (!queue.isEmpty()) {
                String n = queue.poll();
                Applicability g = o.grants.get(new Edge(n, p));
                holders += g != null && g != Applicability.UNKNOWN ? 1 : 0;
                o.out(n).stream().filter(f -> f.state() != Applicability.UNKNOWN && seen.add(f.edge().to()))
                        .forEach(f -> queue.add(f.edge().to()));
            }
            if (holders > 1) {
                return unknown(s, p, "conflict", s);
            }
        }
        return r;
    }

    /** P6: takes an unknown fact as true. */
    static AccessResult optimistic(Observation o, String s, String p) {
        return reference(o.with(assumeTrue(o.memberFacts), assumeTrue(o.grantFacts)), s, p);
    }

    private static List<Fact> assumeTrue(List<Fact> facts) {
        return facts.stream().map(f -> f.state() == Applicability.UNKNOWN ? new Fact(f.edge(), Applicability.UNCERTAIN) : f)
                .toList();
    }

    /** P7: does not follow memberships beyond two levels. */
    static AccessResult twoLevels(Observation o, String s, String p) {
        List<Step> w = shortest(o, s, p, Applicability.UNCERTAIN);
        return w != null && w.size() <= 3 ? confirmed(s, p, w)
                : noPath(s, p, List.of(absence("acl:" + p, true)));
    }

    /** P8: walks the graph without remembering where it has been. */
    static AccessResult noVisitedSet(Observation o, String s, String p) {
        Deque<String> stack = new ArrayDeque<>(List.of(s));
        while (!stack.isEmpty()) {
            o.out(stack.pop()).forEach(f -> stack.push(f.edge().to()));
        }
        return reference(o, s, p);
    }

    /** P9: the witness depends on the order in which the facts arrived. */
    static AccessResult arrivalOrder(Observation o, String s, String p) {
        if (!(reference(o, s, p) instanceof Confirmed ref)) {
            return reference(o, s, p);
        }
        Map<String, List<Fact>> adj = new HashMap<>();
        o.memberFacts.stream().filter(f -> f.state() != Applicability.UNKNOWN)
                .forEach(f -> adj.computeIfAbsent(f.edge().from(), k -> new ArrayList<>()).add(f));
        Set<String> seen = new HashSet<>();
        Deque<List<Step>> stack = new ArrayDeque<>(List.of(List.<Step>of()));
        while (!stack.isEmpty()) {
            List<Step> path = stack.pop();
            String n = path.isEmpty() ? s : path.getLast().to().nativeId();
            if (!seen.add(n)) {
                continue;
            }
            Applicability g = o.grants.get(new Edge(n, p));
            if (g != null && g != Applicability.UNKNOWN) {
                List<Step> w = new ArrayList<>(path);
                w.add(step(StepKind.DECLARATION, n, p, g));
                return confirmed(s, p, w);
            }
            for (Fact f : adj.getOrDefault(n, List.of())) {
                List<Step> w = new ArrayList<>(path);
                w.add(step(StepKind.MEMBERSHIP, n, f.edge().to(), f.state()));
                stack.push(w);
            }
        }
        return ref;
    }
}
