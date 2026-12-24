package io.identivyr.access.properties;

import io.identivyr.access.AccessQuery;
import io.identivyr.access.AccessQuery.Action;
import io.identivyr.access.AccessQuery.Resource;
import io.identivyr.access.AccessQuery.Subject;
import io.identivyr.access.AccessResult;
import io.identivyr.access.AccessResult.Confirmed;
import io.identivyr.access.AccessResult.Layer;
import io.identivyr.access.AccessResult.Unknown;
import io.identivyr.access.Condition;
import io.identivyr.access.DependencySet;
import io.identivyr.access.DependencySet.Entry;
import io.identivyr.access.EntityRef;
import io.identivyr.access.EvaluationProvenance;
import io.identivyr.access.Reason;
import io.identivyr.access.Witness;
import io.identivyr.access.Witness.Step;
import io.identivyr.access.Witness.StepKind;
import io.identivyr.access.properties.Graphs.Edge;
import io.identivyr.access.properties.Graphs.Fact;
import io.identivyr.access.properties.Graphs.Observation;
import io.identivyr.observation.projection.Projection.Applicability;
import io.identivyr.observation.projection.Projection.CoverageEntryState;
import io.identivyr.observation.projection.Projection.EntryResult;
import io.identivyr.observation.projection.Projection.EvidenceScope;
import io.identivyr.observation.projection.Projection.Freshness;
import io.identivyr.observation.projection.Projection.FreshnessState;
import io.identivyr.observation.projection.Projection.IdentityConfidence;
import io.identivyr.observation.projection.ProjectionEvidence.EntryKey;
import io.identivyr.observation.projection.ProjectionEvidence.Kind;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;

/**
 * A correct evaluator of the generic model, in test code only: it shows that the properties can be met with
 * the types of the module. It is not a domain evaluator and none may be derived from it by configuration.
 */
final class ReferenceEvaluator {

    private static final String SOURCE = "src";
    private static final UUID RUN = new UUID(0, 1);
    static final EvaluationProvenance CONTEXT = new EvaluationProvenance(Instant.parse("2026-12-22T00:00:00Z"), "cfg",
            Map.of(SOURCE, "e1"), "reference", "1", Map.of(), Map.of());

    private ReferenceEvaluator() {
    }

    static AccessResult reference(Observation o, String subject, String permission) {
        for (Applicability weakest : List.of(Applicability.CONTEMPORARY, Applicability.UNCERTAIN)) {
            List<Step> witness = shortest(o, subject, permission, weakest);
            if (witness != null) {
                return confirmed(subject, permission, witness);
            }
        }
        Set<String> possible = possiblyReached(o, subject);
        for (Edge g : o.grants.keySet()) {
            if (g.to().equals(permission) && possible.contains(g.from())) {
                return unknown(subject, permission, "premise-not-established", g.from());
            }
        }
        // The absence relies on the grants of the permission and on every group the subject can not be in.
        List<Entry> relied = new ArrayList<>();
        relied.add(absence("acl:" + permission, o.aclComplete.get(permission)));
        o.groups().stream().filter(g -> !possible.contains(g)).map(o.entryOf::get).distinct().sorted()
                .forEach(e -> relied.add(absence(e, o.entryComplete.get(e))));
        return noPath(subject, permission, relied);
    }

    static List<Step> shortest(Observation o, String subject, String permission, Applicability weakest) {
        Map<String, Step> via = new HashMap<>();
        Set<String> seen = new HashSet<>(Set.of(subject));
        Deque<String> queue = new ArrayDeque<>(List.of(subject));
        while (!queue.isEmpty()) {
            String n = queue.poll();
            Applicability grant = o.grants.get(new Edge(n, permission));
            if (grant != null && grant.compareTo(weakest) <= 0) {
                List<Step> path = new ArrayList<>(List.of(step(StepKind.DECLARATION, n, permission, grant)));
                for (String at = n; !at.equals(subject); at = via.get(at).from().nativeId()) {
                    path.addFirst(via.get(at));
                }
                return path;
            }
            for (Fact f : o.out(n)) {
                if (f.state().compareTo(weakest) <= 0 && seen.add(f.edge().to())) {
                    via.put(f.edge().to(), step(StepKind.MEMBERSHIP, n, f.edge().to(), f.state()));
                    queue.add(f.edge().to());
                }
            }
        }
        return null;
    }

    /** Groups the subject is in, in the world where everything that is not excluded is true. */
    static Set<String> possiblyReached(Observation o, String subject) {
        Set<String> seen = new HashSet<>(Set.of(subject));
        Deque<String> queue = new ArrayDeque<>(List.of(subject));
        for (String g : o.groups()) {
            if (!o.covered(g) && seen.add(g)) {
                queue.add(g);
            }
        }
        while (!queue.isEmpty()) {
            String n = queue.poll();
            for (Fact f : o.out(n)) {
                if (seen.add(f.edge().to())) {
                    queue.add(f.edge().to());
                }
            }
            if (o.parentsNotObserved.contains(n)) {
                for (String g : o.groups()) {
                    if (seen.add(g)) {
                        queue.add(g);
                    }
                }
            }
        }
        return seen;
    }

    // --- The adapter from the generic model to the module's types ------------------------------------------

    private static EntityRef node(String id) {
        return new EntityRef(SOURCE, "node", id);
    }

    static AccessQuery query(String subject, String permission) {
        return new AccessQuery(new Subject(node(subject)), new Action("use"), new Resource(node(permission)));
    }

    static Step step(StepKind kind, String from, String to, Applicability applicability) {
        return Step.observed(kind, "edge", node(from), node(to), applicability,
                applicability == Applicability.UNCERTAIN ? Set.of("evidence-stale") : Set.of(), RUN,
                new UUID(from.hashCode(), to.hashCode()));
    }

    static AccessResult confirmed(String subject, String permission, List<Step> steps) {
        return new Confirmed(query(subject, permission), Layer.L1, new Witness(query(subject, permission), steps), CONTEXT);
    }

    static AccessResult unknown(String subject, String permission, String reason, String about) {
        return new Unknown(query(subject, permission), Layer.L1, Set.of(Reason.of(reason)),
                Set.of(Condition.of("possible-holder", about)), CONTEXT);
    }

    static AccessResult noPath(String subject, String permission, List<Entry> relied) {
        return AccessResult.noPath(query(subject, permission), Layer.L1, DependencySet.of(relied), CONTEXT);
    }

    static Entry absence(String entry, boolean complete) {
        return new Entry(SOURCE, new CoverageEntryState(new EntryKey(entry, Kind.OBJECT, "t"), true, true,
                complete ? EntryResult.COMPLETE_ELIGIBLE : EntryResult.PARTIAL, null, null, null, null, null,
                new Freshness(FreshnessState.FRESH, null, null, null, Duration.ofHours(1)), List.of(),
                new EvidenceScope(RUN, "run")), IdentityConfidence.CONFIRMED);
    }
}
