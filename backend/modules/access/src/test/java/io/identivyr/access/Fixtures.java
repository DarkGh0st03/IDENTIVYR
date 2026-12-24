package io.identivyr.access;

import io.identivyr.access.AccessQuery.Action;
import io.identivyr.access.AccessQuery.Resource;
import io.identivyr.access.AccessQuery.Subject;
import io.identivyr.access.Witness.Step;
import io.identivyr.access.Witness.StepKind;
import io.identivyr.observation.projection.Projection.Applicability;
import io.identivyr.observation.projection.Projection.CoverageEntryState;
import io.identivyr.observation.projection.Projection.EntryResult;
import io.identivyr.observation.projection.Projection.EvidenceScope;
import io.identivyr.observation.projection.Projection.Finding;
import io.identivyr.observation.projection.Projection.Freshness;
import io.identivyr.observation.projection.Projection.FreshnessState;
import io.identivyr.observation.projection.Projection.IdentityConfidence;
import io.identivyr.observation.projection.Projection.Reason;
import io.identivyr.observation.projection.ProjectionEvidence.EntryKey;
import io.identivyr.observation.projection.ProjectionEvidence.Kind;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;

/** Synthetic values shared by the tests of this module. */
final class Fixtures {

    static final String SOURCE = "src";
    static final UUID RUN = new UUID(1, 1);
    static final UUID OTHER_RUN = new UUID(1, 2);
    static final EvaluationProvenance CONTEXT = new EvaluationProvenance(Instant.parse("2026-12-22T00:00:00Z"), "cfg",
            Map.of(SOURCE, "e1"), "test", "1", Map.of("chain", "rbac"), Map.of());
    /** The same evaluation of a hypothetical question. */
    static final EvaluationProvenance SUPPOSED = context("test", "1", CONTEXT.domain(), Map.of("groups", "g"));

    private Fixtures() {
    }

    static EvaluationProvenance context(String evaluator, String version, Map<String, String> domain,
            Map<String, String> assumptions) {
        return new EvaluationProvenance(CONTEXT.evaluatedAt(), CONTEXT.configurationDigest(), CONTEXT.epochs(), evaluator,
                version, domain, assumptions);
    }

    static EvaluationProvenance context(String configuration, Map<String, String> epochs) {
        return new EvaluationProvenance(CONTEXT.evaluatedAt(), configuration, epochs, "test", "1", CONTEXT.domain(), Map.of());
    }

    static EntityRef node(String id) {
        return new EntityRef(SOURCE, "node", id);
    }

    static AccessQuery query(String subject, String resource) {
        return new AccessQuery(new Subject(node(subject)), new Action("use"), new Resource(node(resource)));
    }

    static Step step(StepKind kind, String from, String to, Applicability applicability) {
        return Step.observed(kind, "edge", node(from), node(to), applicability,
                applicability == Applicability.UNCERTAIN ? Set.of("evidence-stale") : Set.of(), RUN,
                new UUID(from.hashCode(), to.hashCode()));
    }

    static DependencySet.Entry entry(String partition, EntryResult result, boolean inScope, Boolean requested,
            FreshnessState age, IdentityConfidence identity, boolean tie, UUID run, String scope) {
        return new DependencySet.Entry(SOURCE, new CoverageEntryState(new EntryKey(partition, Kind.OBJECT, "t"), inScope,
                requested, result, null, null, null, null, null, new Freshness(age, null, null, null, Duration.ofHours(1)),
                tie ? List.of(Finding.of(Reason.RUN_ORDER_AMBIGUOUS)) : List.of(),
                scope == null ? null : new EvidenceScope(run, scope)), identity);
    }

    static DependencySet.Entry entry(String partition, boolean complete) {
        return entry(partition, complete ? EntryResult.COMPLETE_ELIGIBLE : EntryResult.PARTIAL, true, true, FreshnessState.FRESH,
                IdentityConfidence.CONFIRMED, false, RUN, "run");
    }
}
