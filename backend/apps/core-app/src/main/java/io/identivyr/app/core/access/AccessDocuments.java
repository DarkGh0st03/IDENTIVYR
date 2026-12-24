package io.identivyr.app.core.access;

import io.identivyr.access.AccessResult;
import io.identivyr.access.AccessResult.Confirmed;
import io.identivyr.access.AccessResult.Denied;
import io.identivyr.access.AccessResult.Potential;
import io.identivyr.access.AccessResult.Unknown;
import io.identivyr.access.Condition;
import io.identivyr.access.DependencySet;
import io.identivyr.access.EntityRef;
import io.identivyr.access.EvaluationProvenance;
import io.identivyr.access.Reason;
import io.identivyr.access.Witness;
import io.identivyr.access.inverse.InverseAnswer;
import io.identivyr.access.inverse.InverseAnswer.Line;
import io.identivyr.access.inverse.InverseEvaluator;
import io.identivyr.app.core.access.AccessQuestion.Answer;
import io.identivyr.app.core.access.AccessQuestion.PersonAccount;
import io.identivyr.identity.IdentityReason;
import io.identivyr.observation.projection.Projection.SourceState;
import java.util.ArrayList;
import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * The JSON documents of the access API (M2-11, ADR-056 §3), described by {@code schemas/access-evaluation-1.schema.json}.
 * They hold what the evaluator said and nothing derived from it, and native references only: no display name exists in the
 * result model (M2-R-37). What an outcome does not have is absent, not empty: a DENIED has no {@code path}.
 */
public final class AccessDocuments {

    static final String EVALUATION = "access-evaluation/1";
    static final String INVERSE_EVALUATION = "inverse-access-evaluation/1";
    static final String CAPABILITIES = "access-capabilities/1";
    static final String REFUSAL = "access-refusal/1";

    private AccessDocuments() {
    }

    public static Map<String, Object> evaluation(AccessQuestion question, Answer answer) {
        AccessResult r = answer.result();
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("format", EVALUATION);
        out.put("question", question.normalised());
        if (answer.person() != null) {
            out.put("association", association(answer.person()));
        }
        out.put("layer", r.layer().name());
        out.put("outcome", r.outcome().name());
        standing(out, r);
        switch (r) {
            case Confirmed c -> out.put("path", path(c.witness()));
            case Potential p -> {
                out.put("path", path(p.enabling()));
                out.put("residualConditions", conditions(p.openPreconditions()));
                out.put("directAccess", direct(answer.direct()));
            }
            case Denied d -> out.put("coverage", d.coverage().entries().stream().map(AccessDocuments::entry).toList());
            case Unknown u -> out.put("residualConditions", conditions(u.residual()));
        }
        out.put("provenance", provenance(r.provenance()));
        Map<String, Object> digests = new LinkedHashMap<>();
        digests.put("question", question.digest());
        digests.put("semantic", r.semanticDigest());
        digests.put("content", r.contentDigest());
        digests.put("context", r.contextDigest());
        out.put("digests", digests);
        out.put("limits", question.domain().limits());
        return out;
    }

    /** What is known of the access without the step. Its digest is here because no other one covers it. */
    private static Map<String, Object> direct(AccessResult r) {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("outcome", r.outcome().name());
        standing(out, r);
        out.put("evaluator", r.provenance().evaluator());
        out.put("evaluatorVersion", r.provenance().evaluatorVersion());
        out.put("contentDigest", r.contentDigest());
        return out;
    }

    /** Who has the access. What the lists cannot contain comes before them. */
    public static Map<String, Object> inverse(InverseQuestion question, InverseQuestion.Answer answer) {
        InverseAnswer a = answer.subjects();
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("format", INVERSE_EVALUATION);
        out.put("question", question.normalised());
        out.put("layer", a.layer().name());
        Map<String, Object> set = new LinkedHashMap<>();
        set.put("enumerable", a.enumerable());
        set.put("notice", a.enumerable() ? null : InverseAnswer.SUBJECT_SET_NOT_ENUMERABLE);
        set.put("reasons", a.notEnumerable().stream().map(AccessDocuments::reason).toList());
        out.put("subjectSet", set);
        Map<String, Object> counts = new LinkedHashMap<>();
        counts.put("candidates", a.candidates());
        counts.put("CONFIRMED", a.confirmed().size());
        counts.put("POTENTIAL", a.potential().size());
        counts.put("UNKNOWN", a.unknown().size());
        counts.put("DENIED", a.denied());
        counts.put("NOT_EVALUATED", a.notEvaluated().size());
        out.put("counts", counts);
        out.put("deniedReasons", a.deniedReasons());
        out.put("confirmed", a.confirmed().stream().map(AccessDocuments::line).toList());
        out.put("potential", a.potential().stream().map(AccessDocuments::line).toList());
        out.put("unknown", a.unknown().stream().map(AccessDocuments::line).toList());
        out.put("notEvaluated", a.notEvaluated().stream().map(AccessDocuments::ref).toList());
        out.put("provenance", provenance(answer.provenance()));
        out.put("digests", Map.of("question", question.digest()));
        out.put("limits", question.domain().inverseLimits());
        return out;
    }

    /** One subject. Its path is not here: the forward question gives it. */
    private static Map<String, Object> line(Line l) {
        AccessResult r = l.result();
        EntityRef asked = r.query().subject().ref();
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("subject", ref(l.subject()));
        out.put("askedAs", asked.equals(l.subject()) ? null : ref(asked));
        out.put("notes", l.notes().stream().map(AccessDocuments::reason).toList());
        standing(out, r);
        out.put("residualConditions", switch (r) {
            case Potential p -> conditions(p.openPreconditions());
            case Unknown u -> conditions(u.residual());
            case Confirmed c -> List.of();
            case Denied d -> List.of();
        });
        return out;
    }

    /** How far an outcome can be relied on; the same for one answer and for a line of a list. */
    private static void standing(Map<String, Object> out, AccessResult r) {
        out.put("currency", r.currency().map(Enum::name).orElse(null));
        out.put("definitive", r.definitive());
        out.put("conditionalOn", List.copyOf(r.conditionalOn()));
        out.put("reasons", r.reasons().stream().map(AccessDocuments::reason).toList());
    }

    /** What can be asked now. A source is listed for the domain that can answer about it. */
    public static Map<String, Object> capabilities(AccessEvaluationService service) {
        List<SourceState> sources = service.sources();
        List<Map<String, Object>> domains = new ArrayList<>();
        for (AccessDomain d : service.domains()) {
            Map<String, Object> m = new LinkedHashMap<>(d.capabilities());
            m.put("sources", sources.stream().filter(s -> d.connectorType().equals(s.connectorType())).map(SourceState::source).toList());
            domains.add(m);
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("format", CAPABILITIES);
        out.put("questionFormat", QuestionReader.FORMAT);
        out.put("evaluationFormat", EVALUATION);
        out.put("inverseQuestionFormat", QuestionReader.INVERSE_FORMAT);
        out.put("inverseEvaluationFormat", INVERSE_EVALUATION);
        out.put("maxInverseCandidates", InverseEvaluator.MAX_CANDIDATES);
        out.put("maxInverseWork", InverseEvaluator.MAX_WORK);
        out.put("maxWork", InverseEvaluator.MAX_WORK);
        out.put("concurrentEvaluations", 1);
        out.put("maxQuestionBytes", QuestionReader.MAX_BYTES);
        out.put("domains", domains);
        return out;
    }

    public static Map<String, Object> refusal(AccessRefusal r) {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("format", REFUSAL);
        out.put("code", r.code());
        out.put("why", r.getMessage());
        out.put("meaning", "no answer about access: this is neither DENIED nor UNKNOWN");
        return out;
    }

    /** Of which account the outcome speaks, and on what the link to the person rests. Always definitive and current. */
    private static Map<String, Object> association(PersonAccount p) {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("identityId", p.identityId());
        out.put("account", ref(p.account()));
        out.put("outcome", p.association().outcome().name());
        out.put("currency", p.association().currency().name());
        out.put("basis", p.association().basis());
        out.put("qualifications", p.association().qualifications().stream().map(IdentityReason::code).toList());
        out.put("contextDigest", p.contextDigest());
        return out;
    }

    private static List<Map<String, Object>> path(Witness witness) {
        return witness.steps().stream().map(AccessDocuments::step).toList();
    }

    private static List<Map<String, Object>> conditions(Collection<Condition> conditions) {
        return conditions.stream().map(c -> reason(c.about())).toList();
    }

    private static Map<String, Object> reason(Reason r) {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("code", r.code());
        out.put("detail", r.detail());
        return out;
    }

    private static Map<String, Object> ref(EntityRef e) {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("source", e.source());
        out.put("type", e.type());
        out.put("nativeId", e.nativeId());
        return out;
    }

    private static Map<String, Object> step(Witness.Step s) {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("kind", s.kind().name());
        out.put("name", s.name());
        out.put("from", ref(s.from()));
        out.put("to", ref(s.to()));
        out.put("applicability", s.applicability() == null ? null : s.applicability().name());
        out.put("findings", List.copyOf(s.findings()));
        out.put("run", s.runId() == null ? null : s.runId().toString());
        out.put("observation", s.observationId() == null ? null : s.observationId().toString());
        return out;
    }

    private static Map<String, Object> entry(DependencySet.Entry e) {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("source", e.source());
        out.put("partition", e.state().entry().partition());
        out.put("kind", e.state().entry().kind().name());
        out.put("type", e.state().entry().type());
        out.put("latestResult", e.state().latestResult().name());
        out.put("freshness", e.state().freshness().state().name());
        return out;
    }

    private static Map<String, Object> provenance(EvaluationProvenance p) {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("evaluatedAt", p.evaluatedAt().toString());
        out.put("configurationDigest", p.configurationDigest());
        out.put("epochs", p.epochs());
        out.put("evaluator", p.evaluator());
        out.put("evaluatorVersion", p.evaluatorVersion());
        out.put("domain", p.domain());
        out.put("assumptions", p.assumptions());
        return out;
    }
}
