package io.identivyr.app.core.access;

import io.identivyr.access.AccessResult;
import io.identivyr.access.AccessResult.Confirmed;
import io.identivyr.access.AccessResult.Denied;
import io.identivyr.access.AccessResult.Potential;
import io.identivyr.access.AccessResult.Unknown;
import io.identivyr.access.CompositeResult;
import io.identivyr.access.Condition;
import io.identivyr.access.DependencySet;
import io.identivyr.access.EntityRef;
import io.identivyr.access.EvaluationProvenance;
import io.identivyr.access.Reason;
import io.identivyr.access.Witness;
import io.identivyr.access.directory.DirectoryReach;
import io.identivyr.access.inverse.InverseAnswer;
import io.identivyr.access.inverse.InverseAnswer.Line;
import io.identivyr.access.inverse.InverseEvaluator;
import io.identivyr.access.kubernetes.KubernetesReach;
import io.identivyr.access.kubernetes.KubernetesStepChains;
import io.identivyr.access.postgresql.PostgresqlReach;
import io.identivyr.app.core.access.AccessQuestion.Answer;
import io.identivyr.app.core.access.AccessQuestion.PersonAccount;
import io.identivyr.identity.IdentityReason;
import io.identivyr.observation.projection.Projection.SourceState;
import java.util.ArrayList;
import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import java.util.function.Predicate;

/**
 * The JSON documents of the access API (M2-11, ADR-056 §3), described by {@code schemas/access-evaluation-1.schema.json}.
 * They hold what the evaluator said and nothing derived from it, and native references only: no display name exists in the
 * result model (M2-R-37). What an outcome does not have is absent, not empty: a DENIED has no {@code path}.
 */
public final class AccessDocuments {

    static final String EVALUATION = "access-evaluation/1";
    static final String ROW_EVALUATION = "row-access-evaluation/1";
    static final String INVERSE_EVALUATION = "inverse-access-evaluation/1";
    static final String REACH_EVALUATION = "access-reach-evaluation/1";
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
        basis(out, r);
        if (r instanceof Potential) {
            out.put("directAccess", direct(answer.direct()));
        }
        out.put("provenance", provenance(r.provenance()));
        Map<String, Object> digests = new LinkedHashMap<>();
        digests.put("question", question.digest());
        digests.putAll(digests(r));
        out.put("digests", digests);
        out.put("limits", question.domain().limits());
        return out;
    }

    /** What an outcome rests on, or what is open. */
    private static void basis(Map<String, Object> out, AccessResult r) {
        switch (r) {
            case Confirmed c -> out.put("path", path(c.witness()));
            case Potential p -> {
                out.put("path", path(p.enabling()));
                out.put("residualConditions", conditions(p.openPreconditions()));
            }
            case Denied d -> out.put("coverage", d.coverage().entries().stream().map(AccessDocuments::entry).toList());
            case Unknown u -> out.put("residualConditions", conditions(u.residual()));
        }
    }

    private static Map<String, Object> digests(AccessResult r) {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("semantic", r.semanticDigest());
        out.put("content", r.contentDigest());
        out.put("context", r.contextDigest());
        return out;
    }

    /** What a role can do with the rows of a relation: the whole, its three layers, and the three privileges of the first ({@code schemas/row-access-evaluation-1.schema.json}). */
    static Map<String, Object> rows(AccessQuestion question, RowAnswer answer) {
        CompositeResult all = answer.rows().layers();
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("format", ROW_EVALUATION);
        out.put("question", question.normalised());
        out.put("outcome", all.outcome().name());
        out.put("currency", all.currency().map(Enum::name).orElse(null));
        out.put("definitive", all.definitive());
        out.put("conditionalOn", List.copyOf(all.conditionalOn()));
        out.put("causes", answer.causes().stream().map(AccessDocuments::reason).toList());
        Map<String, Object> layers = new LinkedHashMap<>();
        layers.put("privileges", finding(new LinkedHashMap<>(), all.l1()));
        layers.put("rowSecurity", finding(new LinkedHashMap<>(), all.l2()));
        layers.put("login", finding(new LinkedHashMap<>(), all.l3()));
        out.put("layers", layers);
        out.put("privileges", answer.rows().privileges().stream().map(p -> {
            Map<String, Object> one = new LinkedHashMap<>();
            one.put("privilege", p.query().action().name());
            one.put("on", ref(p.query().resource().ref()));
            return finding(one, p);
        }).toList());
        out.put("digests", Map.of("question", question.digest()));
        out.put("limits", question.domain().limits());
        return out;
    }

    /** One result that is a part of an answer. */
    private static Map<String, Object> finding(Map<String, Object> out, AccessResult r) {
        out.put("layer", r.layer().name());
        out.put("outcome", r.outcome().name());
        standing(out, r);
        basis(out, r);
        out.put("provenance", provenance(r.provenance()));
        out.put("digests", digests(r));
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

    /** What an account reaches. Whether something can be missing comes before the lines. */
    public static Map<String, Object> reach(AskedQuestion question, ReachQuestion.Answer answer) {
        KubernetesReach.Answer a = answer.reach();
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("format", REACH_EVALUATION);
        out.put("question", question.normalised());
        out.put("layer", AccessResult.Layer.L1.name());
        out.put("subjectObserved", a.accountObserved());
        out.put("complete", a.complete());
        out.put("why", a.why().stream().map(AccessDocuments::reason).toList());
        Map<String, Object> counts = new LinkedHashMap<>();
        long confirmed = a.lines().stream().filter(KubernetesReach.Line::confirmed).count();
        counts.put("CONFIRMED", confirmed);
        counts.put("UNKNOWN", a.lines().size() - confirmed);
        counts.put("WITHOUT_EFFECT", a.withoutEffect().rules());
        counts.put("NOT_EVALUATED", a.notEvaluated().count().values().stream().mapToInt(Integer::intValue).sum());
        out.put("counts", counts);
        out.put("withoutEffectReasons", a.withoutEffect().reasons());
        Map<String, Object> left = new LinkedHashMap<>();
        left.put("onlyCounted", a.notEvaluated().onlyCounted());
        left.put("bindings", a.notEvaluated().bindings().stream().map(AccessDocuments::ref).toList());
        left.put("count", a.notEvaluated().count().entrySet().stream().map(e -> {
            Map<String, Object> of = new LinkedHashMap<>();
            of.put("namespace", e.getKey().isEmpty() ? null : e.getKey());
            of.put("bindings", e.getValue());
            return of;
        }).toList());
        out.put("notEvaluated", left);
        out.put("lines", a.lines().stream().map(AccessDocuments::line).toList());
        out.put("provenance", provenance(answer.provenance()));
        out.put("digests", Map.of("question", question.digest()));
        out.put("limits", question.domain().reachLimits());
        return out;
    }

    /** One rule through one binding, as it is written. */
    private static Map<String, Object> line(KubernetesReach.Line l) {
        Map<String, Object> out = new LinkedHashMap<>();
        listed(out, l.confirmed(), l.currency(), l.reasons());
        out.put("namespace", l.namespace());
        out.put("binding", ref(l.binding()));
        out.put("ways", l.ways().stream().map(w -> {
            Map<String, Object> way = new LinkedHashMap<>();
            way.put("kind", w.kind());
            way.put("name", w.name());
            way.put("subject", ref(w.subject()));
            way.put("usable", w.usable());
            return way;
        }).toList());
        out.put("role", ref(l.role()));
        out.put("roleName", l.roleName());
        out.put("rule", ref(l.rule()));
        out.put("verbs", l.written().verbs());
        out.put("apiGroups", l.written().apiGroups());
        out.put("resources", l.written().resources());
        out.put("names", l.written().names());
        out.put("urls", l.written().urls());
        out.put("notGranted", l.notGranted().stream().map(AccessDocuments::part).toList());
        out.put("undecided", l.undecided().stream().map(AccessDocuments::part).toList());
        out.put("uncertain", l.uncertain().stream().map(AccessDocuments::part).toList());
        return out;
    }

    /** What is known of something that a list of what a subject reaches names. */
    static void listed(Map<String, Object> out, boolean confirmed, AccessResult.Currency currency, Collection<Reason> reasons) {
        out.put("outcome", confirmed ? "CONFIRMED" : "UNKNOWN");
        out.put("currency", currency == null ? null : currency.name());
        out.put("reasons", reasons(reasons));
    }

    private static Map<String, Object> part(KubernetesReach.Part p) {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("reason", p.reason());
        out.put("verbs", p.verbs());
        out.put("resources", p.resources().stream().map(t -> {
            Map<String, Object> target = new LinkedHashMap<>();
            target.put("apiGroup", t.apiGroup());
            target.put("resource", t.resource());
            return target;
        }).toList());
        out.put("names", p.names());
        out.put("urls", p.urls());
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
        Map<String, Object> reach = new LinkedHashMap<>();
        reach.put("questionFormat", QuestionReader.REACH_FORMAT);
        reach.put("evaluationFormat", REACH_EVALUATION);
        reach.put("domains", service.domains().stream().filter(d -> !d.reachLimits().isEmpty()).map(AccessDomain::name).toList());
        reach.put("maxLines", KubernetesReach.MAX_LINES);
        reach.put("maxValues", KubernetesReach.MAX_VALUES);
        reach.put("maxNotEvaluated", KubernetesReach.MAX_NOT_EVALUATED);
        out.put("reach", reach);
        out.put("roleReach", list(service, AccessDomain::answersRoleReach, QuestionReader.REACH_FORMAT, RoleReachAnswer.FORMAT,
                Map.of("maxLines", PostgresqlReach.MAX_LINES, "maxValues", PostgresqlReach.MAX_VALUES)));
        out.put("membershipReach", list(service, AccessDomain::answersMembershipReach, QuestionReader.REACH_FORMAT, MembershipReachAnswer.FORMAT,
                Map.of("maxLines", DirectoryReach.MAX_LINES, "maxValues", DirectoryReach.MAX_VALUES)));
        out.put("steps", list(service, AccessDomain::answersSteps, QuestionReader.STEPS_FORMAT, StepChainsAnswer.FORMAT,
                Map.of("maxLines", KubernetesStepChains.MAX_LINES, "maxLength", KubernetesStepChains.MAX_LENGTH)));
        out.put("concurrentEvaluations", 1);
        out.put("maxQuestionBytes", QuestionReader.MAX_BYTES);
        out.put("domains", domains);
        return out;
    }

    private static Map<String, Object> list(AccessEvaluationService service, Predicate<AccessDomain> answers, String question, String evaluation,
            Map<String, Integer> bounds) {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("questionFormat", question);
        out.put("evaluationFormat", evaluation);
        out.put("domains", service.domains().stream().filter(answers).map(AccessDomain::name).toList());
        out.putAll(new TreeMap<>(bounds));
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

    static List<Map<String, Object>> reasons(Collection<Reason> reasons) {
        return reasons.stream().map(AccessDocuments::reason).toList();
    }

    static boolean workLimit(Collection<Reason> why) {
        return why.contains(Reason.of("work-limit-reached"));
    }

    static List<Map<String, Object>> conditions(Collection<Condition> conditions) {
        return conditions.stream().map(c -> reason(c.about())).toList();
    }

    static Map<String, Object> reason(Reason r) {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("code", r.code());
        out.put("detail", r.detail());
        return out;
    }

    static Map<String, Object> ref(EntityRef e) {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("source", e.source());
        out.put("type", e.type());
        out.put("nativeId", e.nativeId());
        return out;
    }

    static Map<String, Object> step(Witness.Step s) {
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

    static Map<String, Object> provenance(EvaluationProvenance p) {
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
