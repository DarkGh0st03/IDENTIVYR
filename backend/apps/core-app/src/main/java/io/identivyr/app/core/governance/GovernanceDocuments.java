package io.identivyr.app.core.governance;

import io.identivyr.access.EntityRef;
import io.identivyr.access.Reason;
import io.identivyr.app.core.governance.GovernanceEvaluator.Evaluated;
import io.identivyr.governance.Assessment;
import io.identivyr.governance.Assessment.Outcome;
import io.identivyr.governance.Declarations.Acceptance;
import io.identivyr.governance.Declarations.ApprovedBinding;
import io.identivyr.governance.Evaluation;
import io.identivyr.governance.Facts.Binding;
import io.identivyr.governance.Facts.Coverage;
import io.identivyr.governance.Facts.RoleRef;
import io.identivyr.governance.Facts.Subject;
import io.identivyr.governance.Finding;
import io.identivyr.governance.Finding.BindingDivergence;
import io.identivyr.governance.Finding.ControlNotEvaluable;
import io.identivyr.governance.Finding.Detail;
import io.identivyr.governance.Finding.Evidence;
import io.identivyr.governance.Finding.LeaverAccount;
import io.identivyr.governance.Finding.MemberNotAdmitted;
import io.identivyr.governance.Finding.NoValidOwner;
import io.identivyr.governance.GovernanceRules;
import io.identivyr.governance.Observed;
import io.identivyr.governance.Rule;
import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import tools.jackson.databind.json.JsonMapper;

/**
 * The stored JSON documents of evaluations and finding events (V9). They are part of the history: a field may be added,
 * and none may change its meaning. They hold identifiers, the values a rule used, and no display name or login name.
 */
final class GovernanceDocuments {

    private static final JsonMapper JSON = JsonMapper.builder().build();

    private GovernanceDocuments() {
    }

    static String write(Map<String, Object> document) {
        return JSON.writeValueAsString(document);
    }

    static Map<String, Object> evaluation(Evaluated evaluated) {
        Evaluation e = evaluated.evaluation();
        Map<List<String>, Integer> counts = new TreeMap<>((a, b) -> String.join("\n", a).compareTo(String.join("\n", b)));
        for (Assessment a : e.assessments()) {
            counts.merge(List.of(a.rule().name(), a.object().source(), a.outcome().name()), 1, Integer::sum);
        }
        return map("epochs", new TreeMap<>(e.epochs()), "controls", e.assessments().stream().filter(a -> a.rule() == Rule.G05)
                .map(GovernanceDocuments::control)
                .toList(), "assessments", counts.entrySet().stream()
                .map(c -> map("rule", c.getKey().get(0), "source", c.getKey().get(1), "outcome", c.getKey().get(2), "count", c.getValue()))
                .toList(), "notEvaluable", e.assessments().stream().filter(a -> a.outcome() == Outcome.NOT_EVALUABLE)
                .map(a -> map("rule", a.rule().name(), "object", ref(a.object()), "related", a.related().map(GovernanceDocuments::ref).orElse(null),
                        "reasons", reasons(a.reasons()))).toList(), "runsInProgress", evaluated.inProgress().stream()
                .map(r -> map("source", r.source(), "runId", r.runId().toString(), "status", r.status())).toList());
    }

    /** Not evaluable also if its rule is disabled: nobody looked. {@code enabled} is written only then. */
    private static Map<String, Object> control(Assessment a) {
        Map<String, Object> m = map("rule", a.object().nativeId(), "source", a.object().source(), "evaluable", a.outcome() == Outcome.COMPLIANT);
        if (a.outcome() == Outcome.NOT_APPLICABLE) {
            m.put("enabled", false);
        }
        return m;
    }

    /** An event of a finding that this evaluation shows. */
    static Map<String, Object> shown(Finding f) {
        return map("detail", detail(f.detail()), "evidence", evidence(f.evidence()), "coverage", coverage(f.coverage()),
                "qualifications", reasons(f.qualifications()), "exception", f.acceptance().map(GovernanceDocuments::acceptance).orElse(null));
    }

    /** Of a finding that is open and cannot be verified: the exception that covers what was last seen of it, today. */
    static Map<String, Object> withException(Map<String, Object> notShown, Acceptance acceptance) {
        notShown.put("exception", acceptance == null ? null : acceptance(acceptance));
        return notShown;
    }

    /** An event of a finding that this evaluation does not show: the proof that closes it, or why it cannot tell. */
    static Map<String, Object> notShown(Assessment a) {
        return map("reasons", reasons(a.reasons()), "evidence", evidence(a.evidence()), "coverage", coverage(a.coverage()));
    }

    /** The object is not among those evaluated: its rule is disabled, or its source is no longer declared or no longer has it. */
    static Map<String, Object> notEvaluated(boolean enabled) {
        return map("reasons", reasons(List.of(Reason.of(enabled ? "object-not-evaluated" : GovernanceRules.DISABLED))), "evidence", List.of(), "coverage", List.of());
    }

    private static Map<String, Object> detail(Detail detail) {
        return switch (detail) {
            case LeaverAccount d -> map("kind", "leaver-account", "person", ref(d.person()));
            case NoValidOwner d -> map("kind", "no-valid-owner", "problem", d.problem().name(),
                    "declaredOwner", d.declaredOwner().map(GovernanceDocuments::ref).orElse(null));
            case BindingDivergence d -> map("kind", "binding-divergence", "problem", d.problem().name(),
                    "observed", binding(d.observed()), "approved", d.approved().map(GovernanceDocuments::approved).orElse(null));
            case MemberNotAdmitted d -> map("kind", "member-not-admitted", "group", ref(d.group()),
                    "outcome", d.answer().outcome().name(), "answerDigest", d.answer().contentDigest());
            case ControlNotEvaluable d -> map("kind", "control-not-evaluable", "control", d.control().name(),
                    "coverageProblems", reasons(d.coverageProblems()), "objects", d.objects());
        };
    }

    /** Everything a correction has to name (M4-C): the object by its uid, and what it grants to whom. */
    private static Map<String, Object> binding(Binding b) {
        return map("source", b.ref().source(), "uid", b.ref().nativeId(), "namespace", b.namespace(), "name", b.name(),
                "roleRef", role(b.roleRef()), "subjects", b.subjects().stream().map(l -> {
                    Map<String, Object> s = subject(l.subject());
                    s.put("occurrences", l.occurrences());
                    return s;
                }).toList(), "runId", b.observed().runId().toString(), "observationId", b.observed().observationId().toString());
    }

    private static Map<String, Object> approved(ApprovedBinding a) {
        return map("roleRef", role(a.roleRef()), "subjects", a.subjects().stream().map(GovernanceDocuments::subject).toList());
    }

    private static Map<String, Object> role(RoleRef r) {
        return map("kind", r.kind(), "name", r.name());
    }

    private static Map<String, Object> subject(Subject s) {
        return map("kind", s.kind(), "namespace", s.namespace(), "name", s.name());
    }

    private static Map<String, Object> acceptance(Acceptance a) {
        return map("reason", a.reason(), "approvedBy", a.approvedBy(), "expiresAt", a.expiresAt().toString());
    }

    private static List<Map<String, Object>> evidence(List<Evidence> evidence) {
        return evidence.stream().map(e -> map("role", e.role(), "object", ref(e.object()), "observed", observed(e.observed()),
                "values", e.values())).toList();
    }

    private static Map<String, Object> observed(Observed o) {
        return map("partition", o.partition(), "standing", o.standing().name(), "reasons", reasons(o.reasons()),
                "runId", o.runId().toString(), "observationId", o.observationId().toString(), "since", o.since().toString(),
                "age", o.age().name());
    }

    private static List<Map<String, Object>> coverage(List<Coverage> coverage) {
        return coverage.stream().map(c -> map("source", c.source(), "partition", c.partition(), "type", c.type(),
                "runId", c.runId() == null ? null : c.runId().toString(), "blocking", reasons(c.blocking()),
                "qualifying", reasons(c.qualifying()))).toList();
    }

    private static List<Map<String, Object>> reasons(Collection<Reason> reasons) {
        return reasons.stream().map(r -> map("code", r.code(), "detail", r.detail())).toList();
    }

    private static Map<String, Object> ref(EntityRef r) {
        return map("source", r.source(), "type", r.type(), "nativeId", r.nativeId());
    }

    private static Map<String, Object> map(Object... pairs) {
        Map<String, Object> m = new LinkedHashMap<>();
        for (int i = 0; i < pairs.length; i += 2) {
            m.put((String) pairs[i], pairs[i + 1]);
        }
        return m;
    }
}
