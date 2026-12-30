package io.identivyr.app.core.governance;

import io.identivyr.access.AccessResult;
import io.identivyr.access.EntityRef;
import io.identivyr.access.Reason;
import io.identivyr.app.core.governance.GovernanceEvaluator.Evaluated;
import io.identivyr.governance.Assessment;
import io.identivyr.governance.Assessment.Outcome;
import io.identivyr.governance.DatabaseFacts.ObjectName;
import io.identivyr.governance.DatabaseFacts.Privileges;
import io.identivyr.governance.DatabaseFacts.RoleOptions;
import io.identivyr.governance.Declarations;
import io.identivyr.governance.Declarations.Acceptance;
import io.identivyr.governance.Declarations.ApprovedBinding;
import io.identivyr.governance.Evaluation;
import io.identivyr.governance.Facts.Binding;
import io.identivyr.governance.Facts.Coverage;
import io.identivyr.governance.Facts.RoleRef;
import io.identivyr.governance.Facts.Subject;
import io.identivyr.governance.Finding;
import io.identivyr.governance.Finding.AccountWithoutPerson;
import io.identivyr.governance.Finding.ApprovedBindingMissing;
import io.identivyr.governance.Finding.ApprovedDatabaseGrantMissing;
import io.identivyr.governance.Finding.ApprovedDatabaseMembershipMissing;
import io.identivyr.governance.Finding.ApprovedMemberMissing;
import io.identivyr.governance.Finding.BindingDivergence;
import io.identivyr.governance.Finding.ControlNotEvaluable;
import io.identivyr.governance.Finding.CredentialOutOfPolicy;
import io.identivyr.governance.Finding.DatabaseGrantDivergence;
import io.identivyr.governance.Finding.DatabaseMembershipDivergence;
import io.identivyr.governance.Finding.Detail;
import io.identivyr.governance.Finding.EntrustedAccount;
import io.identivyr.governance.Finding.EntrustedMembership;
import io.identivyr.governance.Finding.Evidence;
import io.identivyr.governance.Finding.IncompatibleMembership;
import io.identivyr.governance.Finding.LeaverAccount;
import io.identivyr.governance.Finding.MemberNotAdmitted;
import io.identivyr.governance.Finding.NoValidOwner;
import io.identivyr.governance.Finding.PersonalRoleWithoutPerson;
import io.identivyr.governance.GovernanceRules;
import io.identivyr.governance.Observed;
import io.identivyr.governance.Rule;
import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.TreeMap;
import tools.jackson.databind.json.JsonMapper;

/**
 * The stored JSON documents of evaluations and finding events (V9). They are part of the history: a field may be added,
 * and none may change its meaning. They hold identifiers and the values a rule used, and no display name. The only login names
 * are the names of PostgreSQL roles, in the findings of G08: that is what an approval names.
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
                .toList(), "notEvaluable", notEvaluable(e.assessments()), "runsInProgress", evaluated.inProgress().stream()
                .map(r -> map("source", r.source(), "runId", r.runId().toString(), "status", r.status())).toList());
    }

    /**
     * One entry for each assessment that decided nothing. Of G07 there may be one for every person and every pair of groups:
     * those of a person that have the same reasons are one entry, whose {@code related} is null if it stands for several pairs.
     * Of G08 there may be one for every row of a server, and of G09 for every account and group: those of the same source, type and reasons are one entry, with the
     * first object, and {@code count} if there are more.
     */
    private static List<Map<String, Object>> notEvaluable(List<Assessment> assessments) {
        Map<List<Object>, Map<String, Object>> entries = new LinkedHashMap<>();
        for (Assessment a : assessments) {
            if (a.outcome() == Outcome.NOT_EVALUABLE) {
                if (a.rule() == Rule.G08 || a.rule() == Rule.G09 || a.rule() == Rule.G10) {
                    // Group by source, type and reasons with a count, so many roles or accounts become one entry (review correction 8).
                    entries.merge(List.of(a.rule(), a.object().source(), a.object().type(), a.reasons()), map("rule", a.rule().name(),
                            "object", ref(a.object()), "related", null, "reasons", reasons(a.reasons())), (first, next) -> {
                                first.merge("count", 2, (n, one) -> (Integer) n + 1);
                                return first;
                            });
                    continue;
                }
                Object own = a.rule() == Rule.G07 ? a.reasons() : a.related();
                Map<String, Object> related = a.related().map(GovernanceDocuments::ref).orElse(null);
                entries.merge(List.of(a.rule(), a.object(), own), map("rule", a.rule().name(), "object", ref(a.object()), "related", related,
                        "reasons", reasons(a.reasons())), (first, next) -> {
                            first.put("related", null);
                            return first;
                        });
            }
        }
        return List.copyOf(entries.values());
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
        return map("detail", detail(f.object().source(), f.detail()), "evidence", evidence(f.evidence()), "coverage", coverage(f.coverage()),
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

    private static Map<String, Object> detail(String source, Detail detail) {
        return switch (detail) {
            case LeaverAccount d -> map("kind", "leaver-account", "person", ref(d.person()));
            case NoValidOwner d -> map("kind", "no-valid-owner", "problem", d.problem().name(),
                    "declaredOwner", d.declaredOwner().map(GovernanceDocuments::ref).orElse(null));
            case PersonalRoleWithoutPerson d -> map("kind", "personal-role-without-person", "problem", d.problem().name(),
                    "declaredPerson", ref(d.declaredPerson()));
            // Another kind for a ClusterRoleBinding: a correction is proposed for a RoleBinding only (ADR-054).
            case BindingDivergence d -> map("kind", d.observed().ref().type().equals(Declarations.CLUSTER_ROLE_BINDING)
                            ? "cluster-binding-divergence" : "binding-divergence", "problem", d.problem().name(),
                    "observed", binding(d.observed()), "approved", d.approved().map(GovernanceDocuments::approved).orElse(null));
            case ApprovedBindingMissing d -> map("kind", "approved-binding-missing", "problem", "MISSING",
                    "expected", map("type", d.type(), "namespace", d.namespace(), "name", d.name()), "approved", approved(d.approved()));
            case MemberNotAdmitted d -> map("kind", "member-not-admitted", "group", ref(d.group()),
                    "outcome", d.answer().outcome().name(), "answerDigest", d.answer().contentDigest());
            case ApprovedMemberMissing d -> map("kind", "approved-member-missing", "problem", "MISSING", "group", ref(d.group()),
                    "member", ref(d.member()), "answerDigest", d.answer().contentDigest());
            case DatabaseMembershipDivergence d -> map("kind", "database-membership-divergence", "problem", d.problem().name(),
                    "name", name(GovernanceRules.approvedMembership(source, d.role(), d.member())),
                    "role", d.role(), "member", d.member(), "observed", options(d.observed().options()),
                    "approved", d.approved().map(GovernanceDocuments::options).orElse(null));
            case DatabaseGrantDivergence d -> map("kind", "database-grant-divergence", "problem", d.problem().name(),
                    "name", name(GovernanceRules.approvedGrant(source, d.on(), d.grantee())),
                    "on", on(d.on()), "grantee", grantee(d.grantee()), "observed", privileges(d.observed().privileges()),
                    "approved", d.approved().map(GovernanceDocuments::privileges).orElse(null));
            case ApprovedDatabaseMembershipMissing d -> map("kind", "approved-database-membership-missing", "problem", d.problem().name(),
                    "name", name(GovernanceRules.approvedMembership(source, d.role(), d.member())),
                    "role", d.role(), "member", d.member(), "observed", options(d.observed()), "approved", options(d.approved()));
            case ApprovedDatabaseGrantMissing d -> map("kind", "approved-database-grant-missing", "problem", d.problem().name(),
                    "name", name(GovernanceRules.approvedGrant(source, d.on(), d.grantee())),
                    "on", on(d.on()), "grantee", grantee(d.grantee()), "observed", privileges(d.observed()), "approved", privileges(d.approved()));
            case EntrustedMembership d -> map("kind", "entrusted-membership", "problem", d.problem().name(), "group", ref(d.group()),
                    "role", ref(d.role()), "account", d.account().map(GovernanceDocuments::ref).orElse(null),
                    "person", d.person().map(GovernanceDocuments::ref).orElse(null),
                    "answerDigest", d.answer().map(AccessResult::contentDigest).orElse(null));
            case EntrustedAccount d -> map("kind", "entrusted-account", "problem", d.problem().name(),
                    "midpointAccount", ref(d.midpointAccount()), "person", ref(d.person()));
            case AccountWithoutPerson d -> map("kind", "account-without-person", "problem", d.problem().name(),
                    "declaredOwner", d.declaredOwner().map(GovernanceDocuments::ref).orElse(null));
            case IncompatibleMembership d -> map("kind", "incompatible-membership", "policy", d.policy(),
                    "memberships", d.memberships().stream().map(m -> map("group", ref(m.group()), "account", ref(m.account()),
                            "outcome", m.answer().outcome().name(), "answerDigest", m.answer().contentDigest())).toList());
            case ControlNotEvaluable d -> map("kind", "control-not-evaluable", "control", d.control().name(),
                    "coverageProblems", reasons(d.coverageProblems()), "objects", d.objects());
            // The state and the violated policy only, never a date (review correction 1): this document is kept in the
            // history that cannot be cleaned, and whoever needs the date reads credentials-report.
            case CredentialOutOfPolicy d -> map("kind", "credential-out-of-policy", "axis", d.axis().name(), "state", d.state().name(),
                    "maxAgeDays", d.maxAgeDays().orElse(null), "expiryRequired", d.expiryRequired(),
                    "warnBeforeDays", d.warnBeforeDays().orElse(null));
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

    /** The object of a row is a number: this is what the row and its approval have in common. */
    private static String name(EntityRef approval) {
        return approval.nativeId();
    }

    private static Map<String, Object> options(RoleOptions o) {
        return map("admin", o.admin(), "inherit", o.inherit(), "set", o.set());
    }

    private static Map<String, Object> privileges(Privileges p) {
        return map("privileges", p.granted(), "grantable", p.grantable());
    }

    private static Map<String, Object> on(ObjectName n) {
        return map("kind", n.kind().name().toLowerCase(Locale.ROOT), "database", n.database(), "schema", n.schema(), "name", n.name());
    }

    /** A role can be called PUBLIC, in quotes: everybody is not a name. */
    private static Map<String, Object> grantee(String role) {
        return role.isEmpty() ? map("public", true, "role", null) : map("public", false, "role", role);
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
