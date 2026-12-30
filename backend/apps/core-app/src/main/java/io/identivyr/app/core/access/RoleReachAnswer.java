package io.identivyr.app.core.access;

import io.identivyr.access.AccessResult.Layer;
import io.identivyr.access.EvaluationProvenance;
import io.identivyr.access.postgresql.PostgresqlReach;
import java.util.LinkedHashMap;
import java.util.Map;

/** What a PostgreSQL role has directly, as {@code schemas/role-reach-evaluation-1.schema.json} describes it. */
record RoleReachAnswer(PostgresqlReach.Answer reach, EvaluationProvenance provenance) implements ListAnswer {

    static final String FORMAT = "role-reach-evaluation/1";

    @Override
    public boolean complete() {
        return reach.complete();
    }

    @Override
    public boolean workLimit() {
        return AccessDocuments.workLimit(reach.why());
    }

    /** Whether something can be missing, and what a rule gives on every object, come before the lines. */
    @Override
    public Map<String, Object> document(AskedQuestion question) {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("format", FORMAT);
        out.put("question", question.normalised());
        out.put("layer", Layer.L1.name());
        out.put("subjectObserved", reach.observed());
        out.put("superuser", reach.superuser());
        out.put("complete", reach.complete());
        out.put("why", AccessDocuments.reasons(reach.why()));
        out.put("everywhere", reach.everywhere().stream().map(RoleReachAnswer::everywhere).toList());
        out.put("partitions", reach.partitions().stream().map(RoleReachAnswer::rest).toList());
        out.put("lines", reach.lines().stream().map(RoleReachAnswer::line).toList());
        out.put("otherRoles", reach.otherRoles().stream().map(o -> {
            Map<String, Object> other = new LinkedHashMap<>();
            other.put("role", o.role() == null ? null : AccessDocuments.ref(o.role()));
            other.put("superuser", o.superuser());
            other.put("doubt", o.doubt() == null ? null : AccessDocuments.reason(o.doubt()));
            return other;
        }).toList());
        out.put("provenance", AccessDocuments.provenance(provenance));
        out.put("digests", Map.of("question", question.digest()));
        out.put("limits", PostgresqlDomain.REACH_LIMITS);
        return out;
    }

    private static Map<String, Object> everywhere(PostgresqlReach.Everywhere e) {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("rule", e.rule());
        out.put("outcome", e.doubt() == null ? "CONFIRMED" : "UNKNOWN");
        out.put("privilege", e.privilege());
        out.put("type", e.type());
        out.put("doubt", e.doubt() == null ? null : AccessDocuments.reason(e.doubt()));
        out.put("through", e.through().stream().map(AccessDocuments::ref).toList());
        out.put("objects", e.objects().entrySet().stream().map(p -> {
            Map<String, Object> count = new LinkedHashMap<>();
            count.put("partition", p.getKey());
            count.put("objects", p.getValue().objects());
            count.put("contemporary", p.getValue().contemporary());
            count.put("uncertain", p.getValue().uncertain());
            count.put("otherwise", p.getValue().otherwise());
            return count;
        }).toList());
        return out;
    }

    private static Map<String, Object> rest(PostgresqlReach.Rest r) {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("partition", r.partition());
        out.put("type", r.type());
        out.put("objects", r.objects());
        out.put("listed", r.listed());
        out.put("unreadable", r.unreadable());
        out.put("notEvaluated", r.notEvaluated());
        out.put("why", r.why().stream().map(d -> {
            Map<String, Object> doubt = new LinkedHashMap<>();
            doubt.put("reason", AccessDocuments.reason(d.reason()));
            doubt.put("privileges", d.privileges());
            return doubt;
        }).toList());
        return out;
    }

    private static Map<String, Object> line(PostgresqlReach.Line l) {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("object", AccessDocuments.ref(l.object()));
        out.put("column", l.column() == 0 ? null : l.column());
        out.put("partition", l.partition());
        out.put("kind", l.kind());
        if (l.owner() == null) {
            out.put("ownedAs", null);
        } else {
            Map<String, Object> owner = new LinkedHashMap<>();
            owner.put("role", AccessDocuments.ref(l.owner().role()));
            owner.put("doubt", l.owner().doubt() == null ? null : AccessDocuments.reason(l.owner().doubt()));
            out.put("ownedAs", owner);
        }
        out.put("privileges", l.privileges().stream().map(RoleReachAnswer::held).toList());
        return out;
    }

    private static Map<String, Object> held(PostgresqlReach.Held h) {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("privilege", h.privilege());
        AccessDocuments.listed(out, h.confirmed(), h.currency(), h.reasons());
        out.put("by", h.by());
        out.put("through", h.through().stream().map(AccessDocuments::ref).toList());
        out.put("grant", h.grant() == null ? null : AccessDocuments.ref(h.grant()));
        return out;
    }
}
