package io.identivyr.app.core.access;

import io.identivyr.access.AccessResult.Layer;
import io.identivyr.access.EvaluationProvenance;
import io.identivyr.access.Reason;
import io.identivyr.access.directory.DirectoryReach;
import java.util.LinkedHashMap;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

/** The groups of a principal of Active Directory, as {@code schemas/membership-reach-evaluation-1.schema.json} describes them. */
record MembershipReachAnswer(DirectoryReach.Answer reach, EvaluationProvenance provenance) implements ListAnswer {

    static final String FORMAT = "membership-reach-evaluation/1";
    /** Always: a group outside what the connector reads can have any member. */
    private static final Reason BOUNDARY = Reason.of("only-configured-subtrees");

    @Override
    public boolean complete() {
        return false;
    }

    /** A list for which the work does not suffice is refused. */
    @Override
    public boolean workLimit() {
        return false;
    }

    /** That nothing is known of what the groups permit comes before everything else. */
    @Override
    public Map<String, Object> document(AskedQuestion question) {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("format", FORMAT);
        out.put("question", question.normalised());
        out.put("elsewhere", "not-observed");
        out.put("layer", Layer.L1.name());
        out.put("subjectObserved", reach.observed());
        out.put("complete", complete());
        out.put("why", AccessDocuments.reasons(Set.of(BOUNDARY)));
        Map<String, Object> groups = new LinkedHashMap<>();
        groups.put("known", reach.groups());
        groups.put("undecided", reach.undecided());
        groups.put("onlyCounted", reach.undecided() > reach.undecidedGroups().size());
        groups.put("undecidedGroups", reach.undecidedGroups().stream().map(AccessDocuments::ref).toList());
        groups.put("causes", reach.causes().stream().map(c -> {
            Map<String, Object> cause = new LinkedHashMap<>();
            cause.put("reason", AccessDocuments.reason(c.reason()));
            cause.put("groups", c.groups());
            return cause;
        }).toList());
        out.put("groups", groups);
        out.put("lines", reach.lines().stream().map(l -> {
            Map<String, Object> line = new LinkedHashMap<>();
            line.put("group", AccessDocuments.ref(l.group()));
            line.put("how", l.how().name().toLowerCase(Locale.ROOT).replace('_', '-'));
            AccessDocuments.listed(line, l.confirmed(), l.currency(), l.reasons());
            line.put("through", l.through().stream().map(AccessDocuments::ref).toList());
            return line;
        }).toList());
        out.put("provenance", AccessDocuments.provenance(provenance));
        out.put("digests", Map.of("question", question.digest()));
        out.put("limits", DirectoryDomain.REACH_LIMITS);
        return out;
    }
}
