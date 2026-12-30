package io.identivyr.governance;

import io.identivyr.access.AccessResult;
import io.identivyr.access.EntityRef;
import io.identivyr.access.Reason;
import io.identivyr.governance.Declarations.GroupName;
import io.identivyr.governance.Declarations.Member;
import io.identivyr.governance.Facts.Coverage;
import io.identivyr.governance.Facts.Group;
import io.identivyr.governance.Finding.Evidence;
import io.identivyr.governance.GovernanceRules.Case;
import io.identivyr.governance.GovernanceRules.Principal;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;

/**
 * The other half of G04, for a group whose members are all listed ({@code complete}): whether each approved member is one,
 * directly or through other groups. That it is not one is an absence, so it needs a complete reading of the accounts, of the
 * groups and of the memberships. Of an approved member that nobody observed it never says that it is missing.
 */
final class ApprovedMembers {

    private static final List<String> READ = List.of(Declarations.GROUP, Declarations.USER, Declarations.COMPUTER, "ad.member-of", "ad.primary-group");

    private final GovernanceRules rules;

    ApprovedMembers(GovernanceRules rules) {
        this.rules = rules;
    }

    void judge(GroupName name, List<Group> named, Map<EntityRef, Principal> principals) {
        List<Group> current = named.stream().filter(g -> g.observed().current()).toList();
        for (Member m : rules.declared.privilegedGroups().get(name)) {
            List<Coverage> reading = rules.coverage(Map.of(name.source(), Set.copyOf(READ)));
            Case s = rules.new Case(Rule.G04, GovernanceRules.approvedMember(name.source(), name.name(), m.type(), m.id()), null, reading);
            if (rules.memberships.isEmpty()) {
                s.notEvaluable("no-membership-evaluator");
            } else if (current.size() != 1) {
                s.notEvaluable(current.isEmpty() ? "privileged-group-not-current" : "ambiguous-name");
            } else {
                EntityRef ref = new EntityRef(name.source(), m.type(), m.id());
                judge(s, current.getFirst(), ref, principals.get(ref), reading);
            }
        }
    }

    private void judge(Case s, Group g, EntityRef ref, Principal p, List<Coverage> reading) {
        if (p == null || p.observed().standing() == Observed.Standing.NOT_OBSERVED) {
            // It may be deleted, or outside the subtrees that are read. There it can be a member by its primary group, or through
            // a group that is outside too, and nothing that is read would show it.
            s.notEvaluable("member-not-observed");
            return;
        }
        if (!p.observed().current()) {
            s.notEvaluable("member-not-current");
            return;
        }
        List<Evidence> evidence = List.of(Evidence.of("member", ref, p.observed(), Map.of()), Evidence.of("group", g.ref(), g.observed(), Map.of()));
        AccessResult answer = rules.membership(ref, g.ref());
        if (!answer.definitive()) {
            Set<Reason> why = new TreeSet<>(answer.reasons());
            why.add(Reason.of("membership-not-established"));
            s.notEvaluable(why);
            return;
        }
        if (answer.outcome() != AccessResult.Outcome.DENIED) {
            s.compliant("is-a-member", evidence);
            return;
        }
        Set<Reason> why = new TreeSet<>();
        for (String type : READ) {
            if (reading.stream().noneMatch(c -> c.type().equals(type))) {
                why.add(new Reason("coverage-not-reported", ref.source() + "/" + type));
            }
        }
        reading.forEach(c -> {
            why.addAll(c.blocking());
            why.addAll(c.qualifying());
        });
        if (!why.isEmpty()) {
            why.add(Reason.of("absence-not-established"));
            s.notEvaluable(why);
            return;
        }
        s.violation(Severity.LOW, new Finding.ApprovedMemberMissing(g.ref(), ref, answer), List.of("MISSING", g.ref().nativeId(), ref.type(), ref.nativeId()),
                evidence, Set.of());
    }
}
