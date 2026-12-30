package io.identivyr.governance;

import io.identivyr.access.AccessResult;
import io.identivyr.access.EntityRef;
import io.identivyr.access.Reason;
import io.identivyr.governance.Declarations.GroupName;
import io.identivyr.governance.Declarations.IncompatibleGroups;
import io.identivyr.governance.Facts.Account;
import io.identivyr.governance.Facts.Coverage;
import io.identivyr.governance.Facts.Group;
import io.identivyr.governance.Facts.Lead;
import io.identivyr.governance.Facts.Link;
import io.identivyr.governance.Facts.Person;
import io.identivyr.governance.Finding.Evidence;
import io.identivyr.governance.Finding.GroupMembership;
import io.identivyr.governance.GovernanceRules.Case;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.stream.Collectors;

/**
 * G07 (ADR-051 point 18): a person who is, with one account or several, in two groups that are declared incompatible.
 *
 * <p>For each group a person is <b>in</b> it, <b>out</b> of it, or it is not known. In needs a definitive association and a
 * definitive membership. Out needs that every account that is <b>or may be</b> the person's is definitively not a member.
 * The accounts that only may be the person's never accuse anybody: they keep a finding from closing on a doubt.
 */
final class IncompatibleMemberships {

    /** The member of one group that shows it, or why it is not known; neither if the person is out of it. */
    private record Side(Optional<Shown> in, Set<Reason> doubts) {
    }

    private record Shown(Group group, Account account, AccessResult answer) {
    }

    private final GovernanceRules rules;
    /** The accounts that are or may be a person's, by directory and person. */
    private final Map<String, Map<EntityRef, List<Account>>> accounts = new HashMap<>();
    /**
     * The accounts that may be anybody's, by directory: nothing was concluded from their identifiers, or they have none, or one
     * of nobody known. Whoever takes the number out of an account must not close a finding with it.
     */
    private final Map<String, List<Account>> anybodys = new HashMap<>();
    private final Map<EntityRef, Set<EntityRef>> named = new HashMap<>();
    private final Map<EntityRef, Set<Reason>> ofAnybody = new HashMap<>();
    /** Of each group, how many accounts that may be anybody's leave it open, by reason. */
    private final Map<EntityRef, Set<Reason>> counted = new HashMap<>();
    /** The groups of the pairs that somebody could not be judged about. */
    private final Set<EntityRef> open = new HashSet<>();
    private final Map<List<EntityRef>, AccessResult> answers = new HashMap<>();

    IncompatibleMemberships(GovernanceRules rules) {
        this.rules = rules;
        for (Account a : rules.facts.accounts()) {
            String directory = a.ref().source();
            if (mayBeAnybodys(a)) {
                anybodys.computeIfAbsent(directory, k -> new ArrayList<>()).add(a);
            }
            for (EntityRef p : a.association().lead().persons()) {
                accounts.computeIfAbsent(directory, k -> new HashMap<>()).computeIfAbsent(p, k -> new ArrayList<>()).add(a);
            }
        }
    }

    /** Unless the declarations say that it is nobody's: an owner answers for it, or it is allowed to lead to no person. */
    private boolean mayBeAnybodys(Account a) {
        Lead lead = a.association().lead();
        if (!lead.determined()) {
            return true;
        }
        return (lead.persons().isEmpty() || lead.unknownNumber()) && rules.declared.owner(a.ref(), "", a.name()) == null
                && !rules.declared.withoutPerson(a.ref(), a.name());
    }

    void judge() {
        // A member that nobody observed is one fact about its group, however many pairs name the group.
        Set<EntityRef> groups = new LinkedHashSet<>();
        for (IncompatibleGroups pair : rules.declared.incompatibleGroups()) {
            EntityRef policy = pair.ref(rules.declared.people());
            List<List<Group>> sides = List.of(named(pair.first()), named(pair.second()));
            Set<Reason> missing = new TreeSet<>();
            for (List<Group> side : sides) {
                if (side.stream().noneMatch(g -> g.observed().current())) {
                    missing.add(Reason.of("incompatible-group-not-current"));
                }
                side.forEach(g -> groups.add(g.ref()));
            }
            if (!missing.isEmpty()) {
                // Without it the pair would look at nobody and nobody would know.
                rules.new Case(Rule.G07, policy, null).notEvaluable(missing);
            }
            rules.facts.people().forEach(p -> judge(p, pair, policy, sides));
        }
        Map<EntityRef, GovernanceRules.Principal> principals = rules.principals();
        for (Group g : rules.facts.groups()) {
            if (groups.contains(g.ref())) {
                rules.unseen(g, principals).forEach(m -> rules.new Case(Rule.G07, m, g.ref()).notEvaluable("member-not-observed"));
                Set<Reason> accounts = counted.getOrDefault(g.ref(), Set.of());
                if (open.contains(g.ref()) && !accounts.isEmpty()) {
                    // Beside the people, whose control is blind already: the directory is not another one.
                    rules.new Case(Rule.G07, new EntityRef(rules.declared.people(), "governance.incompatible-group",
                            g.ref().source() + "/" + g.ref().nativeId()), null).notEvaluable(accounts);
                }
            }
        }
    }

    private List<Group> named(GroupName name) {
        return rules.facts.groups().stream().filter(g -> g.ref().source().equals(name.source())
                && rules.declared.fold(name.source(), g.name()).equals(name.name())).toList();
    }

    private void judge(Person p, IncompatibleGroups pair, EntityRef policy, List<List<Group>> sides) {
        Case s = rules.new Case(Rule.G07, p.ref(), policy);
        if (!rules.present(s, p.ref(), p.observed())) {
            return;
        }
        Side first = side(p, pair.first(), sides.get(0));
        Side second = side(p, pair.second(), sides.get(1));
        List<Evidence> evidence = new ArrayList<>(List.of(Evidence.of("person", p.ref(), p.observed(), Map.of())));
        List<Coverage> proof = rules.coverage(depends(pair));
        if (first.in().isPresent() && second.in().isPresent()) {
            List<GroupMembership> shown = new ArrayList<>();
            List<Object> condition = new ArrayList<>();
            Set<Reason> qualifications = new TreeSet<>();
            for (Shown m : List.of(first.in().get(), second.in().get())) {
                shown.add(new GroupMembership(m.group().ref(), m.account().ref(), m.answer()));
                condition.addAll(List.of(m.group().ref().source(), m.group().ref().nativeId()));
                qualifications.addAll(m.account().association().reasons());
                evidence.add(Evidence.of("account", m.account().ref(), m.account().observed(), Map.of("enabled", "true")));
                evidence.add(Evidence.of("group", m.group().ref(), m.group().observed(), Map.of()));
            }
            s.violation(Severity.HIGH, new Finding.IncompatibleMembership(pair.id(), shown), condition,
                    evidence.stream().distinct().toList(), qualifications, proof);
        } else if (out(first) || out(second)) {
            s.compliant("not-in-both-groups", evidence, proof);
        } else {
            Set<Reason> why = new TreeSet<>(first.doubts());
            why.addAll(second.doubts());
            s.notEvaluable(why);
            sides.forEach(side -> side.forEach(g -> open.add(g.ref())));
        }
    }

    private static boolean out(Side s) {
        return s.in().isEmpty() && s.doubts().isEmpty();
    }

    /** What an answer about this pair depends on. */
    private Map<String, Set<String>> depends(IncompatibleGroups pair) {
        Map<String, Set<String>> out = new TreeMap<>();
        for (GroupName g : List.of(pair.first(), pair.second())) {
            out.put(g.source(), GovernanceRules.MEMBERSHIP);
        }
        out.put(rules.declared.people(), Set.of(Declarations.PERSON));
        return out;
    }

    /** @param groups every group observed with that name; one that a complete reading no longer has gives nothing */
    private Side side(Person p, GroupName name, List<Group> groups) {
        Set<Reason> doubts = new TreeSet<>();
        if (groups.isEmpty()) {
            doubts.add(Reason.of("incompatible-group-not-current"));
        }
        if (!rules.clean(name.source(), Declarations.USER)) {
            // An account of the person may be where nobody read.
            doubts.add(Reason.of("accounts-not-completely-read"));
        }
        List<Account> own = accounts.getOrDefault(name.source(), Map.of()).getOrDefault(p.ref(), List.of());
        for (Group g : groups) {
            if (rules.absent(g.ref(), g.observed())) {
                continue;
            }
            if (!g.observed().current()) {
                doubts.add(Reason.of("incompatible-group-not-current"));
                continue;
            }
            for (Account a : own) {
                Optional<AccessResult> member = member(a, g, doubts);
                if (member.isPresent()) {
                    if (a.association().link() == Link.DEFINITIVE) {
                        return new Side(Optional.of(new Shown(g, a, member.get())), Set.of());
                    }
                    doubts.add(Reason.of("association-not-settled"));
                }
            }
            doubts.addAll(ofAnybody.computeIfAbsent(g.ref(), k -> ofAnybody(g)));
        }
        return new Side(Optional.empty(), doubts);
    }

    /**
     * What the accounts that may be anybody's leave open about this group, for every person alike. It is repeated for each
     * person and pair, so it names no account: with many of them the evaluation would be too large to hold or to store.
     * How many there are is said once, about the group.
     */
    private Set<Reason> ofAnybody(Group g) {
        Set<Reason> doubts = new TreeSet<>();
        Map<String, Integer> counts = new TreeMap<>();
        for (Account a : anybodys.getOrDefault(g.ref().source(), List.of())) {
            Set<Reason> its = new TreeSet<>();
            if (member(a, g, its).isPresent()) {
                its.add(Reason.of("association-not-settled"));
            }
            its.forEach(r -> doubts.add(r.detail().contains(a.ref().nativeId()) ? Reason.of(r.code()) : r));
            its.stream().map(Reason::code).distinct().forEach(c -> counts.merge(c, 1, Integer::sum));
        }
        counted.put(g.ref(), counts.entrySet().stream().map(c -> new Reason(c.getKey(), "accounts: " + c.getValue()))
                .collect(Collectors.toCollection(TreeSet::new)));
        return doubts;
    }

    /** The answer that shows that this enabled account is a member; what leaves it open goes to {@code doubts}. */
    private Optional<AccessResult> member(Account a, Group g, Set<Reason> doubts) {
        if (rules.absent(a.ref(), a.observed())) {
            // It left what is read. If the group still names it, it may have left only that.
            if (rules.memberships.isPresent() && namedBy(g).contains(a.ref())) {
                doubts.add(Reason.of("member-not-observed"));
            }
            return Optional.empty();
        }
        if (!a.observed().current()) {
            doubts.add(Reason.of("account-not-current"));
            return Optional.empty();
        }
        if (a.enabled().equals(Optional.of(false))) {
            return Optional.empty();
        }
        if (rules.memberships.isEmpty()) {
            doubts.add(Reason.of("no-membership-evaluator"));
            return Optional.empty();
        }
        AccessResult answer = answers.computeIfAbsent(List.of(a.ref(), g.ref()), k -> rules.membership(a.ref(), g.ref()));
        if (!answer.definitive()) {
            doubts.addAll(answer.reasons());
            doubts.add(Reason.of("membership-not-established"));
            return Optional.empty();
        }
        if (answer.outcome() == AccessResult.Outcome.DENIED) {
            return Optional.empty();
        }
        if (a.enabled().isEmpty()) {
            doubts.add(Reason.of("account-state-not-observed"));
            return Optional.empty();
        }
        return Optional.of(answer);
    }

    private Set<EntityRef> namedBy(Group g) {
        return named.computeIfAbsent(g.ref(), k -> new HashSet<>(rules.memberships.get().members(k)));
    }
}
