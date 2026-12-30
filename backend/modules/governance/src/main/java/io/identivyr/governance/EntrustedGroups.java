package io.identivyr.governance;

import io.identivyr.access.AccessResult;
import io.identivyr.access.EntityRef;
import io.identivyr.access.Reason;
import io.identivyr.governance.Assessment.Outcome;
import io.identivyr.governance.DatabaseFacts.Reference;
import io.identivyr.governance.Declarations.EntrustedGroup;
import io.identivyr.governance.Facts.Account;
import io.identivyr.governance.Facts.Coverage;
import io.identivyr.governance.Facts.Group;
import io.identivyr.governance.Finding.EntrustedProblem;
import io.identivyr.governance.Finding.Evidence;
import io.identivyr.governance.GovernanceRules.Case;
import io.identivyr.governance.GovernanceRules.Principal;
import io.identivyr.governance.MidpointFacts.DirectoryObject;
import io.identivyr.governance.MidpointFacts.Given;
import io.identivyr.governance.MidpointFacts.Origin;
import io.identivyr.governance.MidpointFacts.Person;
import io.identivyr.governance.MidpointFacts.Role;
import io.identivyr.governance.Observed.Standing;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Collection;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.SortedMap;
import java.util.TreeMap;
import java.util.TreeSet;

/**
 * G09 (ADR-051 point 23): the members and the accounts of the groups that the declarations entrust to a midPoint, compared with
 * what that midPoint decided. An account is midPoint's only by its identifier in the directory, never by a name.
 *
 * <p>The two were read at different moments. Something is said only if midPoint was read after the directory and had not changed
 * the person, or any role that they have, since before the directory was read: then what midPoint says was already so when the
 * directory was looked at. Everything else is not evaluable, and the next readings decide.
 */
final class EntrustedGroups {

    static final String GROUP = "governance.midpoint-group";
    static final String STATE = "governance.midpoint";
    /** Types of a midPoint that an answer depends on: without one of them nothing is said. */
    static final List<String> READ = List.of("midpoint.person", "midpoint.role", "midpoint.assignment", "midpoint.account",
            "midpoint.directory-group", "midpoint.has-assignment", "midpoint.gives", "midpoint.has-role", "midpoint.has-account",
            "midpoint.projects-to");
    static final String PERSON = READ.getFirst();
    /** For the clocks of the two systems, and for the time midPoint takes to do in the directory what it decided. */
    static final Duration MARGIN = Duration.ofMinutes(5);

    /** What midPoint says about one account of the directory. */
    private record Holder(Optional<Person> person, Optional<DirectoryObject> account, Set<Reason> doubts, Set<Reason> notes) {
    }

    /** When the directory said what is compared: what it says may be as old as the first, and midPoint must be read after the last. */
    private record Moment(Instant first, Instant last) {

        static Moment of(Observed... seen) {
            Instant first = seen[0].since();
            Instant last = first;
            for (Observed o : seen) {
                first = o.since().isBefore(first) ? o.since() : first;
                last = o.since().isAfter(last) ? o.since() : last;
            }
            return new Moment(first, last);
        }
    }

    private final GovernanceRules rules;
    private final Map<EntityRef, Person> people = new HashMap<>();
    private final Map<EntityRef, Role> roles = new HashMap<>();
    private final Map<EntityRef, DirectoryObject> groups = new HashMap<>();
    private final Map<EntityRef, DirectoryObject> accounts = new HashMap<>();
    /** By midPoint and identifier in the directory. */
    private final Map<List<String>, List<DirectoryObject>> byDirectoryId = new HashMap<>();
    /** Everybody who has, or had, an account of midPoint's. */
    private final Map<EntityRef, List<Person>> holders = new HashMap<>();
    /** The accounts that are, or may be, a member of an entrusted group, by midPoint. */
    private final Map<String, Set<EntityRef>> members = new HashMap<>();
    /** What shows an account or a person: the same for every group, and with many groups most of the memory otherwise. */
    private final Map<EntityRef, Evidence> shown = new HashMap<>();

    EntrustedGroups(GovernanceRules rules) {
        this.rules = rules;
        MidpointFacts facts = rules.facts.midpoints();
        facts.roles().forEach(r -> roles.put(r.ref(), r));
        facts.groups().forEach(g -> groups.put(g.ref(), g));
        for (DirectoryObject a : facts.accounts()) {
            accounts.put(a.ref(), a);
            a.directoryId().ifPresent(id -> byDirectoryId.computeIfAbsent(List.of(a.ref().source(), id), k -> new ArrayList<>(1)).add(a));
        }
        for (Person p : facts.people()) {
            people.put(p.ref(), p);
            p.accounts().forEach(a -> holders.computeIfAbsent(a.to(), k -> new ArrayList<>(1)).add(p));
        }
    }

    void judge() {
        SortedMap<EntityRef, Principal> principals = rules.principals();
        Map<EntityRef, Account> states = new HashMap<>();
        rules.facts.accounts().forEach(a -> states.put(a.ref(), a));
        for (EntrustedGroup e : rules.declared.entrustedGroups()) {
            judge(e, principals, states);
        }
        SortedMap<String, Set<String>> compared = new TreeMap<>();
        rules.declared.entrustedGroups().forEach(e -> compared.computeIfAbsent(e.midpoint(), k -> new TreeSet<>()).add(e.group().source()));
        compared.forEach((midpoint, directories) -> rules.facts.accounts().stream().filter(a -> directories.contains(a.ref().source()))
                .forEach(a -> state(midpoint, a)));
    }

    // --- Members ----------------------------------------------------------------------------------------

    private void judge(EntrustedGroup e, Map<EntityRef, Principal> principals, Map<EntityRef, Account> states) {
        List<Group> named = rules.facts.groups().stream().filter(g -> g.ref().source().equals(e.group().source())
                && rules.declared.fold(g.ref().source(), g.name()).equals(e.group().name()) && g.observed().current()).toList();
        if (named.size() != 1) {
            // Without it the group would look at nobody and nobody would know.
            rules.new Case(Rule.G09, e.ref(), null).notEvaluable("entrusted-group-not-current");
            return;
        }
        Group group = named.getFirst();
        Set<Reason> problems = unread(e.midpoint());
        Role role = roles.get(e.roleRef());
        if (role == null || !role.observed().current()) {
            problems.add(Reason.of("midpoint-role-not-current"));
        } else if (role.groups().stream().noneMatch(r -> r.link().current() && Optional.ofNullable(groups.get(r.to()))
                .filter(o -> o.observed().current() && o.there()).flatMap(DirectoryObject::directoryId).equals(Optional.of(group.ref().nativeId())))) {
            problems.add(Reason.of("midpoint-role-is-not-of-this-group"));
        }
        if (!problems.isEmpty()) {
            rules.new Case(Rule.G09, e.ref(), null).notEvaluable(problems);
        }
        List<Coverage> proof = rules.coverage(Map.of(e.group().source(), GovernanceRules.MEMBERSHIP, e.midpoint(), Set.copyOf(READ)));
        Evidence about = Evidence.of("group", group.ref(), group.observed(), Map.of());
        Set<EntityRef> unseen = rules.unseen(group, principals);
        unseen.forEach(m -> rules.new Case(Rule.G09, m, e.ref()).notEvaluable("member-not-observed"));
        for (Principal p : principals.values()) {
            if (p.ref().source().equals(group.ref().source()) && !unseen.contains(p.ref())) {
                member(e, group, about, role, problems, p, Optional.ofNullable(states.get(p.ref())), proof);
            }
        }
        for (Person p : rules.facts.midpoints().people()) {
            // Everybody who has the role or had it, or a finding would stay open after midPoint took the role away.
            if (p.ref().source().equals(e.midpoint()) && p.roles().stream().anyMatch(r -> r.to().equals(e.roleRef()))) {
                withoutAccount(e, group, about, role, problems, p, principals, unseen, proof);
            }
        }
    }

    private void member(EntrustedGroup e, Group group, Evidence about, Role role, Set<Reason> problems, Principal p, Optional<Account> state,
            List<Coverage> proof) {
        Case s = rules.new Case(Rule.G09, p.ref(), e.ref());
        if (!rules.present(s, p.ref(), p.observed())) {
            return;
        }
        Set<Reason> why = new TreeSet<>(problems);
        if (rules.memberships.isEmpty()) {
            why.add(Reason.of("no-membership-evaluator"));
            s.notEvaluable(why);
            return;
        }
        AccessResult answer = rules.membership(p.ref(), group.ref());
        boolean member = !answer.definitive() || answer.outcome() != AccessResult.Outcome.DENIED;
        if (member) {
            members.computeIfAbsent(e.midpoint(), k -> new HashSet<>()).add(p.ref());
        }
        if (!answer.definitive()) {
            why.addAll(answer.reasons());
            why.add(Reason.of("membership-not-established"));
        }
        if (!why.isEmpty()) {
            s.notEvaluable(why);
            return;
        }
        List<Evidence> evidence = new ArrayList<>(List.of(
                shown.computeIfAbsent(p.ref(), k -> Evidence.of("member", k, p.observed(), Map.of())), about));
        Holder h = holder(e.midpoint(), p.ref(), Moment.of(p.observed(), group.observed()));
        why.addAll(h.doubts());
        why.addAll(late(role, Moment.of(p.observed(), group.observed())));
        Optional<Reference> has = h.person().flatMap(x -> role(x, e.roleRef()));
        if (has.isPresent() && !has.get().link().current()) {
            why.add(Reason.of("midpoint-membership-not-current"));
        }
        if (!why.isEmpty()) {
            s.notEvaluable(why);
            return;
        }
        h.person().ifPresent(x -> evidence.add(person(x)));
        if (has.isPresent()) {
            if (!member) {
                missing(s, e, group, h.person().get(), Optional.of(p.ref()), Optional.of(answer), evidence, proof);
                return;
            }
            Set<Origin> origins = new HashSet<>();
            for (Given g : h.person().get().given()) {
                if (g.role().equals(e.roleRef()) && g.link().standing() != Standing.NOT_OBSERVED) {
                    Origin origin = g.current() ? g.origin() : Origin.UNKNOWN;
                    origins.add(origin);
                    evidence.add(Evidence.of("assignment", g.assignment(), g.observed(), Map.of("origin", code(origin))));
                }
            }
            if (origins.contains(Origin.GIVEN) || origins.contains(Origin.BY_RULE)) {
                s.compliant("given-by-midpoint", evidence, proof);
            } else if (origins.equals(Set.of(Origin.FROM_DIRECTORY))) {
                violation(s, EntrustedProblem.COPIED_FROM_DIRECTORY, e, group, h.person(), Optional.of(p.ref()), Optional.of(answer), evidence,
                        h.notes(), proof);
            } else {
                s.notEvaluable("midpoint-origin-not-known");
            }
        } else if (!member) {
            s.compliant("neither-given-nor-member", evidence, proof);
        } else if (state.isPresent() && state.get().enabled().isEmpty()) {
            s.notEvaluable("account-state-not-observed");
        } else if (state.isPresent() && !state.get().enabled().get()) {
            s.compliant("account-disabled", evidence, proof);
        } else if (rules.violated(Rule.G04, p.ref(), group.ref())) {
            // The same fact: that finding says it, and waits for the same change.
            s.notApplicable("judged-by-g04");
        } else {
            violation(s, EntrustedProblem.NOT_GIVEN_BY_MIDPOINT, e, group, h.person(), Optional.of(p.ref()), Optional.of(answer), evidence,
                    h.notes(), proof);
        }
    }

    /** Somebody has the role: whether they have an account in the directory at all. If they have, it was judged there. */
    private void withoutAccount(EntrustedGroup e, Group group, Evidence about, Role role, Set<Reason> problems, Person p,
            Map<EntityRef, Principal> principals, Set<EntityRef> unseen, List<Coverage> proof) {
        Case s = rules.new Case(Rule.G09, p.ref(), e.ref());
        if (!rules.present(s, p.ref(), p.observed())) {
            return;
        }
        Set<Reason> why = new TreeSet<>(problems);
        why.addAll(late(p, Moment.of(group.observed())));
        if (problems.isEmpty()) {
            why.addAll(late(role, Moment.of(group.observed())));
        }
        Optional<Reference> has = role(p, e.roleRef());
        if (has.isPresent() && !has.get().link().current()) {
            why.add(Reason.of("midpoint-membership-not-current"));
        }
        boolean judged = false;
        for (Reference a : p.accounts()) {
            if (a.link().standing() == Standing.NOT_OBSERVED) {
                continue;
            }
            DirectoryObject account = accounts.get(a.to());
            if (!a.link().current() || account == null || !account.observed().current()) {
                why.add(Reason.of("midpoint-account-not-current"));
            } else if (account.there()) {
                if (account.directoryId().isEmpty()) {
                    why.add(Reason.of("midpoint-account-without-identifier"));
                    continue;
                }
                EntityRef there = new EntityRef(group.ref().source(), Declarations.USER, account.directoryId().get());
                Principal seen = principals.get(there);
                if (seen == null || unseen.contains(there)) {
                    // It may be where nobody read.
                    why.add(Reason.of("directory-account-not-observed"));
                } else if (!rules.absent(there, seen.observed())) {
                    judged = true;
                }
            } else if (account.directoryId().map(id -> principals.get(new EntityRef(group.ref().source(), Declarations.USER, id)))
                    .filter(seen -> !rules.absent(seen.ref(), seen.observed())).isPresent()) {
                // midPoint takes it for deleted, and it is in the directory: nobody can say that it is missing from the group.
                why.add(Reason.of("midpoint-account-not-there"));
            }
        }
        if (!rules.clean(group.ref().source(), Declarations.USER)) {
            why.add(Reason.of("accounts-not-completely-read"));
        }
        if (!why.isEmpty()) {
            s.notEvaluable(why);
        } else if (judged) {
            s.compliant("judged-by-account", List.of(person(p)), proof);
        } else if (has.isEmpty()) {
            s.compliant("role-not-given", List.of(person(p)), proof);
        } else {
            missing(s, e, group, p, Optional.empty(), Optional.empty(),
                    List.of(person(p), about), proof);
        }
    }

    private void missing(Case s, EntrustedGroup e, Group group, Person p, Optional<EntityRef> account, Optional<AccessResult> answer,
            List<Evidence> evidence, List<Coverage> proof) {
        if (p.enabled().isEmpty()) {
            s.notEvaluable("midpoint-person-state-not-observed");
        } else if (!p.enabled().get()) {
            s.compliant("person-not-active", evidence, proof);
        } else {
            violation(s, EntrustedProblem.GIVEN_BUT_MISSING, e, group, Optional.of(p), account, answer, evidence, Set.of(), proof);
        }
    }

    private void violation(Case s, EntrustedProblem problem, EntrustedGroup e, Group group, Optional<Person> person, Optional<EntityRef> account,
            Optional<AccessResult> answer, List<Evidence> evidence, Set<Reason> notes, List<Coverage> proof) {
        s.violation(problem == EntrustedProblem.GIVEN_BUT_MISSING ? Severity.MEDIUM : Severity.HIGH,
                new Finding.EntrustedMembership(problem, group.ref(), e.roleRef(), account, person.map(Person::ref), answer),
                List.of(problem, group.ref().nativeId(), e.roleRef().nativeId(), person.map(p -> p.ref().nativeId()).orElse("")), evidence, notes, proof);
    }

    // --- The state of an account ------------------------------------------------------------------------

    private void state(String midpoint, Account a) {
        Case s = rules.new Case(Rule.G09, a.ref(), Declarations.midpoint(midpoint));
        if (!rules.present(s, a.ref(), a.observed())) {
            return;
        }
        Set<Reason> why = unread(midpoint);
        Holder h = holder(midpoint, a.ref(), Moment.of(a.observed()));
        why.addAll(h.doubts());
        List<Evidence> evidence = new ArrayList<>(List.of(Evidence.of("account", a.ref(), a.observed(),
                a.enabled().map(on -> Map.of("enabled", on.toString())).orElse(Map.of()))));
        List<Coverage> proof = rules.coverage(Map.of(a.ref().source(), Set.of(Declarations.USER), midpoint, Set.copyOf(READ)));
        if (!why.isEmpty()) {
            s.notEvaluable(why);
        } else if (h.person().isEmpty()) {
            s.compliant("not-an-account-of-midpoint", evidence, proof);
        } else if (!members.getOrDefault(midpoint, Set.of()).contains(a.ref()) && rules.declared.entrustedGroups().stream()
                .noneMatch(e -> e.midpoint().equals(midpoint) && e.group().source().equals(a.ref().source()) && role(h.person().get(), e.roleRef()).isPresent())) {
            s.compliant("no-entrusted-group", evidence, proof);
        } else if (a.enabled().isEmpty()) {
            s.notEvaluable("account-state-not-observed");
        } else if (h.account().get().enabled().isEmpty()) {
            s.notEvaluable("midpoint-account-state-not-observed");
        } else {
            boolean decided = h.account().get().enabled().get();
            evidence.add(person(h.person().get()));
            evidence.add(Evidence.of("midpoint-account", h.account().get().ref(), h.account().get().observed(), Map.of("enabled", Boolean.toString(decided))));
            if (a.enabled().get() == decided) {
                s.compliant("state-as-in-midpoint", evidence, proof);
            } else if (rules.violated(Rule.G01, a.ref(), null)) {
                s.notApplicable("judged-by-g01");
            } else {
                EntrustedProblem problem = decided ? EntrustedProblem.DISABLED_AGAINST_MIDPOINT : EntrustedProblem.ENABLED_AGAINST_MIDPOINT;
                s.violation(decided ? Severity.MEDIUM : Severity.HIGH,
                        new Finding.EntrustedAccount(problem, h.account().get().ref(), h.person().get().ref()),
                        List.of(problem, h.account().get().ref().nativeId(), h.person().get().ref().nativeId()), evidence, Set.of(), proof);
            }
        }
    }

    // --- What midPoint says, and whether it can be used ---------------------------------------------------

    /** Whose midPoint says that an account of the directory is: one person, nobody, or it is in doubt. */
    private Holder holder(String midpoint, EntityRef account, Moment read) {
        Set<Reason> doubts = new TreeSet<>();
        Set<Reason> notes = new TreeSet<>();
        List<DirectoryObject> known = !account.type().equals(Declarations.USER) ? List.of()
                : byDirectoryId.getOrDefault(List.of(midpoint, account.nativeId()), List.of());
        Map<EntityRef, Person> now = new TreeMap<>(Facts.REF);
        Optional<DirectoryObject> live = Optional.empty();
        for (DirectoryObject o : known) {
            boolean gone = o.observed().standing() == Standing.NOT_OBSERVED;
            if (gone) {
                former(o.observed(), read, doubts, notes);
            } else if (!o.observed().current()) {
                doubts.add(Reason.of("midpoint-account-not-current"));
            } else if (!o.there()) {
                // midPoint takes it for deleted, and it is in the directory.
                doubts.add(Reason.of("midpoint-account-not-there"));
            } else {
                live = Optional.of(o);
            }
            for (Person p : holders.getOrDefault(o.ref(), List.of())) {
                Observed link = p.accounts().stream().filter(a -> a.to().equals(o.ref())).findFirst().orElseThrow().link();
                if (p.observed().standing() == Standing.NOT_OBSERVED) {
                    former(p.observed(), read, doubts, notes);
                } else {
                    // Also of who had it: midPoint may have taken it away after the directory was read.
                    doubts.addAll(late(p, read));
                    if (link.current() && !gone) {
                        now.put(p.ref(), p);
                    } else if (link.standing() != Standing.NOT_OBSERVED) {
                        doubts.add(Reason.of("midpoint-account-not-current"));
                    }
                }
            }
        }
        if (now.size() > 1) {
            doubts.add(Reason.of("midpoint-account-of-several-people"));
        }
        return new Holder(now.values().stream().findFirst(), live, doubts, notes);
    }

    /** Something that midPoint no longer has. When it went is not known: only that it was still there at {@code seen}. */
    private static void former(Observed seen, Moment read, Set<Reason> doubts, Set<Reason> notes) {
        if (seen.since().isBefore(read.first())) {
            notes.add(Reason.of("no-longer-in-midpoint"));
        } else {
            doubts.add(Reason.of("midpoint-changed-since-directory-was-read"));
        }
    }

    private Set<Reason> late(Person p, Moment read) {
        Set<Reason> out = late(p.observed(), p.changedAt(), read);
        for (Reference r : p.roles()) {
            // A role inside another was perhaps added or taken away there, and the person was only computed again.
            Role role = roles.get(r.to());
            if (r.link().standing() != Standing.NOT_OBSERVED && role != null) {
                out.addAll(late(role, read));
            }
        }
        return out;
    }

    private static Set<Reason> late(Role role, Moment read) {
        return late(role.observed(), role.changedAt(), read);
    }

    private static Set<Reason> late(Observed o, Optional<Instant> changedAt, Moment read) {
        Set<Reason> out = new TreeSet<>();
        if (!o.current()) {
            out.addAll(o.reasons());
            out.add(Reason.of("midpoint-observation-not-current"));
        } else if (!o.since().isAfter(read.last())) {
            out.add(Reason.of("midpoint-read-before-directory"));
        } else if (changedAt.isEmpty()) {
            out.add(Reason.of("midpoint-change-time-not-observed"));
        } else if (!changedAt.get().isBefore(read.first().minus(MARGIN))) {
            out.add(new Reason("midpoint-changed-since-directory-was-read", changedAt.get() + " " + read.first()));
        }
        return out;
    }

    /** Why nothing can be concluded from this midPoint: a person or a role that was not read would look like one that is not there. */
    private Set<Reason> unread(String midpoint) {
        Set<Reason> out = new TreeSet<>();
        if (!READ.stream().allMatch(type -> rules.clean(midpoint, type))) {
            out.add(Reason.of("midpoint-not-completely-read"));
        }
        return out;
    }

    /** The link to a role that the person has, or may have. */
    private static Optional<Reference> role(Person p, EntityRef role) {
        return p.roles().stream().filter(r -> r.to().equals(role) && r.link().standing() != Standing.NOT_OBSERVED).findFirst();
    }

    private Evidence person(Person p) {
        return shown.computeIfAbsent(p.ref(), k -> {
            Map<String, String> values = new TreeMap<>();
            p.enabled().ifPresent(on -> values.put("enabled", on.toString()));
            p.changedAt().ifPresent(at -> values.put("changed_at", at.toString()));
            return Evidence.of("midpoint-person", k, p.observed(), values);
        });
    }

    private static String code(Origin origin) {
        return origin.name().toLowerCase(java.util.Locale.ROOT).replace('_', '-');
    }

    /** The objects that a finding may be about besides the account or the person: none of them is left when it is withdrawn. */
    static boolean withdrawn(Collection<EntrustedGroup> declared, GovernanceRules.OpenFinding f) {
        return declared.stream().noneMatch(e -> FindingKey.of(Rule.G09, f.object(), e.ref()).equals(f.key())
                || FindingKey.of(Rule.G09, f.object(), Declarations.midpoint(e.midpoint())).equals(f.key()));
    }
}
