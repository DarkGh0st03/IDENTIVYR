package io.identivyr.governance;

import io.identivyr.access.EntityRef;
import io.identivyr.access.Reason;
import io.identivyr.governance.Facts.Account;
import io.identivyr.governance.Facts.Coverage;
import io.identivyr.governance.Facts.Lead;
import io.identivyr.governance.Facts.Link;
import io.identivyr.governance.Facts.NonHuman;
import io.identivyr.governance.Facts.Person;
import io.identivyr.governance.Finding.AccountProblem;
import io.identivyr.governance.Finding.Evidence;
import io.identivyr.governance.GovernanceRules.Case;
import io.identivyr.governance.Observed.Standing;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.TreeSet;

/**
 * G06 (ADR-051 point 17): an enabled directory account that leads to no person of the HR data, and that no declaration
 * explains. It asks whether somebody answers for the account, not who holds it: an association that is only a candidate
 * leads to a person too, and the answer never names one.
 *
 * <p>"Nobody" is an absence. It needs a complete reading of the HR data and of the accounts, and a directory whose numbers
 * lead to people at all: otherwise a wrong correlation rule would accuse everybody.
 */
final class AccountsWithoutPerson {

    private final GovernanceRules rules;
    private final Map<EntityRef, NonHuman> nonHumans = new HashMap<>();

    AccountsWithoutPerson(GovernanceRules rules) {
        this.rules = rules;
        rules.facts.nonHumans().forEach(n -> nonHumans.put(n.ref(), n));
    }

    void judge() {
        for (String directory : rules.declared.directoriesOfPeople()) {
            List<Account> accounts = rules.facts.accounts().stream().filter(a -> a.ref().source().equals(directory)).toList();
            boolean leads = accounts.stream().filter(a -> a.observed().current())
                    .anyMatch(a -> a.association().lead().persons().stream().anyMatch(this::current));
            accounts.forEach(a -> judge(a, leads));
        }
    }

    private boolean current(EntityRef person) {
        Person p = rules.people.get(person);
        return p != null && p.observed().current();
    }

    private void judge(Account a, boolean directoryLeadsToPeople) {
        Case s = rules.new Case(Rule.G06, a.ref(), null);
        if (!rules.present(s, a.ref(), a.observed())) {
            return;
        }
        if (a.enabled().isEmpty()) {
            s.notEvaluable("account-state-not-observed");
            return;
        }
        Evidence own = Evidence.of("account", a.ref(), a.observed(), Map.of("enabled", a.enabled().get().toString()));
        if (!a.enabled().get()) {
            s.compliant("account-disabled", List.of(own));
        } else if (rules.declared.withoutPerson(a.ref(), a.name())) {
            s.compliant("declared-without-person", List.of(own));
        } else if (rules.declared.owner(a.ref(), "", a.name()) != null) {
            declaredNonHuman(s, a, own);
        } else {
            undeclared(s, a, own, directoryLeadsToPeople);
        }
    }

    /**
     * Who answers for it is a question of G02, which looks only at accounts with an indicator of service use. The others would
     * be looked at by no rule. The choice depends on the account and not on whether G02 is enabled: its own control says that.
     */
    private void declaredNonHuman(Case s, Account a, Evidence own) {
        NonHuman n = nonHumans.get(a.ref());
        if (n != null) {
            if (!n.observed().current()) {
                s.notEvaluable("service-use-not-observed");
            } else {
                s.compliant("declared-non-human", List.of(own));
            }
            return;
        }
        EntityRef owner = rules.declared.owner(a.ref(), "", a.name());
        Person p = rules.people.get(owner);
        if (p == null || !p.observed().current()) {
            s.notEvaluable("owner-not-current");
            return;
        }
        List<Evidence> evidence = List.of(own, GovernanceRules.employment("owner", p));
        switch (p.employment()) {
            case ACTIVE, LEAVE -> s.compliant("owner-employed", evidence);
            case UNRECOGNIZED -> s.notEvaluable("employment-status-not-recognized");
            case TERMINATED -> violation(s, AccountProblem.OWNER_TERMINATED, Optional.of(owner), evidence);
        }
    }

    private void undeclared(Case s, Account a, Evidence own, boolean directoryLeadsToPeople) {
        Lead lead = a.association().lead();
        AccountProblem problem;
        if (a.association().link() == Link.NO_IDENTIFIER) {
            problem = AccountProblem.NO_IDENTIFIER;
        } else if (lead.persons().size() + (lead.unknownNumber() ? 1 : 0) != 1) {
            // No rule reads its number, the sources contradict each other, or it states two numbers.
            unsettled(s, a, "association-not-settled");
            return;
        } else if (lead.unknownNumber()) {
            problem = AccountProblem.UNKNOWN_PERSON;
        } else {
            Person p = rules.people.get(lead.persons().first());
            if (p != null && p.observed().current()) {
                s.compliant(a.association().link() == Link.DEFINITIVE ? "held-by-a-person" : "leads-to-a-person-unconfirmed", List.of(own));
                return;
            }
            if (p == null || p.observed().standing() != Standing.NOT_OBSERVED) {
                unsettled(s, a, "person-not-current");
                return;
            }
            problem = AccountProblem.PERSON_NO_LONGER_IN_HR;
        }
        Set<Reason> why = new TreeSet<>();
        if (!rules.clean(rules.declared.people(), Declarations.PERSON)) {
            why.add(Reason.of("people-not-completely-read"));
        }
        if (!rules.clean(a.ref().source(), a.observed().partition(), Declarations.USER)) {
            why.add(Reason.of("accounts-not-completely-read"));
        }
        if (!directoryLeadsToPeople) {
            why.add(Reason.of("no-account-leads-to-a-person"));
        }
        if (!why.isEmpty()) {
            s.notEvaluable(why);
            return;
        }
        violation(s, problem, Optional.empty(), List.of(own));
    }

    private static void unsettled(Case s, Account a, String code) {
        Set<Reason> why = new TreeSet<>(a.association().reasons());
        why.add(Reason.of(code));
        s.notEvaluable(why);
    }

    private void violation(Case s, AccountProblem problem, Optional<EntityRef> owner, List<Evidence> evidence) {
        List<Object> condition = new ArrayList<>(List.of(problem));
        owner.ifPresent(o -> condition.add(o.nativeId()));
        List<Coverage> proof = rules.coverage(Map.of(s.object().source(), Set.of(Declarations.USER),
                rules.declared.people(), Set.of(Declarations.PERSON)));
        s.violation(Severity.MEDIUM, new Finding.AccountWithoutPerson(problem, owner), condition, evidence, Set.of(), proof);
    }
}
