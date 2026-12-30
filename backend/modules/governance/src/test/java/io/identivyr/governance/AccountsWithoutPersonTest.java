package io.identivyr.governance;

import static io.identivyr.governance.World.E1;
import static io.identivyr.governance.World.E2;
import static io.identivyr.governance.World.E3;
import static io.identivyr.governance.World.account;
import static io.identivyr.governance.World.assessment;
import static io.identivyr.governance.World.codes;
import static io.identivyr.governance.World.current;
import static io.identivyr.governance.World.definitive;
import static io.identivyr.governance.World.employee;
import static io.identivyr.governance.World.findings;
import static io.identivyr.governance.World.observed;
import static io.identivyr.governance.World.unsettled;
import static io.identivyr.governance.World.user;
import static io.identivyr.governance.World.without;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatIllegalArgumentException;

import io.identivyr.access.EntityRef;
import io.identivyr.access.Reason;
import io.identivyr.governance.Assessment.Outcome;
import io.identivyr.governance.Comparison.Change;
import io.identivyr.governance.Facts.Account;
import io.identivyr.governance.Facts.Association;
import io.identivyr.governance.Facts.Coverage;
import io.identivyr.governance.Facts.Employment;
import io.identivyr.governance.Facts.Lead;
import io.identivyr.governance.Facts.Link;
import io.identivyr.governance.Facts.NonHuman;
import io.identivyr.governance.Facts.Person;
import io.identivyr.governance.Finding.AccountProblem;
import io.identivyr.governance.Finding.AccountWithoutPerson;
import io.identivyr.governance.Finding.Evidence;
import io.identivyr.governance.Observed.Age;
import io.identivyr.governance.Observed.Standing;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import org.junit.jupiter.api.Test;

/** G06: an enabled account that leads to no person (ADR-051 point 17). */
class AccountsWithoutPersonTest {

    private static final String OU = "subtree:ou=x";
    private static final String GUID = "00000000-0000-0000-0000-00000000000a";
    private static final Association NO_NUMBER = without(Link.NO_IDENTIFIER, "no-identifier");
    private static final Association UNKNOWN = unsettled(true);
    /** The number of somebody whom HR had: see {@link #world}. */
    private static final EntityRef GONE = employee("E8");
    private static final Association LEFT_HR = unsettled(false, GONE);

    /** The account {@code u}, next to one that leads to E1. */
    private static World world(Account u) {
        World w = new World();
        w.peopleOf("ad");
        w.people.add(new Person(GONE, Employment.ACTIVE, observed("source", Standing.NOT_OBSERVED, Age.UNDETERMINED)));
        w.accounts.add(account("known", true, unsettled(false, E1)));
        w.accounts.add(u);
        return w;
    }

    private static World world(Association link) {
        return world(account("u", true, link));
    }

    private static void assertOutcome(World w, Outcome outcome, String... reasons) {
        Evaluation e = w.evaluate();
        Assessment a = assessment(e, Rule.G06, user("u"));
        assertThat(a.outcome()).isEqualTo(outcome);
        assertThat(a.reasons()).extracting(Reason::code).contains(reasons);
        assertThat(findings(e, Rule.G06).stream().filter(f -> f.object().equals(user("u")))).hasSize(outcome == Outcome.VIOLATION ? 1 : 0);
        if (outcome == Outcome.NOT_EVALUABLE) {
            assertThat(assessment(e, Rule.G05, GovernanceRules.control(Rule.G06, "ad")).outcome()).isEqualTo(Outcome.VIOLATION);
        }
    }

    private static Finding finding(World w) {
        return findings(w.evaluate(), Rule.G06).stream().filter(f -> f.object().equals(user("u"))).findFirst().orElseThrow();
    }

    @Test
    void anAccountThatLeadsToNobodyIsAFinding() {
        for (Map.Entry<AccountProblem, Association> c : Map.of(AccountProblem.NO_IDENTIFIER, NO_NUMBER, AccountProblem.UNKNOWN_PERSON, UNKNOWN,
                AccountProblem.PERSON_NO_LONGER_IN_HR, LEFT_HR).entrySet()) {
            World w = world(c.getValue());
            Finding f = finding(w);
            assertThat(f.detail()).isEqualTo(new AccountWithoutPerson(c.getKey(), Optional.empty()));
            assertThat(f.severity()).isEqualTo(Severity.MEDIUM);
            assertThat(f.key()).isEqualTo(FindingKey.of(Rule.G06, user("u"), null));
            assertThat(f.evidence()).containsExactly(Evidence.of("account", user("u"), current(OU), Map.of("enabled", "true")));
            assertThat(f.coverage()).extracting(x -> x.source() + "/" + x.type()).containsExactly("ad/ad.user", "hr/hr.employee");
            assertThat(f.qualifications()).isEmpty();
            // Nobody is named, not even the person whom HR no longer has.
            assertThat(f.toString()).doesNotContain("E8").doesNotContain("hr.employee, nativeId");
            assertThat(assessment(w.evaluate(), Rule.G05, GovernanceRules.control(Rule.G06, "ad")).outcome()).isEqualTo(Outcome.COMPLIANT);
        }
        assertThat(List.of(finding(world(NO_NUMBER)).condition(), finding(world(UNKNOWN)).condition(), finding(world(LEFT_HR)).condition()))
                .doesNotHaveDuplicates();
    }

    @Test
    void anAccountThatLeadsToAPersonIsCompliantAlsoIfTheAssociationIsNotConfirmed() {
        assertOutcome(world(definitive(E1)), Outcome.COMPLIANT, "held-by-a-person");
        for (EntityRef p : List.of(E1, E2, E3)) {
            World w = world(unsettled(false, p));
            assertOutcome(w, Outcome.COMPLIANT, "leads-to-a-person-unconfirmed");
            Assessment a = assessment(w.evaluate(), Rule.G06, user("u"));
            assertThat(a.reasons()).hasSize(1);
            assertThat(a.evidence()).as("the person is not named").extracting(Evidence::object).containsExactly(user("u"));
        }
        // Whoever left is a matter of G01.
        World left = world(definitive(E2));
        assertOutcome(left, Outcome.COMPLIANT, "held-by-a-person");
        assertThat(assessment(left.evaluate(), Rule.G01, user("u")).outcome()).isEqualTo(Outcome.VIOLATION);
    }

    @Test
    void aDoubtIsNotAnOrphan() {
        assertOutcome(world(unsettled(false, E1, E2)), Outcome.NOT_EVALUABLE, "association-not-settled", "candidate-rule");
        assertOutcome(world(unsettled(false, E1, GONE)), Outcome.NOT_EVALUABLE, "association-not-settled");
        assertOutcome(world(unsettled(true, E1)), Outcome.NOT_EVALUABLE, "association-not-settled");
        assertOutcome(world(unsettled(false)), Outcome.NOT_EVALUABLE, "association-not-settled");
        assertOutcome(world(without(Link.UNSETTLED, "no-rule-enabled")), Outcome.NOT_EVALUABLE, "association-not-settled", "no-rule-enabled");
        assertOutcome(world(new Account(user("u"), "u", Optional.empty(), NO_NUMBER, current(OU))), Outcome.NOT_EVALUABLE, "account-state-not-observed");
        // A person whose record is old, or is in doubt, has not left HR.
        for (Standing s : List.of(Standing.QUALIFIED, Standing.UNKNOWN, Standing.OUT_OF_SCOPE)) {
            World w = world(LEFT_HR);
            w.people.replaceAll(p -> p.ref().equals(GONE) ? new Person(GONE, p.employment(), observed("source", s, Age.STALE, "x")) : p);
            assertOutcome(w, Outcome.NOT_EVALUABLE, "person-not-current");
        }
        World unread = world(LEFT_HR);
        unread.people.removeIf(p -> p.ref().equals(GONE));
        assertOutcome(unread, Outcome.NOT_EVALUABLE, "person-not-current");
    }

    @Test
    void nobodyIsAnAbsenceAndNeedsCompleteReadings() {
        for (Association link : List.of(NO_NUMBER, UNKNOWN, LEFT_HR)) {
            for (boolean blocking : List.of(true, false)) {
                World hr = world(link);
                hr.spoil("hr", "hr.employee", blocking, "coverage-old");
                assertOutcome(hr, Outcome.NOT_EVALUABLE, "people-not-completely-read");
                assertThat(assessment(hr.evaluate(), Rule.G05, GovernanceRules.control(Rule.G06, "hr")).outcome()).isEqualTo(Outcome.VIOLATION);
                World ad = world(link);
                ad.spoil("ad", "ad.user", blocking, "unreadable");
                assertOutcome(ad, Outcome.NOT_EVALUABLE, "accounts-not-completely-read");
            }
            World none = world(link);
            none.coverage.removeIf(c -> c.source().equals("hr"));
            assertOutcome(none, Outcome.NOT_EVALUABLE, "people-not-completely-read");
            // One partition of the HR data that was not read is enough; one of the directory matters only to its own accounts.
            World half = world(link);
            half.coverage.add(new Coverage("hr", "other", "hr.employee", null, codes("coverage-failed"), Set.of()));
            assertOutcome(half, Outcome.NOT_EVALUABLE, "people-not-completely-read");
            World elsewhere = world(link);
            elsewhere.coverage.add(new Coverage("ad", "subtree:ou=y", "ad.user", null, codes("coverage-failed"), Set.of()));
            assertOutcome(elsewhere, Outcome.VIOLATION);
            World here = world(link);
            here.spoil("ad", "ad.user", true, "coverage-failed");
            here.clean("ad", "subtree:ou=y", "ad.user");
            assertOutcome(here, Outcome.NOT_EVALUABLE, "accounts-not-completely-read");
        }
        // To lead to somebody is seen, whatever else was not read.
        World w = world(unsettled(false, E1));
        w.spoil("hr", "hr.employee", true, "coverage-partial");
        w.spoil("ad", "ad.user", true, "coverage-partial");
        assertThat(assessment(w.evaluate(), Rule.G06, user("u")).outcome()).isEqualTo(Outcome.COMPLIANT);
    }

    /** With a rule on the wrong attribute every number is unknown: no reason to accuse a whole directory. */
    @Test
    void aDirectoryWhoseNumbersLeadToNobodyIsNotAccused() {
        World w = world(UNKNOWN);
        w.accounts.removeFirst();
        assertOutcome(w, Outcome.NOT_EVALUABLE, "no-account-leads-to-a-person");
        w.accounts.add(account("gone", true, LEFT_HR));
        assertOutcome(w, Outcome.NOT_EVALUABLE, "no-account-leads-to-a-person");
        w.accounts.add(new Account(user("old"), "old", Optional.of(true), definitive(E1), observed(OU, Standing.UNKNOWN, Age.STALE, "x")));
        assertOutcome(w, Outcome.NOT_EVALUABLE, "no-account-leads-to-a-person");
        // An account of another directory proves nothing about this one.
        w.list("directories").add("ad2");
        w.clean("ad2", OU, "ad.user", "ad.computer");
        w.accounts.add(new Account(new EntityRef("ad2", "ad.user", "k"), "k", Optional.of(true), definitive(E1), current(OU)));
        assertOutcome(w, Outcome.NOT_EVALUABLE, "no-account-leads-to-a-person");
        w.accounts.add(account("off", false, unsettled(false, E3)));
        assertOutcome(w, Outcome.VIOLATION);
    }

    @Test
    void whatTheDeclarationsExplainIsCompliant() {
        assertOutcome(world(account("u", false, NO_NUMBER)), Outcome.COMPLIANT, "account-disabled");
        World allowed = world(NO_NUMBER);
        allowed.allow("LOGIN-U", null);
        assertOutcome(allowed, Outcome.COMPLIANT, "declared-without-person");
        World other = world(NO_NUMBER);
        other.allow("login-x", null);
        assertOutcome(other, Outcome.VIOLATION);
        // With an identifier the name decides nothing.
        World identified = world(new Account(user(GUID), "renamed", Optional.of(true), NO_NUMBER, current(OU)));
        identified.allow("login-u", GUID);
        assertThat(assessment(identified.evaluate(), Rule.G06, user(GUID)).outcome()).isEqualTo(Outcome.COMPLIANT);
        World taken = world(NO_NUMBER);
        taken.allow("login-u", GUID);
        assertOutcome(taken, Outcome.VIOLATION);
    }

    // --- Declared non-human: exactly one of G02 and G06 asks for the owner ----------------------------------------------

    private static World service(String owner, Boolean serviceUse) {
        World w = world(NO_NUMBER);
        if (owner != null) {
            w.owner(user("u"), "", "login-u", owner);
        }
        if (!Boolean.FALSE.equals(serviceUse)) {
            w.nonHumans.add(new NonHuman(user("u"), "", "Login-u", true, serviceUse == null
                    ? World.as(current(OU), Standing.QUALIFIED, "fact-not-observed") : current(OU)));
        }
        return w;
    }

    @Test
    void anOwnerWhoLeftIsFoundByExactlyOneRule() {
        for (Boolean serviceUse : new Boolean[] {true, false, null}) {
            for (String owner : new String[] {"E1", "E2", "E3", "E9", null}) {
                Evaluation e = service(owner, serviceUse).evaluate();
                long wrong = e.findings().stream().filter(f -> f.object().equals(user("u"))).count();
                long unknown = e.assessments().stream().filter(a -> a.object().equals(user("u")) && a.rule() != Rule.G01
                        && a.outcome() == Outcome.NOT_EVALUABLE).count();
                String what = serviceUse + " " + owner;
                if (owner == null) {
                    // It says two things, and one declaration answers both.
                    assertThat(wrong).as(what).isEqualTo(Boolean.TRUE.equals(serviceUse) ? 2 : 1);
                } else if (serviceUse == null) {
                    assertThat(wrong).as(what).isZero();
                    assertThat(unknown).as(what).isEqualTo(2);
                } else {
                    assertThat(wrong).as(what).isEqualTo(owner.equals("E2") ? 1 : 0);
                    assertThat(unknown).as(what).isEqualTo(owner.equals("E9") ? 1 : 0);
                }
            }
        }
    }

    @Test
    void theOwnerOfAnAccountThatG02DoesNotLookAt() {
        World left = service("E2", false);
        Finding f = finding(left);
        assertThat(f.detail()).isEqualTo(new AccountWithoutPerson(AccountProblem.OWNER_TERMINATED, Optional.of(E2)));
        assertThat(f.evidence()).extracting(Evidence::role).containsExactly("account", "owner");
        assertThat(f.condition()).isNotEqualTo(finding(service(null, false)).condition());
        World other = service("E9", false);
        other.people.add(new Person(employee("E9"), Employment.TERMINATED, current("source")));
        assertThat(finding(other).condition()).as("another owner is another condition").isNotEqualTo(f.condition());
        assertOutcome(service("E1", false), Outcome.COMPLIANT, "owner-employed");
        assertOutcome(service("E3", false), Outcome.COMPLIANT, "owner-employed");
        assertOutcome(service("E9", false), Outcome.NOT_EVALUABLE, "owner-not-current");
        assertOutcome(service("E2", true), Outcome.COMPLIANT, "declared-non-human");
        assertOutcome(service("E1", null), Outcome.NOT_EVALUABLE, "service-use-not-observed");
        World strange = service("E1", false);
        strange.people.replaceAll(p -> new Person(p.ref(), Employment.UNRECOGNIZED, p.observed()));
        assertOutcome(strange, Outcome.NOT_EVALUABLE, "employment-status-not-recognized");
        World old = service("E2", false);
        old.people.replaceAll(p -> new Person(p.ref(), p.employment(), World.as(p.observed(), Standing.QUALIFIED, "old")));
        assertOutcome(old, Outcome.NOT_EVALUABLE, "owner-not-current");
        // G06 does not take the place of a disabled G02: its control says that nobody looked.
        World off = service("E2", true);
        off.rule(Rule.G02, false, null);
        assertOutcome(off, Outcome.COMPLIANT, "declared-non-human");
        assertThat(assessment(off.evaluate(), Rule.G05, GovernanceRules.control(Rule.G02, "ad")).outcome()).isEqualTo(Outcome.NOT_APPLICABLE);
    }

    /** The account gains and loses its service principal name while its owner has left: never a moment without a finding. */
    @Test
    void theFindingMovesBetweenTheTwoRules() {
        Evaluation without = service("E2", false).evaluate();
        Evaluation with = service("E2", true).evaluate();
        assertThat(findings(without, Rule.G06)).hasSize(1);
        assertThat(findings(without, Rule.G02)).isEmpty();
        assertThat(findings(with, Rule.G06)).isEmpty();
        assertThat(findings(with, Rule.G02)).hasSize(1);
        FindingKey g06 = FindingKey.of(Rule.G06, user("u"), null);
        FindingKey g02 = FindingKey.of(Rule.G02, user("u"), null);
        assertThat(change(without, with, g06)).isEqualTo(Change.CLOSED_COMPLIANT);
        assertThat(change(without, with, g02)).isEqualTo(Change.NEW);
        assertThat(change(with, without, g06)).isEqualTo(Change.NEW);
        // G02 no longer looks at it and says nothing: what it left open stays open.
        assertThat(change(with, without, g02)).isEqualTo(Change.NOT_VERIFIABLE);
    }

    // --- What becomes of a finding ------------------------------------------------------------------------------------

    private static Change change(Evaluation before, Evaluation now, FindingKey key) {
        return Comparison.compare(before.evaluatedAt(), before.findings().stream().map(Comparison.Open::of).toList(), now).stream()
                .filter(t -> t.key().equals(key)).findFirst().orElseThrow().change();
    }

    private static Change after(World now) {
        return change(world(NO_NUMBER).evaluate(), now.evaluate(), FindingKey.of(Rule.G06, user("u"), null));
    }

    @Test
    void aFindingClosesOnlyOnPositiveEvidence() {
        assertThat(after(world(NO_NUMBER))).isEqualTo(Change.UNCHANGED);
        assertThat(after(world(UNKNOWN))).isEqualTo(Change.CHANGED);
        // The number was written: closed, also where nothing confirms an association.
        assertThat(after(world(unsettled(false, E1)))).isEqualTo(Change.CLOSED_COMPLIANT);
        assertThat(after(world(definitive(E1)))).isEqualTo(Change.CLOSED_COMPLIANT);
        assertThat(after(world(account("u", false, NO_NUMBER)))).isEqualTo(Change.CLOSED_COMPLIANT);
        assertThat(after(service("E1", false))).isEqualTo(Change.CLOSED_COMPLIANT);
        assertThat(after(service("E1", true))).isEqualTo(Change.CLOSED_COMPLIANT);
        World allowed = world(NO_NUMBER);
        allowed.allow("login-u", null);
        assertThat(after(allowed)).isEqualTo(Change.CLOSED_COMPLIANT);
        assertThat(after(world(new Account(user("u"), "u", Optional.of(true), NO_NUMBER, observed(OU, Standing.NOT_OBSERVED, Age.UNDETERMINED)))))
                .isEqualTo(Change.CLOSED_ABSENT);

        World partial = world(NO_NUMBER);
        partial.spoil("hr", "hr.employee", true, "coverage-partial");
        World moved = world(new Account(user("u"), "u", Optional.of(true), NO_NUMBER, observed(OU, Standing.NOT_OBSERVED, Age.UNDETERMINED)));
        moved.spoil("ad", "ad.user", true, "coverage-partial");
        World off = world(definitive(E1));
        off.rule(Rule.G06, false, null);
        World unlisted = world(definitive(E1));
        unlisted.declarations.remove("accountsWithoutPerson");
        World empty = world(definitive(E1));
        empty.peopleOf();
        for (World w : List.of(partial, moved, off, unlisted, empty, world(unsettled(false, E1, E2)))) {
            assertThat(after(w)).isEqualTo(Change.NOT_VERIFIABLE);
        }
        // From not evaluable to an orphan and back.
        FindingKey key = FindingKey.of(Rule.G06, user("u"), null);
        assertThat(change(partial.evaluate(), world(NO_NUMBER).evaluate(), key)).isEqualTo(Change.NEW);
        assertThat(change(world(NO_NUMBER).evaluate(), partial.evaluate(), key)).isEqualTo(Change.NOT_VERIFIABLE);
    }

    @Test
    void anExceptionCoversItUntilItExpiresOrTheProblemChanges() {
        Finding f = finding(world(NO_NUMBER));
        World valid = world(NO_NUMBER);
        valid.accept(f, World.NOW.plusNanos(1).toString());
        assertThat(finding(valid).acceptance()).isPresent();
        World expired = world(NO_NUMBER);
        expired.accept(f, World.NOW.toString());
        assertThat(finding(expired).acceptance()).isEmpty();
        World changed = world(UNKNOWN);
        changed.accept(f, World.NOW.plusNanos(1).toString());
        assertThat(finding(changed).acceptance()).isEmpty();
    }

    @Test
    void aSettingOfTheRule() {
        World high = world(NO_NUMBER);
        high.rule(Rule.G06, true, Severity.HIGH);
        assertThat(finding(high).severity()).isEqualTo(Severity.HIGH);
        World off = world(NO_NUMBER);
        off.rule(Rule.G06, false, null);
        Evaluation e = off.evaluate();
        assertThat(e.assessments()).noneMatch(a -> a.rule() == Rule.G06);
        for (String source : List.of("ad", "hr")) {
            assertThat(assessment(e, Rule.G05, GovernanceRules.control(Rule.G06, source)).reasons()).containsExactly(Reason.of("rule-disabled"));
        }
    }

    @Test
    void onlyTheListedDirectoriesAreLookedAt() {
        World w = world(NO_NUMBER);
        w.list("directories").add("ad2");
        w.clean("ad2", OU, "ad.user", "ad.computer");
        w.accounts.add(new Account(new EntityRef("ad2", "ad.user", "u"), "u", Optional.of(true), NO_NUMBER, current(OU)));
        w.accounts.add(new Account(new EntityRef("ad2", "ad.user", "k"), "k", Optional.of(true), definitive(E1), current(OU)));
        Evaluation e = w.evaluate();
        assertThat(findings(e, Rule.G06)).extracting(Finding::object).containsExactly(user("u"));
        assertThat(e.assessments()).noneMatch(a -> a.rule() == Rule.G06 && a.object().source().equals("ad2"));
        assertThat(controls(e, Rule.G06)).containsExactlyInAnyOrder("ad", "hr");
        w.peopleOf("ad", "ad2");
        e = w.evaluate();
        assertThat(findings(e, Rule.G06)).hasSize(2);
        assertThat(controls(e, Rule.G06)).containsExactlyInAnyOrder("ad", "ad2", "hr");
        w.peopleOf();
        assertThat(controls(w.evaluate(), Rule.G06)).isEmpty();
    }

    static List<String> controls(Evaluation e, Rule rule) {
        return e.assessments().stream().filter(a -> a.rule() == Rule.G05 && a.object().nativeId().equals(rule.name()))
                .map(a -> a.object().source()).toList();
    }

    @Test
    void anAccountThatIsNotObservedNowIsNotJudged() {
        for (Standing s : List.of(Standing.QUALIFIED, Standing.UNKNOWN, Standing.OUT_OF_SCOPE)) {
            assertOutcome(world(new Account(user("u"), "u", Optional.of(true), NO_NUMBER, observed(OU, s, Age.STALE, "x"))), Outcome.NOT_EVALUABLE, "x");
        }
    }

    @Test
    void anAssociationAndItsLeadCannotContradictEachOther() {
        assertThatIllegalArgumentException().isThrownBy(() -> new Lead(false, Lead.to(List.of(E1), false).persons(), false));
        assertThatIllegalArgumentException().isThrownBy(() -> new Lead(false, Lead.NOWHERE.persons(), true));
        assertThatIllegalArgumentException().isThrownBy(() -> new Association(Link.DEFINITIVE, Optional.of(E1), Set.of(), Lead.to(List.of(E2), false)));
        assertThatIllegalArgumentException().isThrownBy(() -> new Association(Link.NO_IDENTIFIER, Optional.empty(), Set.of(), Lead.to(List.of(E2), false)));
        assertThatIllegalArgumentException().isThrownBy(() -> new AccountWithoutPerson(AccountProblem.NO_IDENTIFIER, Optional.of(E1)));
        assertThatIllegalArgumentException().isThrownBy(() -> new AccountWithoutPerson(AccountProblem.OWNER_TERMINATED, Optional.empty()));
    }
}
