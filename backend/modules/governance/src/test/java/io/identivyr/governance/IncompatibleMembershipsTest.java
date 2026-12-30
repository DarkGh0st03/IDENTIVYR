package io.identivyr.governance;

import static io.identivyr.governance.World.E1;
import static io.identivyr.governance.World.E2;
import static io.identivyr.governance.World.E3;
import static io.identivyr.governance.World.account;
import static io.identivyr.governance.World.codes;
import static io.identivyr.governance.World.current;
import static io.identivyr.governance.World.definitive;
import static io.identivyr.governance.World.findings;
import static io.identivyr.governance.World.group;
import static io.identivyr.governance.World.membership;
import static io.identivyr.governance.World.observed;
import static io.identivyr.governance.World.unsettled;
import static io.identivyr.governance.World.user;
import static io.identivyr.governance.World.without;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatIllegalArgumentException;

import io.identivyr.access.AccessResult;
import io.identivyr.access.EntityRef;
import io.identivyr.access.Reason;
import io.identivyr.governance.Assessment.Outcome;
import io.identivyr.governance.Comparison.Change;
import io.identivyr.governance.Facts.Account;
import io.identivyr.governance.Facts.Association;
import io.identivyr.governance.Facts.Coverage;
import io.identivyr.governance.Facts.Group;
import io.identivyr.governance.Facts.Link;
import io.identivyr.governance.Facts.Person;
import io.identivyr.governance.Finding.ControlNotEvaluable;
import io.identivyr.governance.Finding.Evidence;
import io.identivyr.governance.Finding.IncompatibleMembership;
import io.identivyr.governance.Observed.Age;
import io.identivyr.governance.Observed.Standing;
import io.identivyr.observation.projection.Projection.Applicability;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import org.junit.jupiter.api.Test;

/** G07: a person in two incompatible groups (ADR-051 point 18). */
class IncompatibleMembershipsTest {

    private static final String OU = "subtree:ou=x";
    private static final EntityRef PAY = group("pay");
    private static final EntityRef APPROVE = group("approve");
    private static final EntityRef POLICY = new EntityRef("hr", "governance.incompatible-groups", "sod");
    private static final FindingKey KEY = FindingKey.of(Rule.G07, E1, POLICY);

    /** The groups Pay and Approve, declared incompatible, and nobody in them. */
    private static World world(Account... accounts) {
        World w = new World();
        w.groups.add(new Group(PAY, "Pay", current(OU)));
        w.groups.add(new Group(APPROVE, "Approve", current(OU)));
        w.incompatible("sod", "ad", "pay", "ad", "APPROVE");
        w.accounts.addAll(List.of(accounts));
        return w;
    }

    private static World in(World w, String account, EntityRef... groups) {
        for (EntityRef g : groups) {
            w.members.add(List.of(user(account), g));
        }
        return w;
    }

    /** E1 is in both with one account. */
    private static World violated() {
        return in(world(account("u", true, definitive(E1))), "u", PAY, APPROVE);
    }

    private static Assessment about(Evaluation e, EntityRef person) {
        return e.assessments().stream().filter(a -> a.key().equals(FindingKey.of(Rule.G07, person, POLICY))).findFirst().orElseThrow();
    }

    private static void assertOutcome(World w, Outcome outcome, String... reasons) {
        Evaluation e = w.evaluate();
        Assessment a = about(e, E1);
        assertThat(a.outcome()).as(a.reasons().toString()).isEqualTo(outcome);
        if (outcome == Outcome.NOT_EVALUABLE) {
            assertThat(a.reasons()).extracting(Reason::code).containsExactlyInAnyOrder(reasons);
            assertThat(World.assessment(e, Rule.G05, GovernanceRules.control(Rule.G07, "hr")).outcome()).isEqualTo(Outcome.VIOLATION);
        }
        assertThat(findings(e, Rule.G07).stream().filter(f -> f.object().equals(E1))).hasSize(outcome == Outcome.VIOLATION ? 1 : 0);
    }

    private static Finding finding(World w) {
        return findings(w.evaluate(), Rule.G07).stream().filter(f -> f.object().equals(E1)).findFirst().orElseThrow();
    }

    @Test
    void aPersonInBothGroupsIsAFinding() {
        World w = violated();
        Finding f = finding(w);
        assertThat(findings(w.evaluate(), Rule.G07)).hasSize(1);
        assertThat(f.key()).isEqualTo(KEY);
        assertThat(f.object()).isEqualTo(E1);
        assertThat(f.severity()).isEqualTo(Severity.HIGH);
        // In the order of the names: approve, pay.
        IncompatibleMembership d = (IncompatibleMembership) f.detail();
        assertThat(d.policy()).isEqualTo("sod");
        assertThat(d.memberships()).extracting(Finding.GroupMembership::group).containsExactly(APPROVE, PAY);
        assertThat(d.memberships()).extracting(Finding.GroupMembership::account).containsOnly(user("u"));
        assertThat(d.memberships()).allMatch(m -> m.answer().outcome() == AccessResult.Outcome.CONFIRMED && m.answer().query().resource().ref().equals(m.group()));
        assertThat(f.evidence()).extracting(Evidence::role).containsExactly("person", "account", "group", "group");
        assertThat(f.evidence().getFirst().values()).as("no employment: the rule does not use it").isEmpty();
        assertThat(f.coverage()).extracting(c -> c.source() + "/" + c.type()).containsExactlyInAnyOrder("ad/ad.group", "ad/ad.member-of",
                "ad/ad.primary-group", "ad/ad.user", "hr/hr.employee");
        assertThat(f.qualifications()).extracting(Reason::code).containsExactly("cross-source-evidence-not-simultaneous");
        assertThat(findings(w.evaluate(), Rule.G05)).isEmpty();
        // Everybody else is out, with its proof.
        Assessment other = about(w.evaluate(), E3);
        assertThat(other.outcome()).isEqualTo(Outcome.COMPLIANT);
        assertThat(other.reasons()).containsExactly(Reason.of("not-in-both-groups"));
        assertThat(other.evidence()).extracting(Evidence::object).containsExactly(E3);
        assertThat(other.coverage()).hasSize(5);
    }

    @Test
    void oneGroupIsNotEnough() {
        assertOutcome(world(account("u", true, definitive(E1))), Outcome.COMPLIANT);
        assertOutcome(in(world(account("u", true, definitive(E1))), "u", PAY), Outcome.COMPLIANT);
        assertOutcome(in(world(account("u", true, definitive(E1))), "u", APPROVE), Outcome.COMPLIANT);
        // Two people, one group each.
        World two = in(in(world(account("u", true, definitive(E1)), account("v", true, definitive(E3))), "u", PAY), "v", APPROVE);
        assertThat(findings(two.evaluate(), Rule.G07)).isEmpty();
    }

    /** The account of the other directory, as an administrator has one. */
    private static World across() {
        World w = new World();
        w.list("directories").add("ad2");
        w.clean("ad2", OU, "ad.user", "ad.computer", "ad.group", "ad.member-of", "ad.primary-group");
        w.groups.add(new Group(PAY, "Pay", current(OU)));
        w.groups.add(new Group(new EntityRef("ad2", "ad.group", "approve"), "Approve", current(OU)));
        w.incompatible("sod", "ad2", "approve", "ad", "pay");
        w.accounts.add(account("u", true, definitive(E1)));
        w.accounts.add(new Account(new EntityRef("ad2", "ad.user", "u2"), "u2", Optional.of(true), definitive(E1), current(OU)));
        w.members.add(List.of(user("u"), PAY));
        w.members.add(List.of(new EntityRef("ad2", "ad.user", "u2"), new EntityRef("ad2", "ad.group", "approve")));
        return w;
    }

    @Test
    void twoAccountsInTwoDirectoriesAreOnePerson() {
        Finding f = finding(across());
        assertThat(((IncompatibleMembership) f.detail()).memberships()).extracting(Finding.GroupMembership::account)
                .containsExactly(user("u"), new EntityRef("ad2", "ad.user", "u2"));
        assertThat(f.evidence()).extracting(Evidence::role).containsExactly("person", "account", "group", "account", "group");
        assertThat(f.coverage()).hasSize(9);
        assertThat(AccountsWithoutPersonTest.controls(across().evaluate(), Rule.G07)).containsExactlyInAnyOrder("ad", "ad2", "hr");
        // A blind second directory keeps the answer open; a blind third one says nothing about it.
        World blind = across();
        blind.members.removeIf(m -> m.getFirst().source().equals("ad2"));
        assertOutcome(blind, Outcome.COMPLIANT);
        blind.spoil("ad2", "ad.user", true, "coverage-partial");
        assertOutcome(blind, Outcome.NOT_EVALUABLE, "accounts-not-completely-read");
    }

    /** A known limit: two accounts with one number in one directory are never definitive (ADR-043 §5). */
    @Test
    void twoAccountsInOneDirectoryAreNotEvaluable() {
        World w = in(in(world(account("u", true, unsettled(false, E1)), account("v", true, unsettled(false, E1))), "u", PAY), "v", APPROVE);
        assertOutcome(w, Outcome.NOT_EVALUABLE, "association-not-settled");
    }

    @Test
    void anAccountThatMayBeThePersonsNeitherAccusesNorAcquits() {
        for (Association link : List.of(unsettled(false, E1), unsettled(false, E1, E2), unsettled(true, E1), unsettled(true, E2), unsettled(true),
                without(Link.NO_IDENTIFIER), without(Link.UNSETTLED, "no-rule-enabled"))) {
            assertOutcome(in(world(account("u", true, link)), "u", PAY, APPROVE), Outcome.NOT_EVALUABLE, "association-not-settled");
            // Out of one group is out of the pair.
            assertOutcome(in(world(account("u", true, link)), "u", PAY), Outcome.COMPLIANT);
            // Next to a definitive one it only leaves open what that one does not show.
            assertOutcome(in(in(world(account("u", true, link), account("d", true, definitive(E1))), "u", APPROVE), "d", PAY),
                    Outcome.NOT_EVALUABLE, "association-not-settled");
            assertOutcome(in(in(world(account("a", true, link), account("d", true, definitive(E1))), "a", APPROVE), "d", PAY, APPROVE), Outcome.VIOLATION);
        }
        for (Association link : List.of(unsettled(false, E2), definitive(E3))) {
            assertOutcome(in(world(account("u", true, link)), "u", PAY, APPROVE), Outcome.COMPLIANT);
        }
    }

    /** Taking the number out of the account, or writing one of nobody, corrects nothing (ADR-051 point 7). */
    @Test
    void anAccountOfNobodyKnownClosesNothingUntilItIsExplained() {
        for (Association link : List.of(without(Link.NO_IDENTIFIER), unsettled(true), unsettled(true, E2))) {
            World w = in(world(account("u", true, link)), "u", PAY, APPROVE);
            assertThat(after(w)).as("G07 alone").isEqualTo(Change.NOT_VERIFIABLE);
            assertThat(about(w.evaluate(), E3).outcome()).as("it may be anybody's").isEqualTo(Outcome.NOT_EVALUABLE);
            // Whoever is out of one group with every account that may be theirs is out of the pair.
            assertThat(about(in(world(account("u", true, link), account("v", true, definitive(E3))), "u", PAY).evaluate(), E3).outcome()).isEqualTo(Outcome.COMPLIANT);
            assertThat(about(in(in(world(account("u", true, link), account("v", true, definitive(E3))), "u", PAY), "v", APPROVE).evaluate(), E3).outcome())
                    .isEqualTo(Outcome.NOT_EVALUABLE);

            w.peopleOf("ad");
            assertThat(after(w)).as("listed, and not allowed").isEqualTo(Change.NOT_VERIFIABLE);
            w.allow("LOGIN-U", null);
            assertThat(after(w)).as("allowed to lead to nobody").isEqualTo(Change.CLOSED_COMPLIANT);
            w.declarations.remove("accountsWithoutPerson");
            w.owner(user("u"), "", "login-u", "E2");
            assertThat(after(w)).as("somebody answers for it").isEqualTo(Change.CLOSED_COMPLIANT);
        }
        // Another directory is listed, this one is not.
        World other = in(world(account("u", true, without(Link.NO_IDENTIFIER))), "u", PAY, APPROVE);
        other.list("directories").add("ad2");
        other.peopleOf("ad2");
        assertThat(after(other)).isEqualTo(Change.NOT_VERIFIABLE);
        // An explanation says nothing about an account that leads to a person.
        World led = in(world(account("u", true, unsettled(false, E1))), "u", PAY, APPROVE);
        led.owner(user("u"), "", "login-u", "E2");
        assertThat(after(led)).isEqualTo(Change.NOT_VERIFIABLE);
        World unread = in(world(account("u", true, without(Link.UNSETTLED, "no-rule-enabled"))), "u", PAY, APPROVE);
        unread.owner(user("u"), "", "login-u", "E2");
        assertThat(after(unread)).as("its number was not read as one").isEqualTo(Change.NOT_VERIFIABLE);
    }

    @Test
    void aDisabledAccountGivesNothing() {
        assertOutcome(in(world(account("u", false, definitive(E1))), "u", PAY, APPROVE), Outcome.COMPLIANT);
        World half = in(in(world(account("u", false, definitive(E1)), account("v", true, definitive(E1))), "u", PAY), "v", APPROVE);
        assertOutcome(half, Outcome.COMPLIANT);
        World unknown = in(world(new Account(user("u"), "u", Optional.empty(), definitive(E1), current(OU))), "u", PAY, APPROVE);
        assertOutcome(unknown, Outcome.NOT_EVALUABLE, "account-state-not-observed");
        assertOutcome(world(new Account(user("u"), "u", Optional.empty(), definitive(E1), current(OU))), Outcome.COMPLIANT);
    }

    @Test
    void whoeverLeftIsStillThere() {
        World w = violated();
        w.people.replaceAll(p -> p.ref().equals(E1) ? new Person(E1, Facts.Employment.TERMINATED, p.observed()) : p);
        assertOutcome(w, Outcome.VIOLATION);
    }

    @Test
    void onlyADefinitiveMembershipAnswers() {
        World unknown = violated();
        unknown.memberships = World.answering(World::unknownMembership);
        assertOutcome(unknown, Outcome.NOT_EVALUABLE, "coverage-partial", "membership-not-established");
        World stale = violated();
        stale.memberships = World.answering((p, g) -> membership(p, g, Applicability.UNCERTAIN));
        assertThat(about(stale.evaluate(), E1).outcome()).isEqualTo(Outcome.NOT_EVALUABLE);
        World denied = violated();
        denied.memberships = World.answering(World::staleDenial);
        assertThat(about(denied.evaluate(), E1).outcome()).isEqualTo(Outcome.NOT_EVALUABLE);
        World half = violated();
        half.memberships = World.answering((p, g) -> g.equals(PAY) ? World.unknownMembership(p, g) : membership(p, g, null));
        assertOutcome(half, Outcome.COMPLIANT);
        World none = violated();
        none.memberships = null;
        assertOutcome(none, Outcome.NOT_EVALUABLE, "no-membership-evaluator");
        World nobody = world();
        nobody.memberships = null;
        Finding control = findings(nobody.evaluate(), Rule.G05).getFirst();
        assertThat(control.object()).isEqualTo(GovernanceRules.control(Rule.G07, "ad"));
        assertThat(((ControlNotEvaluable) control.detail()).coverageProblems()).containsExactly(Reason.of("no-membership-evaluator"));
        World another = violated();
        another.memberships = World.answering((p, g) -> membership(p, group("x"), null));
        assertThatIllegalArgumentException().isThrownBy(another::evaluate).withMessageContaining("another question");
    }

    @Test
    void anAccountThatNobodySeesNowLeavesItOpen() {
        for (Standing s : List.of(Standing.QUALIFIED, Standing.UNKNOWN, Standing.OUT_OF_SCOPE)) {
            World w = in(world(new Account(user("u"), "u", Optional.of(true), definitive(E1), observed(OU, s, Age.STALE, "x"))), "u", PAY, APPROVE);
            assertOutcome(w, Outcome.NOT_EVALUABLE, "account-not-current");
        }
        Account gone = new Account(user("u"), "u", Optional.of(true), definitive(E1), observed(OU, Standing.NOT_OBSERVED, Age.UNDETERMINED));
        assertOutcome(world(gone), Outcome.COMPLIANT);
        // It left what is read, and the groups still name it: it was only moved.
        assertOutcome(in(world(gone), "u", PAY, APPROVE), Outcome.NOT_EVALUABLE, "member-not-observed");
        World unproven = world(gone);
        unproven.spoil("ad", "ad.user", true, "coverage-partial");
        assertOutcome(unproven, Outcome.NOT_EVALUABLE, "account-not-current", "accounts-not-completely-read");
        // Even with no account at all: it may be where nobody read.
        World empty = world();
        empty.spoil("ad", "ad.user", false, "coverage-old");
        assertOutcome(empty, Outcome.NOT_EVALUABLE, "accounts-not-completely-read");
    }

    /** With many such accounts, each named to every person and pair, an evaluation could not be held or stored. */
    @Test
    void theAccountsThatMayBeAnybodysAreCountedOnceAndNotNamedToEverybody() {
        List<Account> many = java.util.stream.IntStream.range(0, 30).mapToObj(i -> account("svc" + i, true, without(Link.NO_IDENTIFIER))).toList();
        World w = world(many.toArray(Account[]::new));
        w.accounts.add(account("u", true, definitive(E1)));
        w.memberships = World.answering((p, g) -> p.equals(user("svc0")) ? membership(p, g, Applicability.CONTEMPORARY) : new AccessResult.Unknown(membership(p, g, null).query(),
                AccessResult.Layer.L1, Set.of(new Reason("premise-unknown", "ad.member-of/" + p.nativeId() + ">" + g.nativeId()), new Reason("coverage-partial", "ad/x")),
                Set.of(), membership(p, g, null).provenance()));
        Evaluation e = w.evaluate();
        assertThat(about(e, E1).outcome()).isEqualTo(Outcome.NOT_EVALUABLE);
        assertThat(about(e, E1).reasons()).as("the own account is named, the others are not").containsExactlyInAnyOrder(Reason.of("association-not-settled"),
                Reason.of("membership-not-established"), Reason.of("premise-unknown"), new Reason("coverage-partial", "ad/x"),
                new Reason("premise-unknown", "ad.member-of/" + user("u").nativeId() + ">" + PAY.nativeId()),
                new Reason("premise-unknown", "ad.member-of/" + user("u").nativeId() + ">" + APPROVE.nativeId()));
        assertThat(e.assessments().stream().filter(a -> a.object().type().equals("governance.incompatible-group"))).hasSize(2).allSatisfy(a -> {
            assertThat(a.outcome()).isEqualTo(Outcome.NOT_EVALUABLE);
            assertThat(a.object().source()).isEqualTo("hr");
            assertThat(a.reasons()).containsExactlyInAnyOrder(new Reason("association-not-settled", "accounts: 1"), new Reason("coverage-partial", "accounts: 29"),
                    new Reason("membership-not-established", "accounts: 29"), new Reason("premise-unknown", "accounts: 29"));
        }).extracting(a -> a.object().nativeId()).containsExactlyInAnyOrder("ad/" + PAY.nativeId(), "ad/" + APPROVE.nativeId());
        assertThat(findings(e, Rule.G05)).extracting(Finding::object).filteredOn(o -> o.nativeId().equals("G07")).containsExactly(GovernanceRules.control(Rule.G07, "hr"));
        // Nothing is said if everybody could be judged: here one group is not known, and all are out of the other.
        World out = world(many.toArray(Account[]::new));
        out.memberships = World.answering((p, g) -> g.equals(PAY) ? World.unknownMembership(p, g) : membership(p, g, null));
        assertThat(about(out.evaluate(), E1).outcome()).isEqualTo(Outcome.COMPLIANT);
        assertThat(out.evaluate().assessments()).noneMatch(x -> x.object().type().equals("governance.incompatible-group"));
    }

    @Test
    void aGroupThatIsNotThere() {
        World never = violated();
        never.groups.removeIf(g -> g.ref().equals(PAY));
        assertOutcome(never, Outcome.NOT_EVALUABLE, "incompatible-group-not-current");
        Assessment pair = never.evaluate().assessments().stream().filter(a -> a.object().equals(POLICY)).findFirst().orElseThrow();
        assertThat(pair.rule()).isEqualTo(Rule.G07);
        assertThat(pair.outcome()).isEqualTo(Outcome.NOT_EVALUABLE);
        for (Standing s : List.of(Standing.QUALIFIED, Standing.UNKNOWN, Standing.OUT_OF_SCOPE)) {
            World old = violated();
            old.groups.replaceAll(g -> g.ref().equals(PAY) ? new Group(PAY, "Pay", observed(OU, s, Age.STALE, "x")) : g);
            assertOutcome(old, Outcome.NOT_EVALUABLE, "incompatible-group-not-current");
        }
        // Deleted, with proof: nobody is in it. The pair still says that it looks at nothing.
        World deleted = violated();
        deleted.groups.replaceAll(g -> g.ref().equals(PAY) ? new Group(PAY, "Pay", observed(OU, Standing.NOT_OBSERVED, Age.UNDETERMINED)) : g);
        assertOutcome(deleted, Outcome.COMPLIANT);
        assertThat(deleted.evaluate().assessments()).anyMatch(a -> a.object().equals(POLICY) && a.outcome() == Outcome.NOT_EVALUABLE);
        deleted.spoil("ad", "ad.group", true, "coverage-partial");
        assertOutcome(deleted, Outcome.NOT_EVALUABLE, "incompatible-group-not-current");
        // Deleted and created again: the new one counts.
        World again = violated();
        again.groups.replaceAll(g -> g.ref().equals(PAY) ? new Group(PAY, "Pay", observed(OU, Standing.NOT_OBSERVED, Age.UNDETERMINED)) : g);
        again.groups.add(new Group(group("pay2"), "pay", current(OU)));
        assertOutcome(again, Outcome.COMPLIANT);
        in(again, "u", group("pay2"));
        assertOutcome(again, Outcome.VIOLATION);
        assertThat(finding(again).key()).isEqualTo(KEY);
        assertThat(finding(again).condition()).isNotEqualTo(finding(violated()).condition());
    }

    @Test
    void aMemberThatNobodyObservedMakesTheControlBlind() {
        World w = in(world(account("u", true, definitive(E1))), "ghost", PAY);
        w.incompatible("other", "ad", "pay", "ad", "third");
        w.groups.add(new Group(group("third"), "Third", current(OU)));
        Evaluation e = w.evaluate();
        assertThat(e.assessments().stream().filter(a -> a.rule() == Rule.G07 && a.object().equals(user("ghost")))).singleElement()
                .satisfies(a -> assertThat(a.reasons()).containsExactly(Reason.of("member-not-observed")));
        assertThat(World.assessment(e, Rule.G05, GovernanceRules.control(Rule.G07, "ad")).outcome()).isEqualTo(Outcome.VIOLATION);
        assertThat(about(e, E1).outcome()).isEqualTo(Outcome.COMPLIANT);
    }

    @Test
    void aPersonWhomNobodySeesNowIsNotJudged() {
        for (Standing s : List.of(Standing.QUALIFIED, Standing.UNKNOWN, Standing.OUT_OF_SCOPE)) {
            World w = violated();
            w.people.replaceAll(p -> new Person(p.ref(), p.employment(), observed("source", s, Age.STALE, "x")));
            assertThat(about(w.evaluate(), E1).outcome()).isEqualTo(Outcome.NOT_EVALUABLE);
        }
    }

    @Test
    void theControlDependsOnEverythingItReads() {
        for (String type : List.of("ad.user", "ad.group", "ad.member-of", "ad.primary-group")) {
            World w = world();
            w.spoil("ad", type, true, "coverage-partial");
            assertThat(World.assessment(w.evaluate(), Rule.G05, GovernanceRules.control(Rule.G07, "ad")).outcome()).as(type).isEqualTo(Outcome.VIOLATION);
        }
        World people = world();
        people.spoil("hr", "hr.employee", false, "coverage-old");
        assertThat(World.assessment(people.evaluate(), Rule.G05, GovernanceRules.control(Rule.G07, "hr")).outcome()).isEqualTo(Outcome.VIOLATION);
        World computers = world();
        computers.spoil("ad", "ad.computer", true, "coverage-partial");
        assertThat(World.assessment(computers.evaluate(), Rule.G05, GovernanceRules.control(Rule.G07, "ad")).outcome()).isEqualTo(Outcome.COMPLIANT);
    }

    // --- What becomes of a finding ------------------------------------------------------------------------------------

    private static Change after(World now) {
        Evaluation before = violated().evaluate();
        Finding f = findings(before, Rule.G07).getFirst();
        return Comparison.compare(before.evaluatedAt(), List.of(Comparison.Open.of(f)), now.evaluate()).stream().filter(t -> t.key().equals(KEY))
                .findFirst().orElseThrow().change();
    }

    /** Somebody decided that the two groups go together: not a correction, and the only other way for a finding to end. */
    @Test
    void aPairThatIsNoLongerDeclaredClosesItsFindings() {
        World w = violated();
        Evaluation before = w.evaluate();
        List<GovernanceRules.OpenFinding> open = List.of(new GovernanceRules.OpenFinding(KEY, E1));
        List<Comparison.Open> stored = List.of(Comparison.Open.of(findings(before, Rule.G07).getFirst()));
        assertThat(withdrawn(w, open)).as("still declared").isEqualTo(before);
        w.people.clear();
        assertThat(withdrawn(w, open)).as("still declared, and nobody sees the person").isEqualTo(w.evaluate());

        w = violated();
        Object pair = w.list("incompatibleGroups").removeFirst();
        Evaluation now = withdrawn(w, open);
        Assessment a = now.assessments().stream().filter(x -> x.key().equals(KEY)).findFirst().orElseThrow();
        assertThat(a).isEqualTo(new Assessment(KEY, Rule.G07, E1, Optional.empty(), Outcome.ABSENT, Set.of(Reason.of("pair-withdrawn")), List.of(), List.of()));
        assertThat(now.assessments()).hasSize(w.evaluate().assessments().size() + 1).isSortedAccordingTo(java.util.Comparator.comparing(Assessment::key));
        assertThat(Comparison.compare(World.NOW, stored, now).stream().filter(t -> t.key().equals(KEY))).extracting(Comparison.Transition::change)
                .containsExactly(Change.CLOSED_ABSENT);

        // Another name for the pair is another pair: the finding ends, and opens with the new name.
        Map<String, Object> renamed = new java.util.HashMap<>(((Map<?, ?>) pair).entrySet().stream()
                .collect(java.util.stream.Collectors.toMap(e -> (String) e.getKey(), Map.Entry::getValue)));
        renamed.put("id", "sod-2");
        w.list("incompatibleGroups").add(renamed);
        now = withdrawn(w, open);
        assertThat(now.assessments().stream().filter(x -> x.outcome() == Outcome.ABSENT)).extracting(Assessment::key).containsExactly(KEY);
        assertThat(findings(now, Rule.G07)).extracting(Finding::object).containsExactly(E1);

        // Not looking is no answer: the rule is off, the document has no pairs, or its people come from elsewhere.
        w.list("incompatibleGroups").clear();
        w.rule(Rule.G07, false, null);
        assertThat(withdrawn(w, open)).isEqualTo(w.evaluate());
        w.declarations.remove("rules");
        EntityRef elsewhere = new EntityRef("hr2", E1.type(), E1.nativeId());
        assertThat(withdrawn(w, List.of(new GovernanceRules.OpenFinding(FindingKey.of(Rule.G07, elsewhere, POLICY), elsewhere)))).isEqualTo(w.evaluate());
        assertThat(withdrawn(w, List.of(new GovernanceRules.OpenFinding(FindingKey.of(Rule.G06, E1, null), E1)))).as("another rule").isEqualTo(w.evaluate());
        w.declarations.remove("incompatibleGroups");
        assertThat(withdrawn(w, open)).isEqualTo(w.evaluate());
        assertThatIllegalArgumentException().isThrownBy(() -> new Assessment(KEY, Rule.G07, E1, Optional.empty(), Outcome.COMPLIANT,
                Set.of(Reason.of("pair-withdrawn")), List.of(), List.of()));
    }

    private static Evaluation withdrawn(World w, List<GovernanceRules.OpenFinding> open) {
        return GovernanceRules.withWithdrawn(Declarations.decode(w.declarations), w.evaluate(), open);
    }

    @Test
    void aFindingFollowsThePersonAndNotTheAccount() {
        World renewed = in(world(account("new", true, definitive(E1))), "new", PAY, APPROVE);
        assertThat(after(renewed)).as("another account, the same two groups").isEqualTo(Change.UNCHANGED);
        assertThat(after(in(world(account("u", true, definitive(E1))), "u", PAY))).isEqualTo(Change.CLOSED_COMPLIANT);
        assertThat(after(in(world(account("u", true, unsettled(false, E1))), "u", PAY, APPROVE))).isEqualTo(Change.NOT_VERIFIABLE);
        World gone = violated();
        gone.people.replaceAll(p -> p.ref().equals(E1) ? new Person(E1, p.employment(), observed("source", Standing.NOT_OBSERVED, Age.UNDETERMINED)) : p);
        assertThat(after(gone)).isEqualTo(Change.CLOSED_ABSENT);
        World off = world();
        off.rule(Rule.G07, false, null);
        assertThat(after(off)).isEqualTo(Change.NOT_VERIFIABLE);
        assertThat(off.evaluate().assessments()).noneMatch(a -> a.rule() == Rule.G07);
        World withdrawn = world();
        withdrawn.declarations.remove("incompatibleGroups");
        assertThat(after(withdrawn)).isEqualTo(Change.NOT_VERIFIABLE);
        assertThat(AccountsWithoutPersonTest.controls(withdrawn.evaluate(), Rule.G07)).isEmpty();
    }

    @Test
    void anExceptionCoversThePersonUntilItExpiresOrAGroupChanges() {
        Finding f = finding(violated());
        World renewed = in(world(account("new", true, definitive(E1))), "new", PAY, APPROVE);
        renewed.accept(f, World.NOW.plusNanos(1).toString());
        assertThat(finding(renewed).acceptance()).isPresent();
        World expired = violated();
        expired.accept(f, World.NOW.toString());
        assertThat(finding(expired).acceptance()).isEmpty();
        World another = in(violated(), "u", group("pay2"));
        another.groups.replaceAll(g -> g.ref().equals(PAY) ? new Group(group("pay2"), "Pay", g.observed()) : g);
        another.accept(f, World.NOW.plusNanos(1).toString());
        assertThat(finding(another).acceptance()).isEmpty();
    }

    @Test
    void theOrderOfThePairAndOfTheFactsDoesNotMatter() {
        World w = in(in(world(account("u", true, definitive(E1)), account("b", true, definitive(E1))), "u", PAY, APPROVE), "b", PAY, APPROVE);
        Finding f = finding(w);
        assertThat(((IncompatibleMembership) f.detail()).memberships()).extracting(Finding.GroupMembership::account).as("the first of them").containsOnly(user("b"));
        for (int seed = 0; seed < 20; seed++) {
            assertThat(finding(w.shuffled(seed))).isEqualTo(f);
        }
        w.declarations.remove("incompatibleGroups");
        w.incompatible("sod", "ad", "Approve", "ad", "PAY");
        assertThat(finding(w).condition()).isEqualTo(f.condition());
        assertThat(finding(w).detail()).isEqualTo(f.detail());
        // Another pair with a group in common is another finding.
        w.groups.add(new Group(group("third"), "Third", current(OU)));
        w.incompatible("second", "ad", "pay", "ad", "third");
        in(w, "u", group("third"));
        assertThat(findings(w.evaluate(), Rule.G07)).extracting(x -> ((IncompatibleMembership) x.detail()).policy()).containsExactlyInAnyOrder("sod", "second");
    }

    @Test
    void everyAccountIsAskedOncePerGroup() {
        World w = in(world(), "a0", PAY, APPROVE);
        for (int i = 0; i < 20; i++) {
            w.accounts.add(account("a" + i, true, unsettled(false, E1, E2, E3)));
            w.accounts.add(account("x" + i, true, without(Link.UNSETTLED)));
        }
        Map<List<EntityRef>, Integer> asked = new java.util.HashMap<>();
        Memberships real = w.memberships;
        w.memberships = World.answering((p, g) -> {
            asked.merge(List.of(p, g), 1, Integer::sum);
            return real.membership(p, g);
        }, g -> List.copyOf(real.members(g)));
        w.evaluate();
        assertThat(asked).hasSize(80).values().containsOnly(1);
    }

    @Test
    void aSettingOfTheRuleAndItsDetail() {
        World low = violated();
        low.rule(Rule.G07, true, Severity.LOW);
        assertThat(finding(low).severity()).isEqualTo(Severity.LOW);
        assertThatIllegalArgumentException().isThrownBy(() -> new IncompatibleMembership("x", List.of()));
        Finding.GroupMembership one = ((IncompatibleMembership) finding(low).detail()).memberships().getFirst();
        assertThatIllegalArgumentException().isThrownBy(() -> new IncompatibleMembership("x", List.of(one, one, one)));
        // Nobody read the directory at all.
        World unread = world();
        unread.coverage.removeIf(c -> c.source().equals("ad"));
        assertOutcome(unread, Outcome.NOT_EVALUABLE, "accounts-not-completely-read");
        World partly = world();
        partly.coverage.add(new Coverage("ad", "subtree:ou=y", "ad.user", null, codes("coverage-failed"), Set.of()));
        assertOutcome(partly, Outcome.NOT_EVALUABLE, "accounts-not-completely-read");
    }
}
