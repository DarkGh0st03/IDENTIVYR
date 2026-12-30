package io.identivyr.governance;

import static io.identivyr.governance.World.E1;
import static io.identivyr.governance.World.E2;
import static io.identivyr.governance.World.assessment;
import static io.identivyr.governance.World.codes;
import static io.identivyr.governance.World.current;
import static io.identivyr.governance.World.employee;
import static io.identivyr.governance.World.findings;
import static io.identivyr.governance.World.map;
import static io.identivyr.governance.World.observed;
import static io.identivyr.governance.World.role;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.assertj.core.api.Assertions.catchThrowableOfType;

import io.identivyr.access.EntityRef;
import io.identivyr.access.Reason;
import io.identivyr.governance.Assessment.Outcome;
import io.identivyr.governance.Comparison.Change;
import io.identivyr.governance.Comparison.Open;
import io.identivyr.governance.Facts.Coverage;
import io.identivyr.governance.Facts.Employment;
import io.identivyr.governance.Facts.LoginRole;
import io.identivyr.governance.Facts.Person;
import io.identivyr.governance.Finding.ControlNotEvaluable;
import io.identivyr.governance.Finding.Evidence;
import io.identivyr.governance.Finding.NoValidOwner;
import io.identivyr.governance.Finding.OwnerProblem;
import io.identivyr.governance.Finding.PersonProblem;
import io.identivyr.governance.Finding.PersonalRoleWithoutPerson;
import io.identivyr.governance.Observed.Age;
import io.identivyr.governance.Observed.Standing;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Random;
import java.util.Set;
import java.util.stream.IntStream;
import org.junit.jupiter.api.Test;

/** G02 on a login role that is declared to be a named person's (ADR-051 point 21, FR-080). */
class PersonalRolesTest {

    private static final EntityRef ANN = role("16384");
    private static final EntityRef NEVER = employee("E9");

    private static World world(String person) {
        World w = new World();
        w.server();
        w.personal("ann", person);
        w.loginRoles.add(role("16384", "ann", true));
        return w;
    }

    private static World world(Person person) {
        World w = world(person.ref().nativeId());
        w.people.removeIf(p -> p.ref().equals(person.ref()));
        w.people.add(person);
        return w;
    }

    private static Person person(Employment employment, Standing standing) {
        return new Person(employee("E7"), employment, observed("source", standing, standing == Standing.CURRENT ? Age.FRESH : Age.STALE, "why"));
    }

    private static void answer(World w, Outcome outcome, String reason) {
        Evaluation e = w.evaluate();
        Assessment a = assessment(e, Rule.G02, ANN);
        assertThat(a.outcome()).isEqualTo(outcome);
        assertThat(a.reasons()).isEqualTo(codes(reason));
        assertThat(findings(e, Rule.G02)).isEmpty();
    }

    private static Finding only(World w) {
        List<Finding> found = findings(w.evaluate(), Rule.G02);
        assertThat(found).hasSize(1);
        return found.getFirst();
    }

    private static PersonProblem problem(World w) {
        return ((PersonalRoleWithoutPerson) only(w).detail()).problem();
    }

    // --- The three findings -------------------------------------------------------------------------------

    @Test
    void thePersonLeft() {
        Finding f = only(world("E2"));
        assertThat(f.key()).isEqualTo(FindingKey.of(Rule.G02, ANN, null));
        assertThat(f.severity()).isEqualTo(Severity.HIGH);
        assertThat(f.detail()).isEqualTo(new PersonalRoleWithoutPerson(PersonProblem.PERSON_TERMINATED, E2));
        assertThat(f.evidence()).extracting(Evidence::role, Evidence::object, x -> x.values().toString()).containsExactly(
                org.assertj.core.groups.Tuple.tuple("role", ANN, "{can_login=true}"),
                org.assertj.core.groups.Tuple.tuple("declared-person", E2, "{employment=terminated}"));
        assertThat(f.coverage()).extracting(Coverage::type).containsExactlyInAnyOrder("pg.role", "hr.employee");
        assertThat(f.qualifications()).isEmpty();
    }

    @Test
    void hrNeverHadThePerson() {
        Finding f = only(world("E9"));
        assertThat(f.severity()).isEqualTo(Severity.MEDIUM);
        assertThat(f.detail()).isEqualTo(new PersonalRoleWithoutPerson(PersonProblem.UNKNOWN_PERSON, NEVER));
        assertThat(f.evidence()).as("there is nothing to show of the person").extracting(Evidence::role).containsExactly("role");
        assertThat(f.coverage()).extracting(Coverage::type).containsExactlyInAnyOrder("pg.role", "hr.employee");
        // The identifier is compared exactly.
        assertThat(problem(world("e1"))).isEqualTo(PersonProblem.UNKNOWN_PERSON);
    }

    @Test
    void hrNoLongerHasThePerson() {
        for (Employment last : Employment.values()) {
            Finding f = only(world(person(last, Standing.NOT_OBSERVED)));
            assertThat(f.severity()).as("who left does not become less serious").isEqualTo(last == Employment.TERMINATED ? Severity.HIGH : Severity.MEDIUM);
            assertThat(f.evidence().getLast().values()).isEqualTo(Map.of("employment", last.name().toLowerCase(java.util.Locale.ROOT)));
            assertThat(f.detail()).as("whatever it last said").isEqualTo(new PersonalRoleWithoutPerson(PersonProblem.PERSON_NO_LONGER_IN_HR, employee("E7")));
            assertThat(f.evidence()).extracting(Evidence::role).containsExactly("role", "declared-person");
        }
    }

    // --- Everything else ----------------------------------------------------------------------------------

    @Test
    void thePersonIsThere() {
        for (String employed : List.of("E1", "E3")) {
            World w = world(employed);
            answer(w, Outcome.COMPLIANT, "declared-person-employed");
            assertThat(assessment(w.evaluate(), Rule.G02, ANN).evidence()).extracting(Evidence::role).containsExactly("role", "declared-person");
            // That somebody is there does not need everybody.
            w.spoil("hr", "hr.employee", true, "coverage-partial");
            answer(w, Outcome.COMPLIANT, "declared-person-employed");
        }
    }

    @Test
    void aRoleThatCannotLogInIsNoFindingWhoeverItIs() {
        for (String any : List.of("E1", "E2", "E9")) {
            World w = world(any);
            w.loginRoles.set(0, role("16384", "ann", false));
            answer(w, Outcome.COMPLIANT, "login-not-allowed");
            w.loginRoles.set(0, new LoginRole(ANN, "ann", true, observed("cluster", Standing.NOT_OBSERVED, Age.STALE)));
            answer(w, Outcome.ABSENT, "not-in-complete-reading");
            w.loginRoles.clear();
            assertThat(w.evaluate().findings()).isEmpty();
        }
    }

    @Test
    void whatHrDoesNotSayNowIsNotAnAnswer() {
        for (Employment employment : Employment.values()) {
            for (Standing standing : List.of(Standing.QUALIFIED, Standing.UNKNOWN, Standing.OUT_OF_SCOPE)) {
                answer(world(person(employment, standing)), Outcome.NOT_EVALUABLE, "person-not-current");
            }
        }
        answer(world(person(Employment.UNRECOGNIZED, Standing.CURRENT)), Outcome.NOT_EVALUABLE, "employment-status-not-recognized");
    }

    /** Also for a person whose own record is current and says "terminated". */
    @Test
    void nobodyLeftIfHrWasNotReadCompletely() {
        for (World w : List.of(world("E2"), world("E9"), world(person(Employment.ACTIVE, Standing.NOT_OBSERVED)))) {
            List<Coverage> clean = List.copyOf(w.coverage);
            for (boolean blocking : new boolean[] {true, false}) {
                w.spoil("hr", "hr.employee", blocking, "coverage-stale");
                answer(w, Outcome.NOT_EVALUABLE, "people-not-completely-read");
                Finding control = findings(w.evaluate(), Rule.G05).stream().filter(f -> f.object().source().equals("pg")).findFirst().orElseThrow();
                assertThat(((ControlNotEvaluable) control.detail()).objects()).isEqualTo(Map.of("people-not-completely-read", 1));
                w.coverage.clear();
                w.coverage.addAll(clean);
            }
            w.coverage.add(new Coverage("hr", "another", "hr.employee", null, codes("coverage-failed"), Set.of()));
            answer(w, Outcome.NOT_EVALUABLE, "people-not-completely-read");
            w.coverage.removeIf(c -> c.source().equals("hr"));
            answer(w, Outcome.NOT_EVALUABLE, "people-not-completely-read");
            w.coverage.clear();
            w.coverage.addAll(clean);
            w.spoil("ad", "ad.user", true, "coverage-failed");
            assertThat(findings(w.evaluate(), Rule.G02)).as("another source does not matter").hasSize(1);
        }
    }

    @Test
    void anEmptyDeliveryAccusesNobody() {
        World w = world("E1");
        w.people.replaceAll(p -> new Person(p.ref(), p.employment(), observed("source", Standing.NOT_OBSERVED, Age.STALE)));
        answer(w, Outcome.NOT_EVALUABLE, "no-person-in-hr");
        w.people.clear();
        answer(w, Outcome.NOT_EVALUABLE, "no-person-in-hr");
        // One person is enough, also one who left.
        w.people.add(new Person(E2, Employment.TERMINATED, current("source")));
        assertThat(problem(w)).isEqualTo(PersonProblem.UNKNOWN_PERSON);
    }

    // --- Several roles and several forms -------------------------------------------------------------------

    @Test
    void onePersonMayHaveSeveralRolesAndEachIsJudgedAlone() {
        World w = world("E2");
        w.personal("ann-admin", "E2");
        w.personal("ann-old", "E2");
        w.loginRoles.add(role("16385", "ann-admin", true));
        w.loginRoles.add(role("16386", "ann-old", false));
        assertThat(findings(w.evaluate(), Rule.G02)).extracting(Finding::object).containsExactly(ANN, role("16385"));
    }

    @Test
    void theTwoFormsStandTogether() {
        World w = new World();
        w.server("bob");
        w.personal("ann", "E2");
        w.loginRoles.addAll(List.of(role("1", "bob", true), role("2", "ann", true), role("3", "Ann", true)));
        Evaluation e = w.evaluate();
        assertThat(assessment(e, Rule.G02, role("1")).reasons()).isEqualTo(codes("declared-personal"));
        assertThat(findings(e, Rule.G02)).extracting(f -> f.object().nativeId() + " " + f.detail().getClass().getSimpleName())
                .containsExactlyInAnyOrder("2 PersonalRoleWithoutPerson", "3 NoValidOwner");
    }

    /** PostgreSQL tells ANN from ann, and so does the document. */
    @Test
    void theSameNameInOtherLettersIsAnotherRole() {
        World w = new World();
        w.server();
        w.personal("ANN", "E2");
        w.personal("ann", "E1");
        w.loginRoles.add(role("1", "ANN", true));
        w.loginRoles.add(role("2", "ann", true));
        assertThat(findings(w.evaluate(), Rule.G02)).singleElement().satisfies(f -> assertThat(f.object().nativeId()).isEqualTo("1"));
    }

    @Test
    void theSameNameOnAnotherServerIsAnotherRole() {
        World w = world("E1");
        w.clean("pg2", "cluster", "pg.role");
        w.list("databaseServers").add(map("source", "pg2", "personalRoles", List.of(map("name", "ann", "person", "E2"))));
        w.loginRoles.add(new LoginRole(new EntityRef("pg2", "pg.role", "16384"), "ann", true, current("cluster")));
        assertThat(findings(w.evaluate(), Rule.G02)).extracting(f -> f.object().source()).containsExactly("pg2");
    }

    /** The statement is not a correlation: no other rule knows of it. */
    @Test
    void noOtherRuleUsesTheStatement() {
        World without = world("E1");
        without.declarations.put("databaseServers", List.of(map("source", "pg", "personalRoles", List.of("ann"))));
        for (String any : List.of("E1", "E2", "E9")) {
            World w = world(any);
            for (World x : List.of(w, without)) {
                x.accounts.clear();
                x.accounts.add(World.account("u", true, World.definitive(E1)));
                x.accounts.add(World.account("nobody", true, World.without(Facts.Link.NO_IDENTIFIER)));
                x.declarations.remove("accountsWithoutPerson");
                x.peopleOf("ad");
            }
            assertThat(w.evaluate().assessments().stream().filter(a -> !a.object().equals(ANN)).toList())
                    .isEqualTo(without.evaluate().assessments().stream().filter(a -> !a.object().equals(ANN)).toList());
        }
    }

    // --- What becomes of a finding -------------------------------------------------------------------------

    private static Change after(World before, World now) {
        Evaluation e = before.evaluate();
        Open open = Open.of(only(before));
        return Comparison.compare(e.evaluatedAt(), List.of(open), now.evaluate()).stream().filter(t -> t.key().equals(open.key()))
                .findFirst().orElseThrow().change();
    }

    @Test
    void theLifeOfAFinding() {
        World left = world(person(Employment.TERMINATED, Standing.CURRENT));
        World back = world(person(Employment.ACTIVE, Standing.CURRENT));
        World gone = world(person(Employment.TERMINATED, Standing.NOT_OBSERVED));
        World partial = world(person(Employment.TERMINATED, Standing.CURRENT));
        partial.spoil("hr", "hr.employee", true, "coverage-partial");
        World noLogin = world("E7");
        noLogin.loginRoles.set(0, role("16384", "ann", false));
        World nobodys = world("E7");
        nobodys.declarations.put("databaseServers", List.of(map("source", "pg", "personalRoles", List.of())));
        World disabled = world(person(Employment.ACTIVE, Standing.CURRENT));
        disabled.rule(Rule.G02, false, null);
        World nameOnly = world("E7");
        nameOnly.declarations.put("databaseServers", List.of(map("source", "pg", "personalRoles", List.of("ann"))));
        assertThat(after(left, left)).isEqualTo(Change.UNCHANGED);
        assertThat(after(left, back)).isEqualTo(Change.CLOSED_COMPLIANT);
        assertThat(after(left, noLogin)).isEqualTo(Change.CLOSED_COMPLIANT);
        assertThat(after(left, gone)).isEqualTo(Change.CHANGED);
        assertThat(after(left, partial)).isEqualTo(Change.NOT_VERIFIABLE);
        assertThat(after(left, disabled)).isEqualTo(Change.NOT_VERIFIABLE);
        assertThat(after(left, world("E2"))).as("another person who left").isEqualTo(Change.CHANGED);
        assertThat(after(left, nobodys)).as("no longer declared: the same finding, another problem").isEqualTo(Change.CHANGED);
        assertThat(only(nobodys).detail()).isEqualTo(new NoValidOwner(OwnerProblem.NOT_DECLARED, Optional.empty()));
        // The document no longer says whose it is: a known limit, the author decides (R-08).
        assertThat(after(left, nameOnly)).isEqualTo(Change.CLOSED_COMPLIANT);
    }

    @Test
    void anExceptionCoversOnePersonAndOneProblem() {
        World left = world(person(Employment.TERMINATED, Standing.CURRENT));
        Finding f = only(left);
        left.accept(f, "2027-01-01T00:00:00Z");
        assertThat(only(left).acceptance()).isPresent();
        World gone = world(person(Employment.TERMINATED, Standing.NOT_OBSERVED));
        gone.accept(f, "2027-01-01T00:00:00Z");
        assertThat(only(gone).acceptance()).isEmpty();
        World other = world("E2");
        other.accept(f, "2027-01-01T00:00:00Z");
        assertThat(only(other).acceptance()).isEmpty();
    }

    /** One problem with two severities: between two evaluations HR may say that the person left, and drop the record again. */
    @Test
    void anExceptionForAMissingRecordDoesNotCoverSomebodyWhoLeft() {
        World missing = world(person(Employment.ACTIVE, Standing.NOT_OBSERVED));
        World left = world(person(Employment.TERMINATED, Standing.NOT_OBSERVED));
        Finding accepted = only(missing);
        missing.accept(accepted, "2027-01-01T00:00:00Z");
        left.accept(accepted, "2027-01-01T00:00:00Z");
        assertThat(only(missing).acceptance()).isPresent();
        assertThat(only(left).severity()).isEqualTo(Severity.HIGH);
        assertThat(only(left).acceptance()).isEmpty();
        assertThat(after(missing, left)).isEqualTo(Change.CHANGED);
    }

    @Test
    void theSeverityOfTheRuleHoldsForAll() {
        for (String any : List.of("E2", "E9")) {
            World w = world(any);
            w.rule(Rule.G02, true, Severity.LOW);
            assertThat(only(w).severity()).isEqualTo(Severity.LOW);
        }
    }

    @Test
    void aFindingAboutAPersonNeedsACompleteReadingOfHr() {
        Finding f = only(world("E2"));
        Coverage hr = f.coverage().stream().filter(c -> c.source().equals("hr")).findFirst().orElseThrow();
        Coverage pg = f.coverage().stream().filter(c -> c.source().equals("pg")).findFirst().orElseThrow();
        Coverage bad = new Coverage("hr", "source", "hr.employee", hr.runId(), codes("coverage-partial"), Set.of());
        for (List<Coverage> wrong : List.of(List.<Coverage>of(), List.of(pg), List.of(pg, bad), List.of(pg, hr, bad))) {
            assertThatThrownBy(() -> new Finding(f.key(), f.rule(), f.severity(), f.object(), f.detail(), f.condition(), f.evidence(), wrong,
                    f.qualifications(), f.acceptance())).isInstanceOf(IllegalArgumentException.class);
        }
    }

    /** Generated servers with a known truth: no false answer, whatever the order. */
    @Test
    void generatedServers() {
        String[] employees = {"E1", "E2", "E3", "E4", "E5", "E9"};
        int[] found = new int[3];
        for (int seed = 0; seed < 3000; seed++) {
            Random r = new Random(20261227L + seed);
            World w = new World();
            w.server();
            w.people.add(new Person(employee("E4"), Employment.ACTIVE, observed("source", Standing.NOT_OBSERVED, Age.STALE)));
            w.people.add(new Person(employee("E5"), Employment.TERMINATED, observed("source", Standing.QUALIFIED, Age.STALE, "evidence-stale")));
            boolean complete = r.nextInt(4) > 0;
            if (!complete) {
                w.spoil("hr", "hr.employee", r.nextBoolean(), "coverage-partial");
            }
            List<String> expected = new ArrayList<>();
            for (int i = 0; i < 6; i++) {
                boolean login = r.nextInt(4) > 0;
                String person = employees[r.nextInt(employees.length)];
                w.personal("r" + i, person);
                w.loginRoles.add(role("" + i, "r" + i, login));
                PersonProblem p = switch (person) {
                    case "E2" -> PersonProblem.PERSON_TERMINATED;
                    case "E4" -> PersonProblem.PERSON_NO_LONGER_IN_HR;
                    case "E9" -> PersonProblem.UNKNOWN_PERSON;
                    default -> null;
                };
                if (login && complete && p != null) {
                    expected.add(i + " " + p + " " + person);
                    found[p.ordinal()]++;
                }
            }
            assertThat(findings(w.shuffled(seed).evaluate(), Rule.G02)).as("seed " + seed).extracting(f -> {
                PersonalRoleWithoutPerson d = (PersonalRoleWithoutPerson) f.detail();
                return f.object().nativeId() + " " + d.problem() + " " + d.declaredPerson().nativeId();
            }).containsExactlyInAnyOrderElementsOf(expected);
        }
        assertThat(IntStream.of(found)).allMatch(n -> n > 1000);
    }

    // --- The document --------------------------------------------------------------------------------------

    private static void refused(String code, String path, Object... roles) {
        World w = world("E1");
        w.owner(ANN, "", "app", "E1");
        w.declarations.put("databaseServers", List.of(map("source", "pg", "personalRoles", Arrays.asList(roles))));
        InvalidDeclarationsException e = catchThrowableOfType(InvalidDeclarationsException.class, () -> Declarations.decode(w.declarations));
        assertThat(e).as(code + " " + path).isNotNull();
        assertThat(List.of(e.code(), e.path())).isEqualTo(List.of(code, path));
    }

    @Test
    void theDocumentIsReadStrictly() {
        String at = "$.databaseServers[0].personalRoles[0]";
        refused("missing-key", at + ".person", map("name", "ann"));
        refused("missing-key", at + ".name", map("person", "E1"));
        refused("unknown-key", at, map("name", "ann", "person", "E1", "reason", "x"));
        refused("invalid-text", at + ".name", map("name", "", "person", "E1"));
        refused("invalid-text", at + ".person", map("name", "ann", "person", " E1"));
        refused("invalid-text", at + ".person", map("name", "ann", "person", 7));
        refused("invalid-text", at, 7);
        refused("invalid-text", at, List.of("ann"));
        String second = "$.databaseServers[0].personalRoles[1]";
        refused("duplicate", second, map("name", "ann", "person", "E1"), map("name", "ann", "person", "E1"));
        refused("duplicate", second, map("name", "ann", "person", "E1"), map("name", "ann", "person", "E2"));
        refused("duplicate", second, "ann", map("name", "ann", "person", "E1"));
        refused("duplicate", second, map("name", "ann", "person", "E1"), "ann");
        refused("role-declared-twice", "$.nonHumanOwners[0]", map("name", "app", "person", "E1"));
    }

    @Test
    void aDocumentOfBeforeIsTheSame() {
        World w = new World();
        w.server("ann");
        // Computed by the code of before the person could be named.
        assertThat(Declarations.decode(w.declarations).digest()).isEqualTo("04477b7fc19070ef3c9568435dc09e0eec1ec6ddf9ccc4b4363bfe4e13fcc793");
        World named = new World();
        named.server();
        named.personal("ann", "E1");
        assertThat(Declarations.decode(named.declarations).digest()).isNotEqualTo("04477b7fc19070ef3c9568435dc09e0eec1ec6ddf9ccc4b4363bfe4e13fcc793");
        World other = new World();
        other.server();
        other.personal("ann", "E2");
        assertThat(Declarations.decode(other.declarations).digest()).isNotEqualTo(Declarations.decode(named.declarations).digest());
    }
}
