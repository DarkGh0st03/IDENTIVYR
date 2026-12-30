package io.identivyr.governance;

import static io.identivyr.governance.World.E2;
import static io.identivyr.governance.World.VIEW;
import static io.identivyr.governance.World.account;
import static io.identivyr.governance.World.assessment;
import static io.identivyr.governance.World.binding;
import static io.identivyr.governance.World.codes;
import static io.identivyr.governance.World.current;
import static io.identivyr.governance.World.definitive;
import static io.identivyr.governance.World.findings;
import static io.identivyr.governance.World.group;
import static io.identivyr.governance.World.map;
import static io.identivyr.governance.World.observed;
import static io.identivyr.governance.World.robot;
import static io.identivyr.governance.World.role;
import static io.identivyr.governance.World.sa;
import static io.identivyr.governance.World.user;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatIllegalArgumentException;
import static org.assertj.core.api.Assertions.catchThrowableOfType;

import io.identivyr.access.EntityRef;
import io.identivyr.access.Reason;
import io.identivyr.governance.Comparison.Change;
import io.identivyr.governance.Comparison.Open;
import io.identivyr.governance.Assessment.Outcome;
import io.identivyr.governance.Facts.Coverage;
import io.identivyr.governance.Facts.Employment;
import io.identivyr.governance.Facts.Group;
import io.identivyr.governance.Facts.LoginRole;
import io.identivyr.governance.Facts.Person;
import io.identivyr.governance.Finding.ControlNotEvaluable;
import io.identivyr.governance.Finding.Evidence;
import io.identivyr.governance.Finding.NoValidOwner;
import io.identivyr.governance.Finding.OwnerProblem;
import io.identivyr.governance.Observed.Age;
import io.identivyr.governance.Observed.Standing;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Random;
import java.util.function.Consumer;
import org.junit.jupiter.api.Test;

/** G02 on the login roles of PostgreSQL (ADR-051 §15, FR-029, FR-081). */
class LoginRolesTest {

    private static final EntityRef APP = role("16384");

    private static World with(LoginRole role, String... personal) {
        World w = new World();
        w.server(personal);
        w.loginRoles.add(role);
        return w;
    }

    private static World app(String... personal) {
        return with(role("16384", "app", true), personal);
    }

    private static void own(World w, String name, String owner) {
        w.owner(APP, "", name, owner);
    }

    private static void assertOutcome(World w, Outcome outcome, String... reasons) {
        Evaluation e = w.evaluate();
        Assessment a = assessment(e, Rule.G02, APP);
        assertThat(a.outcome()).isEqualTo(outcome);
        if (outcome != Outcome.VIOLATION) {
            assertThat(a.reasons()).extracting(Reason::code).containsExactlyInAnyOrder(reasons);
        }
        assertThat(findings(e, Rule.G02)).hasSize(outcome == Outcome.VIOLATION ? 1 : 0);
        assertThat(findings(e, Rule.G05)).hasSize(outcome == Outcome.NOT_EVALUABLE ? 1 : 0);
    }

    @Test
    void aRoleThatNobodyAnswersForIsAFinding() {
        Finding f = findings(app().evaluate(), Rule.G02).getFirst();
        assertThat(f.object()).isEqualTo(APP);
        assertThat(f.severity()).isEqualTo(Severity.MEDIUM);
        assertThat(f.detail()).isEqualTo(new NoValidOwner(OwnerProblem.NOT_DECLARED, Optional.empty()));
        // It does not say that the role is non-human: nobody knows.
        assertThat(f.evidence()).singleElement().satisfies(e -> {
            assertThat(e.role()).isEqualTo("role");
            assertThat(e.values()).isEqualTo(Map.of("can_login", "true"));
        });
        assertThat(f.key()).isEqualTo(FindingKey.of(Rule.G02, APP, null));
    }

    @Test
    void everyOutcomeOfAnOwner() {
        World w = app();
        own(w, "app", "E1");
        assertOutcome(w, Outcome.COMPLIANT, "owner-employed");
        w = app();
        own(w, "app", "E3");
        assertOutcome(w, Outcome.COMPLIANT, "owner-employed");
        w = app();
        own(w, "app", "E9");
        assertOutcome(w, Outcome.NOT_EVALUABLE, "owner-not-current");
        w = app();
        own(w, "app", "E1");
        w.people.replaceAll(p -> new Person(p.ref(), Employment.UNRECOGNIZED, p.observed()));
        assertOutcome(w, Outcome.NOT_EVALUABLE, "employment-status-not-recognized");
        w = app();
        own(w, "app", "E2");
        assertOutcome(w, Outcome.VIOLATION);
        Finding f = findings(w.evaluate(), Rule.G02).getFirst();
        assertThat(f.detail()).isEqualTo(new NoValidOwner(OwnerProblem.OWNER_TERMINATED, Optional.of(E2)));
        assertThat(f.evidence()).extracting(Evidence::role).containsExactly("role", "owner");
        assertThat(f.condition()).isNotEqualTo(findings(app().evaluate(), Rule.G02).getFirst().condition());
    }

    @Test
    void theTwoAnswersWithoutAnOwnerAreToldApart() {
        assertOutcome(app("app"), Outcome.COMPLIANT, "declared-personal");
        assertOutcome(with(role("16384", "app", false)), Outcome.COMPLIANT, "login-not-allowed");
        // Without a login the declarations are not asked, not even for an owner who left.
        assertOutcome(with(role("16384", "app", false), "app"), Outcome.COMPLIANT, "login-not-allowed");
        World w = with(role("16384", "app", false));
        own(w, "app", "E2");
        assertOutcome(w, Outcome.COMPLIANT, "login-not-allowed");
    }

    /** {@code postgres} has an identifier of the built-in range and can log in: it is judged like any other role. */
    @Test
    void theFirstSuperuserIsJudged() {
        World w = with(role("10", "postgres", true));
        w.loginRoles.add(role("3373", "pg_monitor", false));
        assertThat(findings(w.evaluate(), Rule.G02)).extracting(Finding::object).containsExactly(role("10"));
    }

    @Test
    void namesAreComparedExactly() {
        assertOutcome(app("App"), Outcome.VIOLATION);
        World w = app();
        own(w, "App", "E1");
        assertOutcome(w, Outcome.VIOLATION);
        // Both exist, and one says nothing about the other.
        World both = app("app");
        both.loginRoles.add(role("16385", "App", true));
        assertThat(findings(both.evaluate(), Rule.G02)).extracting(Finding::object).containsExactly(role("16385"));
    }

    @Test
    void theSameNameOnAnotherServerIsAnotherRole() {
        World w = app();
        w.list("databaseServers").add(map("source", "pg2", "personalRoles", List.of("app")));
        w.owner(new EntityRef("pg2", "pg.role", "1"), "", "other", "E1");
        assertThat(findings(w.evaluate(), Rule.G02)).extracting(Finding::object).containsExactly(APP);
    }

    // --- The evidence -------------------------------------------------------------------------------------------

    /** Every state of the observation, for a role that would be a finding and for three that would be compliant. */
    @Test
    void onlyCurrentEvidenceGivesAnAnswer() {
        int cells = 0;
        for (String kind : List.of("undeclared", "owned", "personal", "no-login")) {
            for (Standing standing : Standing.values()) {
                for (Age age : Age.values()) {
                    if (standing == Standing.CURRENT && age != Age.FRESH) {
                        continue;
                    }
                    for (String coverage : List.of("clean", "blocking", "qualifying", "missing")) {
                        Observed o = observed("cluster", standing, age, "some-reason");
                        World w = with(new LoginRole(APP, "app", !kind.equals("no-login"), o), kind.equals("personal") ? new String[] {"app"} : new String[0]);
                        if (kind.equals("owned")) {
                            own(w, "app", "E1");
                        }
                        switch (coverage) {
                            case "missing" -> w.coverage.removeIf(c -> c.source().equals("pg"));
                            case "clean" -> { }
                            default -> w.spoil("pg", "pg.role", coverage.equals("blocking"), "coverage-partial");
                        }
                        Evaluation e = w.evaluate();
                        Outcome expected = standing == Standing.CURRENT ? kind.equals("undeclared") ? Outcome.VIOLATION : Outcome.COMPLIANT
                                : standing == Standing.NOT_OBSERVED && coverage.equals("clean") ? Outcome.ABSENT : Outcome.NOT_EVALUABLE;
                        String cell = kind + " " + standing + " " + age + " " + coverage;
                        assertThat(assessment(e, Rule.G02, APP).outcome()).as(cell).isEqualTo(expected);
                        assertThat(findings(e, Rule.G02)).as(cell).hasSize(expected == Outcome.VIOLATION ? 1 : 0);
                        // The control on the server is healthy only if it saw everything.
                        boolean healthy = coverage.equals("clean") && expected != Outcome.NOT_EVALUABLE;
                        assertThat(assessment(e, Rule.G05, GovernanceRules.control(Rule.G02, "pg")).outcome()).as(cell)
                                .isEqualTo(healthy ? Outcome.COMPLIANT : Outcome.VIOLATION);
                        cells++;
                    }
                }
            }
        }
        assertThat(cells).isEqualTo(4 * 13 * 4);
    }

    @Test
    void aServerThatWasNeverReadIsNotClean() {
        World w = new World();
        w.server();
        assertThat(w.evaluate().findings()).isEmpty();
        w.coverage.removeIf(c -> c.source().equals("pg"));
        Finding f = findings(w.evaluate(), Rule.G05).getFirst();
        assertThat(f.object()).isEqualTo(GovernanceRules.control(Rule.G02, "pg"));
        assertThat(((ControlNotEvaluable) f.detail()).coverageProblems()).containsExactly(new Reason("coverage-not-reported", "pg/pg.role"));
        w.coverage.add(new Coverage("pg", "cluster", "pg.role", null, codes("coverage-not-recorded"), codes()));
        assertThat(((ControlNotEvaluable) findings(w.evaluate(), Rule.G05).getFirst().detail()).coverageProblems())
                .containsExactly(Reason.of("coverage-not-recorded"));
        // The tables of the server are not looked at.
        World tables = app("app");
        tables.coverage.add(new Coverage("pg", "schema:a.b", "pg.table", null, codes("coverage-failed"), codes()));
        assertThat(tables.evaluate().findings()).isEmpty();
    }

    // --- What becomes of a finding ------------------------------------------------------------------------------

    private static Change after(World before, World now) {
        Evaluation e = before.evaluate();
        List<Open> open = findings(e, Rule.G02).stream().map(f -> new Open(f.key(), f.condition())).toList();
        assertThat(open).hasSize(1);
        return Comparison.compare(e.evaluatedAt(), open, now.evaluate()).stream().filter(t -> t.key().equals(open.getFirst().key()))
                .findFirst().orElseThrow().change();
    }

    @Test
    void aFindingClosesOnlyOnPositiveEvidence() {
        World owned = app();
        own(owned, "app", "E1");
        World left = app();
        own(left, "app", "E2");
        World disabled = app("app");
        disabled.rule(Rule.G02, false, null);
        World unlisted = new World();
        World gone = with(new LoginRole(APP, "app", true, observed("cluster", Standing.NOT_OBSERVED, Age.FRESH)));
        World partial = with(new LoginRole(APP, "app", true, observed("cluster", Standing.NOT_OBSERVED, Age.FRESH)));
        partial.spoil("pg", "pg.role", true, "coverage-partial");
        assertThat(after(app(), app())).isEqualTo(Change.UNCHANGED);
        assertThat(after(app(), owned)).isEqualTo(Change.CLOSED_COMPLIANT);
        assertThat(after(app(), app("app"))).isEqualTo(Change.CLOSED_COMPLIANT);
        assertThat(after(app(), with(role("16384", "app", false)))).isEqualTo(Change.CLOSED_COMPLIANT);
        assertThat(after(app(), left)).isEqualTo(Change.CHANGED);
        assertThat(after(app(), gone)).isEqualTo(Change.CLOSED_ABSENT);
        assertThat(after(app(), partial)).isEqualTo(Change.NOT_VERIFIABLE);
        assertThat(after(app(), disabled)).isEqualTo(Change.NOT_VERIFIABLE);
        assertThat(after(app(), unlisted)).isEqualTo(Change.NOT_VERIFIABLE);
        for (World closed : List.of(owned, app("app"), with(role("16384", "app", false)))) {
            Assessment a = assessment(closed.evaluate(), Rule.G02, APP);
            assertThat(a.evidence()).anyMatch(x -> x.object().equals(APP) && x.observed().equals(current("cluster")));
            assertThat(a.coverage()).singleElement().matches(c -> c.type().equals("pg.role"));
        }
    }

    /** A known limit (ADR-051): the declaration goes by name. The finding and its exception do not. */
    @Test
    void aRecreatedRoleInheritsTheDeclarationButNotTheException() {
        World again = with(role("20000", "app", true), "app");
        assertThat(findings(again.evaluate(), Rule.G02)).isEmpty();

        Finding old = findings(app().evaluate(), Rule.G02).getFirst();
        World w = with(role("20000", "app", true));
        w.accept(old, "2027-01-01T00:00:00Z");
        Finding f = findings(w.evaluate(), Rule.G02).getFirst();
        assertThat(f.key()).isNotEqualTo(old.key());
        assertThat(f.acceptance()).isEmpty();
    }

    @Test
    void anExceptionCoversItUntilItExpires() {
        Finding f = findings(app().evaluate(), Rule.G02).getFirst();
        World valid = app();
        valid.accept(f, World.NOW.plusNanos(1).toString());
        assertThat(findings(valid.evaluate(), Rule.G02).getFirst().acceptance()).isPresent();
        World expired = app();
        expired.accept(f, World.NOW.toString());
        assertThat(findings(expired.evaluate(), Rule.G02).getFirst().acceptance()).isEmpty();
        World changed = app();
        own(changed, "app", "E2");
        changed.accept(f, World.NOW.plusNanos(1).toString());
        assertThat(findings(changed.evaluate(), Rule.G02).getFirst().acceptance()).isEmpty();
    }

    @Test
    void aDisabledRuleDoesNotLookAtRoles() {
        World w = app();
        w.rule(Rule.G02, false, null);
        Evaluation e = w.evaluate();
        assertThat(e.assessments()).noneMatch(a -> a.object().type().equals("pg.role"));
        Assessment control = assessment(e, Rule.G05, GovernanceRules.control(Rule.G02, "pg"));
        assertThat(control.outcome()).isEqualTo(Outcome.NOT_APPLICABLE);
        assertThat(control.reasons()).containsExactly(Reason.of("rule-disabled"));
    }

    // --- Everything else stays as it was ------------------------------------------------------------------------

    /** One violation of every rule, and one healthy object of most. */
    private static World others() {
        World w = new World();
        w.accounts.add(account("u", true, definitive(E2)));
        w.accounts.add(account("ok", true, definitive(World.E1)));
        w.nonHumans.add(robot("sa1"));
        w.nonHumans.add(robot("sa2"));
        w.owner(World.serviceAccount("sa2"), "a", "sa2", "E1");
        w.bindings.add(binding("rb", VIEW, sa("x")));
        w.groups.add(new Group(group("g"), "Admins", current("subtree:ou=x")));
        w.privileged("Admins");
        w.members.add(List.of(user("u"), group("g")));
        w.spoil("k8s", "k8s.service-account", false, "coverage-partial");
        return w;
    }

    @Test
    void theOtherAnswersDoNotChange() {
        Evaluation without = others().evaluate();
        assertThat(without.findings()).extracting(Finding::rule).containsOnly(Rule.G01, Rule.G02, Rule.G03, Rule.G04, Rule.G05);
        World w = others();
        w.server("person");
        w.loginRoles.addAll(List.of(role("10", "postgres", true), role("16384", "person", true), role("16385", "group", false),
                new LoginRole(role("16386"), "old", true, observed("cluster", Standing.UNKNOWN, Age.STALE, "x"))));
        w.spoil("pg", "pg.role", true, "coverage-partial");
        Evaluation e = w.evaluate();
        assertThat(e.findings().stream().filter(f -> !f.object().source().equals("pg")).toList()).isEqualTo(without.findings());
        assertThat(e.assessments().stream().filter(a -> !a.object().source().equals("pg")).toList()).isEqualTo(without.assessments());
        assertThat(e.findings()).hasSize(without.findings().size() + 2);
        // Listed but empty is as good as absent, except that the document is another one.
        World none = others();
        none.declarations.put("databaseServers", new ArrayList<>());
        assertThat(none.evaluate().findings()).isEqualTo(without.findings());
        assertThat(none.evaluate().assessments()).isEqualTo(without.assessments());
        assertThat(none.evaluate().declarationsDigest()).isNotEqualTo(without.declarationsDigest());
    }

    /** Generated servers with a known truth: no false answer, whatever the order. */
    @Test
    void generatedServers() {
        String[] names = {"a", "A", "b", "app", "App", "postgres"};
        String[] employees = {"E1", "E2", "E3"};
        for (int seed = 0; seed < 3000; seed++) {
            Random r = new Random(20261224L + seed);
            List<String> personal = new ArrayList<>();
            Map<String, String> owner = new java.util.HashMap<>();
            for (String n : names) {
                switch (r.nextInt(3)) {
                    case 0 -> personal.add(n);
                    case 1 -> owner.put(n, employees[r.nextInt(3)]);
                    default -> { }
                }
            }
            World w = new World();
            w.server(personal.toArray(String[]::new));
            owner.forEach((n, e) -> w.owner(APP, "", n, e));
            List<EntityRef> expected = new ArrayList<>();
            for (int i = 0; i < names.length; i++) {
                boolean login = r.nextInt(4) > 0;
                boolean seen = r.nextInt(5) > 0;
                w.loginRoles.add(new LoginRole(role("" + i), names[i], login,
                        seen ? current("cluster") : observed("cluster", Standing.QUALIFIED, Age.STALE, "evidence-stale")));
                boolean answered = personal.contains(names[i]) || owner.containsKey(names[i]) && !owner.get(names[i]).equals("E2");
                if (login && seen && !answered) {
                    expected.add(role("" + i));
                }
            }
            assertThat(findings(w.shuffled(seed).evaluate(), Rule.G02)).as("seed " + seed).extracting(Finding::object)
                    .containsExactlyInAnyOrderElementsOf(expected);
        }
    }

    // --- The document -------------------------------------------------------------------------------------------

    private static void refused(String code, String path, Consumer<World> change) {
        World w = app("person");
        own(w, "app", "E1");
        change.accept(w);
        InvalidDeclarationsException e = catchThrowableOfType(InvalidDeclarationsException.class, () -> Declarations.decode(w.declarations));
        assertThat(e).as(code + " " + path).isNotNull();
        assertThat(List.of(e.code(), e.path())).isEqualTo(List.of(code, path));
    }

    private static void servers(String code, String path, Object... entries) {
        refused(code, path, w -> w.declarations.put("databaseServers", java.util.Arrays.asList(entries)));
    }

    @Test
    void theDocumentIsChecked() {
        Declarations d = Declarations.decode(app("person").declarations);
        assertThat(d.databaseServers()).containsExactly("pg");
        assertThat(Declarations.decode(new World().declarations).databaseServers()).isEmpty();

        String at = "$.databaseServers";
        refused("missing-key", at, w -> w.declarations.put("databaseServers", null));
        refused("not-a-list", at, w -> w.declarations.put("databaseServers", Map.of()));
        refused("unknown-key", "$", w -> w.declarations.put("databaseServer", List.of()));
        servers("not-an-object", at + "[0]", "pg");
        servers("missing-key", at + "[0].personalRoles", map("source", "pg"));
        servers("missing-key", at + "[0].personalRoles", map("source", "pg", "personalRoles", null));
        servers("missing-key", at + "[0].source", map("personalRoles", List.of()));
        servers("unknown-key", at + "[0]", map("source", "pg", "personalRoles", List.of(), "note", "x"));
        servers("invalid-text", at + "[0].source", map("source", " pg", "personalRoles", List.of()));
        servers("not-a-list", at + "[0].personalRoles", map("source", "pg", "personalRoles", "x"));
        servers("invalid-text", at + "[0].personalRoles[1]", map("source", "pg", "personalRoles", List.of("a", "")));
        servers("duplicate", at + "[0].personalRoles[1]", map("source", "pg", "personalRoles", List.of("a", "a")));
        servers("duplicate", at + "[1]", map("source", "pg", "personalRoles", List.of()), map("source", "pg", "personalRoles", List.of("a")));
        for (String taken : List.of("hr", "ad", "k8s")) {
            servers("source-with-two-roles", at + "[0]", map("source", taken, "personalRoles", List.of()));
        }
        // An owner needs a server that is listed, of the right type, and a role that is not a person's.
        servers("outside-perimeter", "$.nonHumanOwners[0]");
        refused("outside-perimeter", "$.nonHumanOwners[0]", w -> w.declarations.remove("databaseServers"));
        refused("outside-perimeter", "$.nonHumanOwners[1]", w -> w.owner(new EntityRef("pg", "pg.database", "1"), "", "x", "E1"));
        refused("outside-perimeter", "$.nonHumanOwners[1]", w -> w.owner(new EntityRef("ad", "pg.role", "1"), "", "x", "E1"));
        refused("outside-perimeter", "$.nonHumanOwners[1]", w -> w.owner(new EntityRef("pg", "ad.user", "1"), "", "x", "E1"));
        refused("unexpected-namespace", "$.nonHumanOwners[1]", w -> w.owner(APP, "public", "x", "E1"));
        refused("duplicate", "$.nonHumanOwners[1]", w -> own(w, "app", "E3"));
        refused("role-declared-twice", "$.nonHumanOwners[1]", w -> own(w, "person", "E1"));
        // Another spelling is another role.
        World spelled = app("person");
        own(spelled, "Person", "E1");
        Declarations.decode(spelled.declarations);
    }

    @Test
    void aFactOutsideThePerimeterIsRefused() {
        World unlisted = new World();
        unlisted.loginRoles.add(new LoginRole(new EntityRef("ad", "pg.role", "1"), "x", true, current("cluster")));
        assertThatIllegalArgumentException().isThrownBy(unlisted::evaluate).withMessageContaining("perimeter");
        World other = app();
        other.loginRoles.add(new LoginRole(new EntityRef("pg", "pg.database", "1"), "x", true, current("cluster")));
        assertThatIllegalArgumentException().isThrownBy(other::evaluate).withMessageContaining("perimeter");
        World twice = app();
        twice.loginRoles.add(role("16384", "app", true));
        assertThatIllegalArgumentException().isThrownBy(twice::facts).withMessageContaining("twice");
        World w = app();
        assertThatIllegalArgumentException().isThrownBy(() -> new Facts(World.NOW, "c", Map.of("hr", "1", "ad", "1", "k8s", "1"), List.of(),
                List.of(), List.of(), w.loginRoles, List.of(), List.of(), List.of())).withMessageContaining("epoch");
    }
}
