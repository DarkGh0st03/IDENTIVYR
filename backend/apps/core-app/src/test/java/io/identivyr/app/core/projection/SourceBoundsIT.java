package io.identivyr.app.core.projection;

import static io.identivyr.app.core.projection.GovernanceEvaluatorIT.NS;
import static io.identivyr.app.core.projection.GovernanceEvaluatorIT.OU;
import static io.identivyr.app.core.projection.GovernanceEvaluatorIT.guid;
import static io.identivyr.app.core.projection.ProjectionLab.grant;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.identivyr.access.EntityRef;
import io.identivyr.access.Reason;
import io.identivyr.app.core.access.SourceLoader.Bounds;
import io.identivyr.app.core.governance.GovernanceEvaluator;
import io.identivyr.app.core.governance.GovernanceEvaluator.Evaluated;
import io.identivyr.app.core.governance.GovernanceHistory;
import io.identivyr.app.core.governance.OneLoad;
import io.identivyr.app.core.governance.OwnersReport;
import io.identivyr.app.core.persistence.PlatformTestDatabase;
import io.identivyr.app.core.remediation.GovernanceFindings;
import io.identivyr.app.core.projection.GovernanceEvaluatorIT.Enterprise;
import io.identivyr.app.core.projection.ProjectionLab.Run;
import io.identivyr.governance.Assessment;
import io.identivyr.governance.Assessment.Outcome;
import io.identivyr.governance.Comparison;
import io.identivyr.governance.Comparison.Change;
import io.identivyr.governance.Comparison.Open;
import io.identivyr.governance.Declarations;
import io.identivyr.governance.Evaluation;
import io.identivyr.governance.Finding;
import io.identivyr.governance.OwnerRegister;
import io.identivyr.governance.Rule;
import io.identivyr.identity.EvaluationRefusedException;
import io.identivyr.identity.IdentityConfiguration;
import io.identivyr.identity.IdentityConfiguration.CorrelationRule;
import io.identivyr.identity.IdentityConfiguration.EvaluationBounds;
import io.identivyr.observation.CoverageStatus;
import java.sql.SQLException;
import java.time.Duration;
import java.util.EnumSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Random;
import java.util.Set;
import java.util.stream.Collectors;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

/** The bounds of an evaluation hold source by source: what depends on a source beyond one is not evaluable, the rest is judged. */
class SourceBoundsIT {

    /** Its own database: one test needs the history of the installation. */
    private static final PlatformTestDatabase DB = PlatformTestDatabase.dedicated();
    private static final Bounds WIDE = GovernanceEvaluatorIT.BOUNDS;
    private static final int STEPS = 1_000_000;
    private static final int MANY = 120;

    @AfterAll
    static void stop() {
        DB.close();
    }

    /** People, two directories, a cluster and a PostgreSQL server, with an open finding of every rule. */
    private static final class Company {

        final Enterprise x = new Enterprise(new ProjectionLab(DB));
        final String ad2 = ProjectionLab.key("ad");
        final String pg = ProjectionLab.key("pg");
        /** The source that holds many more objects than it needs. */
        String large = "";
        CoverageStatus users = CoverageStatus.COMPLETE;

        Company() {
            for (String ad : List.of(x.ad, ad2)) {
                x.lab.configure(ad, ad, "active-directory", "dom-" + ad, grant(OU, List.of("ad.user", "ad.computer", "ad.group"),
                        List.of("ad.member-of", "ad.primary-group")));
                x.privileged.add(Map.of("source", ad, "name", "admins", "members", List.of(Map.of("type", "ad.user", "name", "login-ann"))));
            }
            x.lab.configure(pg, "pg-1", "postgresql", "system", grant("cluster", List.of("pg.role"), List.of()));
            x.wholeCluster(Enterprise.clusterApproval("wide-gone", "view", "sa-ok"));
            x.accountsWithoutPerson = List.of(Map.of("source", x.ad, "allowed", List.of()), Map.of("source", ad2, "allowed", List.of()));
            x.incompatibleGroups = List.of(pair("one", x.ad, x.ad), pair("two", ad2, ad2), pair("across", x.ad, ad2),
                    Map.of("id", "declared", "groups", List.of(Map.of("source", x.ad, "name", "release"), Map.of("source", ad2, "name", "release")),
                            "reason", "r", "approvedBy", "a"));
            // Declared to be nobody's, and its number says whose it is: without the correlation nothing may be concluded from the declaration.
            x.owner(x.ad, "ad.user", "", "login-service", "E1");
            x.databaseServers = List.of(Map.of("source", pg, "personalRoles", List.of("ann")));
            x.serviceAccount("sa-ok").serviceAccount("sa-alone").owner(x.k8s, "k8s.service-account", "a", "sa-ok", "E1");
            x.binding("rb-ok", List.of(Enterprise.subject("sa-ok"))).approve("rb-ok", "sa-ok");
            x.binding("rb-new", List.of(Enterprise.subject("sa-ok"))).approve("rb-gone", "sa-ok");
            x.clusterBinding("crb", "wide-new", "view", List.of(Enterprise.subject("sa-ok")));
        }

        private static Map<String, Object> pair(String id, String one, String other) {
            return Map.of("id", id, "groups", List.of(Map.of("source", one, "name", "admins"), Map.of("source", other, "name", one.equals(other) ? "payments"
                    : "admins")), "reason", "r", "approvedBy", "a");
        }

        Company discover() {
            for (int i = 0; i < MANY && large.equals(x.hr); i++) {
                x.employees.put("F" + i, "active");
            }
            x.hrRun().publish();
            for (String ad : List.of(x.ad, ad2)) {
                Run run = x.lab.run(ad).connectorVersion("0.2.0");
                Map.of("ann", "E1", "eve", "E6", "leaver", "E2", "nobody", "X9", "service", "E3").forEach((name, employee) -> run.observed(OU, "ad.user",
                        guid(name), Map.of("sam_account_name", "login-" + name, "account_disabled", "false", "employee_id", employee,
                                "has_service_principal_name", Boolean.toString(name.equals("service"))))
                        .relationship(OU, "ad.primary-group", "ad.user", guid(name), "ad.group", guid("everybody")));
                for (int i = 0; i < MANY && large.equals(ad); i++) {
                    run.observed(OU, "ad.user", guid("many" + i), Map.of("sam_account_name", "many" + i, "account_disabled", "true",
                            "has_service_principal_name", "false"));
                }
                for (String group : List.of("Admins", "Payments")) {
                    run.observed(OU, "ad.group", guid(group), Map.of("sam_account_name", group))
                            .relationship(OU, "ad.member-of", "ad.user", guid("ann"), "ad.group", guid(group))
                            .relationship(OU, "ad.member-of", "ad.user", guid("eve"), "ad.group", guid(group));
                }
                run.observed(OU, "ad.group", guid("Release"), Map.of("sam_account_name", "Release"))
                        .relationship(OU, "ad.member-of", "ad.user", guid("service"), "ad.group", guid("Release"));
                run.status(OU, "ad.user", users).publish();
            }
            for (int i = 0; i < MANY && large.equals(x.k8s); i++) {
                x.serviceAccount("many" + i);
            }
            x.k8sRun().publish();
            Run server = x.lab.run(pg);
            for (int i = 0; i < (large.equals(pg) ? MANY : 3); i++) {
                server.observed("cluster", "pg.role", Integer.toString(16384 + i), Map.of("name", i == 0 ? "ann" : "app" + i, "can_login",
                        Boolean.toString(i < 3), "predefined", "false"));
            }
            server.publish();
            x.lab.advance(Duration.ofMinutes(5));
            return this;
        }

        List<String> sources() {
            return List.of(x.hr, x.ad, ad2, x.k8s, pg);
        }

        String source(String name) {
            return Map.of("people", x.hr, "directory", x.ad, "other directory", ad2, "cluster", x.k8s, "server", pg).get(name);
        }

        Declarations declarations() {
            return x.declarations(x.hr, List.of(x.ad, ad2), List.of(x.k8s));
        }

        GovernanceEvaluator evaluator(Bounds bounds, EvaluationBounds correlation, int steps) {
            List<CorrelationRule> rules = List.of(x.ad, ad2).stream().map(ad -> new CorrelationRule("number-" + ad, true, true, ad, "ad.user",
                    List.of("employee_id"), x.hr, CorrelationExpectedResultsIT.APPROVAL, IdentityConfiguration.APPROVAL_SCOPE)).toList();
            return new GovernanceEvaluator(x.lab.projection(), new IdentityConfiguration(Optional.of(x.hr), true, rules, correlation), bounds, steps);
        }

        Evaluated evaluate(Bounds bounds, EvaluationBounds correlation, int steps) {
            return evaluator(bounds, correlation, steps).evaluate(declarations());
        }

        Evaluated evaluate(Bounds bounds) {
            return evaluate(bounds, EvaluationBounds.laboratory(), STEPS);
        }
    }

    private static Bounds items(int max) {
        return new Bounds(10, max, 1000, 50, Duration.ofMinutes(1));
    }

    /** Laboratory bounds, with these on the people and on the accounts. */
    private static EvaluationBounds correlation(int anchors, int principals) {
        EvaluationBounds b = EvaluationBounds.laboratory();
        return new EvaluationBounds(b.maxSources(), b.maxObjectsScanned(), b.maxRelationshipsScanned(), anchors, principals, b.maxClaims(),
                b.maxResultEntries(), b.maxNestedEntries(), b.maxEvaluationTime(), b.pageSize());
    }

    /** Every open finding is as it was or not verifiable, never closed; and the only new ones say what cannot be judged. */
    private static Set<Change> onlyWeaker(Evaluation before, Evaluation now) {
        Map<String, Finding> findings = now.findings().stream().collect(Collectors.toMap(f -> f.key().value(), f -> f));
        Set<Change> seen = EnumSet.noneOf(Change.class);
        for (Comparison.Transition t : Comparison.compare(before.evaluatedAt(), before.findings().stream().map(Open::of).toList(), now)) {
            Finding f = findings.get(t.key().value());
            if (f != null && f.rule() == Rule.G05) {
                assertThat(t.change()).as(f.object().toString()).isIn(Change.NEW, Change.CHANGED, Change.UNCHANGED);
            } else {
                assertThat(t.change()).as("%s", f == null ? t.key() : f.object()).isIn(Change.UNCHANGED, Change.NOT_VERIFIABLE);
                seen.add(t.change());
            }
        }
        return seen;
    }

    /** The answers about the objects of a source, without those of the rules named. */
    private static List<Assessment> about(Evaluation e, String source, Rule... without) {
        return e.assessments().stream().filter(a -> a.object().source().equals(source) && !List.of(without).contains(a.rule())).toList();
    }

    private static List<Assessment> withoutPairs(Evaluation e, String source) {
        return about(e, source, Rule.G07).stream().filter(a -> !a.object().nativeId().equals(Rule.G07.name())).toList();
    }

    private static Set<Reason> controlProblems(Evaluation e, Rule rule, String source) {
        return e.findings().stream().filter(f -> f.object().equals(new EntityRef(source, "governance.control", rule.name())))
                .flatMap(f -> ((Finding.ControlNotEvaluable) f.detail()).coverageProblems().stream()).collect(Collectors.toSet());
    }

    @Test
    @DisplayName("Within the bounds the answers are those of one load and one correlation of everything")
    void withinTheBounds() {
        Company c = new Company().discover();
        Evaluated e = c.evaluate(WIDE);
        assertThat(e.overBound()).isEmpty();
        assertThat(e.evaluation()).isEqualTo(OneLoad.evaluate(c.evaluator(WIDE, EvaluationBounds.laboratory(), STEPS), c.declarations()));
        c.x.lab.configure(ProjectionLab.key("undeclared"), "undeclared-1", "postgresql", "system", grant("cluster", List.of("pg.role"), List.of()));
        OwnersReport.Report saved = c.evaluate(WIDE).owners();
        OwnersReport.Report report = OwnersReport.report(c.evaluator(WIDE, EvaluationBounds.laboratory(), STEPS), c.declarations(), Optional.empty());
        assertThat(saved.whole()).as("the register of the report").isEqualTo(report.whole());
        assertThat(saved.notDeclared()).isEqualTo(report.notDeclared()).isNotEmpty();
        assertThat(e.evaluation().findings().stream().map(Finding::rule).collect(Collectors.toSet())).as("the company has a finding of every rule")
                .contains(Rule.G01, Rule.G02, Rule.G03, Rule.G04, Rule.G06, Rule.G07);
        for (String source : c.sources().subList(1, 5)) {
            assertThat(e.evaluation().findings()).as(source).anyMatch(f -> f.object().source().equals(source) && f.rule() != Rule.G05);
        }
        c.users = CoverageStatus.PARTIAL;
        c.discover();
        assertThat(c.evaluate(WIDE).evaluation()).isEqualTo(OneLoad.evaluate(c.evaluator(WIDE, EvaluationBounds.laboratory(), STEPS), c.declarations()));

        for (int seed = 0; seed < 12; seed++) {
            Enterprise x = random(new Random(seed));
            assertThat(x.evaluate()).as("seed " + seed)
                    .isEqualTo(OneLoad.evaluate(new GovernanceEvaluator(x.lab.projection(), x.identity(), WIDE), x.declarations()));
        }
    }

    private static Enterprise random(Random r) {
        Enterprise x = new Enterprise(new ProjectionLab(DB));
        for (int run = 0; run < 2; run++) {
            for (int i = 0; i < 12; i++) {
                x.users.remove("u" + i);
                if (r.nextInt(4) > 0) {
                    x.user("u" + i, r.nextInt(5) == 0 ? "-" : "E" + (1 + r.nextInt(8)), "account_disabled", Boolean.toString(r.nextInt(4) == 0));
                }
                x.serviceAccounts.remove("s" + i);
                if (r.nextBoolean()) {
                    x.serviceAccount("s" + i);
                }
            }
            x.employees.put("E" + (1 + r.nextInt(8)), r.nextBoolean() ? "terminated" : "active");
            x.binding("b" + run, List.of(Enterprise.subject("s1")));
            x.discover();
        }
        return x;
    }

    @ParameterizedTest(name = "{0}")
    @DisplayName("A source with too many items: what depends on it is not verifiable, the others are judged, nothing closes")
    @ValueSource(strings = {"people", "directory", "other directory", "cluster", "server"})
    void oneSourceWithTooManyItems(String which) {
        Company c = new Company();
        c.large = c.source(which);
        c.discover();
        Evaluation all = c.evaluate(WIDE).evaluation();
        Evaluated e = c.evaluate(items(MANY));
        assertThat(e.overBound()).isEqualTo(!which.equals("people") ? Map.of(c.large, Set.of("too-many-items"))
                : Map.of(c.large, Set.of("too-many-items"), c.x.ad, Set.of("people-left-out"), c.ad2, Set.of("people-left-out")));
        assertThat(onlyWeaker(all, e.evaluation())).containsExactlyInAnyOrder(Change.UNCHANGED, Change.NOT_VERIFIABLE);
        assertThat(about(e.evaluation(), c.large, Rule.G05, Rule.G03, Rule.G04)).as("nothing is said about its objects").isEmpty();
        assertThat(about(e.evaluation(), c.large, Rule.G05)).allMatch(a -> a.outcome() == Outcome.NOT_EVALUABLE);
        for (Rule rule : all.assessments().stream().filter(a -> a.rule() == Rule.G05 && a.object().source().equals(c.large))
                .map(a -> Rule.valueOf(a.object().nativeId())).toList()) {
            assertThat(controlProblems(e.evaluation(), rule, c.large)).as(rule.name()).contains(new Reason("source-over-bound", "too-many-items"));
        }
        if (!which.equals("people")) {
            for (String other : c.sources()) {
                if (!other.equals(c.large)) {
                    // Whether a person is in two groups can depend on the other directory, and so can the control of that rule.
                    assertThat(withoutPairs(e.evaluation(), other)).as(other).isEqualTo(withoutPairs(all, other));
                }
            }
        }
        ownersSayWhatIsMissing(c, e.owners().whole(), c.evaluate(WIDE).owners().whole());
        // Once it is within the bound again, everything is as before.
        assertThat(c.evaluate(WIDE).evaluation()).isEqualTo(all);
        assertThat(onlyWeaker(all, c.evaluate(WIDE).evaluation())).containsExactly(Change.UNCHANGED);

        c.x.lab.run(c.large).open();
        assertThat(c.evaluate(items(MANY)).inProgress()).as("what is on its way is said of a source that is left out too")
                .singleElement().satisfies(r -> assertThat(r.source()).isEqualTo(c.large));
    }

    /** The register that is saved (UIR-003): what was not read is neither listed nor called absent, and the source says why. */
    private static void ownersSayWhatIsMissing(Company c, OwnerRegister now, OwnerRegister all) {
        OwnerRegister.SourceReading reading = now.sources().stream().filter(s -> s.source().equals(c.large)).findFirst().orElseThrow();
        assertThat(reading.reading()).isEqualTo(OwnerRegister.Reading.NOT_COMPLETE);
        assertThat(reading.problems()).contains(new Reason("source-over-bound", "too-many-items"));
        assertThat(now.entries()).noneMatch(i -> i.ref().source().equals(c.large));
        assertThat(now.withoutIdentity()).filteredOn(d -> d.source().equals(c.large))
                .allMatch(d -> d.why() == OwnerRegister.Unmatched.SOURCE_NOT_COMPLETELY_READ);
        if (c.large.equals(c.x.hr)) {
            assertThat(now.entries()).hasSameSizeAs(all.entries()).noneMatch(i -> i.outcome().equals(Optional.of(Outcome.COMPLIANT)) && i.owner().isPresent());
        } else {
            assertThat(now.entries()).isEqualTo(all.entries().stream().filter(i -> !i.ref().source().equals(c.large)).toList());
        }
        if (c.large.equals(c.x.k8s)) {
            assertThat(now.withoutIdentity()).as("an owner is declared").anyMatch(d -> d.name().equals("sa-ok"));
        }
    }

    @Test
    @DisplayName("The people make no room for another source, also when they are the largest: what grew is left out")
    void thePeopleStay() {
        Company c = new Company();
        c.large = c.x.hr;
        for (int i = 0; i < MANY - 40; i++) {
            c.x.serviceAccount("grown" + i);
        }
        c.discover();
        Evaluation all = c.evaluate(WIDE).evaluation();
        Evaluated e = c.evaluate(items(MANY + 60));
        assertThat(e.overBound()).isEqualTo(Map.of(c.x.k8s, Set.of("too-many-items")));
        assertThat(onlyWeaker(all, e.evaluation())).containsExactlyInAnyOrder(Change.UNCHANGED, Change.NOT_VERIFIABLE);
        for (String other : List.of(c.x.hr, c.x.ad, c.ad2, c.pg)) {
            assertThat(about(e.evaluation(), other)).as(other).isEqualTo(about(all, other));
        }
    }

    @Test
    @DisplayName("Too many coverage entries: the source with most of them is left out, and none of its entries supports anything")
    void tooManyCoverageEntries() {
        Company c = new Company().discover();
        Evaluation all = c.evaluate(WIDE).evaluation();
        int entries = c.sources().stream().mapToInt(s -> c.x.lab.coverage(s).size()).sum();
        assertThat(c.evaluate(new Bounds(10, 1000, entries, 50, Duration.ofMinutes(1))).overBound()).isEmpty();
        Evaluated e = c.evaluate(new Bounds(10, 1000, entries - 1, 50, Duration.ofMinutes(1)));
        assertThat(e.overBound()).isEqualTo(Map.of(c.x.k8s, Set.of("too-many-coverage-entries")));
        assertThat(onlyWeaker(all, e.evaluation())).contains(Change.NOT_VERIFIABLE);
        // Both approvals that are not there were findings: with an entry that still looks clean they would be again.
        assertThat(e.evaluation().assessments().stream().filter(a -> a.rule() == Rule.G03)).hasSize(3).allMatch(a -> a.outcome() == Outcome.NOT_EVALUABLE);
    }

    @Test
    @DisplayName("A directory that cannot be correlated: its accounts may be anybody's, and the other directory is judged")
    void oneDirectoryBeyondTheCorrelation() {
        Company c = new Company();
        c.large = c.x.ad;
        c.discover();
        Evaluation all = c.evaluate(WIDE).evaluation();
        Evaluated e = c.evaluate(WIDE, correlation(1000, MANY), STEPS);
        assertThat(e.overBound()).isEqualTo(Map.of(c.x.ad, Set.of("max-principals")));
        assertThat(onlyWeaker(all, e.evaluation())).containsExactlyInAnyOrder(Change.UNCHANGED, Change.NOT_VERIFIABLE);
        for (Rule rule : List.of(Rule.G02, Rule.G04)) {
            assertThat(e.evaluation().assessments().stream().filter(a -> a.rule() == rule).toList()).as("%s needs no person of the account", rule)
                    .isEqualTo(all.assessments().stream().filter(a -> a.rule() == rule).toList());
        }
        for (String other : List.of(c.ad2, c.x.k8s, c.pg)) {
            assertThat(about(e.evaluation(), other)).isEqualTo(about(all, other));
        }
        assertThat(c.x.assessment(e.evaluation(), Rule.G01, c.x.ad, "ad.user", guid("leaver")).reasons())
                .contains(new Reason("correlation-over-bound", "max-principals"));
        assertThat(c.x.assessment(e.evaluation(), Rule.G01, c.ad2, "ad.user", guid("leaver")).outcome()).isEqualTo(Outcome.VIOLATION);

        Evaluated nobody = c.evaluate(WIDE, correlation(1, 1000), STEPS);
        assertThat(nobody.overBound()).isEqualTo(Map.of(c.x.ad, Set.of("max-anchors"), c.ad2, Set.of("max-anchors")));
        assertThat(onlyWeaker(all, nobody.evaluation())).contains(Change.UNCHANGED, Change.NOT_VERIFIABLE);
        assertThat(about(nobody.evaluation(), c.pg)).isEqualTo(about(all, c.pg));
    }

    @Test
    @DisplayName("A correlation that is not configured as the sources are still refuses everything, also with nothing to correlate")
    void aConfigurationThatDoesNotFit() {
        Company c = new Company().discover();
        c.x.lab.unconfigure(c.ad2);
        for (Bounds bounds : List.of(WIDE, items(1))) {
            assertThatThrownBy(() -> c.evaluate(bounds)).isInstanceOfSatisfying(EvaluationRefusedException.class,
                    r -> assertThat(r.code()).isEqualTo("configuration:rule-source"));
        }
    }

    @Test
    @DisplayName("Questions about memberships that are too long: what needs them is not evaluable, the rest is judged")
    void tooManySteps() {
        Company c = new Company().discover();
        Evaluation all = c.evaluate(WIDE).evaluation();
        Evaluated e = c.evaluate(WIDE, EvaluationBounds.laboratory(), 1);
        assertThat(e.overBound()).isEqualTo(Map.of(c.x.ad, Set.of("directory-max-steps"), c.ad2, Set.of("directory-max-steps")));
        assertThat(onlyWeaker(all, e.evaluation())).containsExactlyInAnyOrder(Change.UNCHANGED, Change.NOT_VERIFIABLE);
        assertThat(e.evaluation().findings()).noneMatch(f -> f.rule() == Rule.G04 || f.rule() == Rule.G07);
        for (Rule rule : List.of(Rule.G01, Rule.G02, Rule.G03, Rule.G06)) {
            assertThat(e.evaluation().assessments().stream().filter(a -> a.rule() == rule).toList()).as(rule.name())
                    .isEqualTo(all.assessments().stream().filter(a -> a.rule() == rule).toList());
        }
    }

    @Test
    @DisplayName("All the questions about a directory together are too long: from there on there is no answer, and nothing else changes")
    void tooManyStepsTogether() {
        Company c = new Company().discover();
        Evaluation all = c.evaluate(WIDE).evaluation();
        Set<Change> seen = EnumSet.noneOf(Change.class);
        for (long total = 1; total < 40; total++) {
            OneLoad.Limited l = OneLoad.limited(c.evaluator(WIDE, EvaluationBounds.laboratory(), STEPS), c.declarations(), total);
            seen.addAll(onlyWeaker(all, l.evaluation()));
            assertThat(l.unanswered().values()).allMatch(Set.of("directory-max-total-steps")::equals);
            assertThat(l.unanswered().isEmpty()).as("%s steps", total).isEqualTo(l.evaluation().equals(all));
            assertThat(total > 1 || l.unanswered().keySet().equals(Set.of(c.x.ad, c.ad2))).isTrue();
        }
        assertThat(seen).containsExactlyInAnyOrder(Change.UNCHANGED, Change.NOT_VERIFIABLE);
    }

    @Test
    @DisplayName("In the history nothing closes and no remediation is offered; an approval that is withdrawn still closes")
    void inTheHistory() throws SQLException {
        Company c = new Company();
        c.large = c.x.k8s;
        c.discover();
        GovernanceFindings findings = new GovernanceFindings(c.x.lab.dataSource);
        record(c, WIDE);
        String unapproved = key("rb-new");
        assertThat(findings.open(unapproved)).isPresent();
        assertThat(owners(c.x.k8s)).as("saved for the API").isEqualTo("complete " + (MANY + 2));
        String others = owners(c.x.ad);

        GovernanceHistory.Recorded r = record(c, items(MANY));
        assertThat(r.overBound()).isEqualTo(Map.of(c.x.k8s, Set.of("too-many-items")));
        assertThat(r.changes()).containsKeys("NOT_VERIFIABLE", "UNCHANGED").doesNotContainKeys("CLOSED_COMPLIANT", "CLOSED_ABSENT");
        assertThat(change("rb-new")).isEqualTo("NOT_VERIFIABLE true");
        assertThat(findings.open(unapproved)).as("nobody saw it now").isEmpty();
        assertThat(owners(c.x.k8s)).as("those of the evaluation before would look like today's").isEqualTo("not-complete 0");
        assertThat(owners(c.x.ad)).isEqualTo(others).doesNotEndWith(" 0");

        // A finding of a source that stays out does not change with every evaluation.
        assertThat(record(c, items(MANY)).changes()).containsOnlyKeys("NOT_VERIFIABLE", "UNCHANGED");

        String gone = "a/rb-gone";
        assertThat(change(gone)).isEqualTo("NOT_VERIFIABLE true");
        c.x.approved.removeIf(a -> ((Map<?, ?>) a).get("name").equals("rb-gone"));
        record(c, items(MANY));
        assertThat(change(gone)).as("it is a decision, not an observation").isEqualTo("CLOSED_ABSENT false");

        c.x.bindings.remove("rb-new");
        c.x.subjects.remove("rb-new");
        c.x.k8sRun().publish();
        c.x.lab.advance(Duration.ofMinutes(5));
        record(c, items(MANY));
        assertThat(change("rb-new")).as("corrected, and nobody looked").isEqualTo("NOT_VERIFIABLE true");
        record(c, WIDE);
        assertThat(change("rb-new")).isEqualTo("CLOSED_ABSENT false");
        assertThat(change("sa-alone")).isEqualTo("UNCHANGED true");
    }

    private static GovernanceHistory.Recorded record(Company c, Bounds bounds) throws SQLException {
        return new GovernanceHistory(c.x.lab.dataSource).record(() -> c.evaluate(bounds));
    }

    /** How the saved register says the source was read, and how many identities of it are there. */
    private static String owners(String source) {
        return DB.superuser("SELECT (SELECT s ->> 'reading' FROM identivyr.governance_owner_register r, jsonb_array_elements(r.document::jsonb -> 'sources') s "
                + "WHERE s ->> 'source' = '" + source + "') || ' ' || (SELECT count(*) FROM identivyr.governance_owner_entry WHERE source = '" + source + "')");
    }

    private static String key(String object) {
        return DB.superuser("SELECT finding_key FROM identivyr.governance_finding WHERE object_id = '" + object + "'");
    }

    private static String change(String object) {
        return DB.superuser("SELECT change || ' ' || open FROM identivyr.governance_finding WHERE object_id = '" + object + "'");
    }
}
