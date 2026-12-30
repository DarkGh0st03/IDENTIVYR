package io.identivyr.app.core.projection;

import static io.identivyr.app.core.projection.GovernanceEvaluatorIT.BOUNDS;
import static io.identivyr.app.core.projection.GovernanceEvaluatorIT.VIOLATIONS;
import static io.identivyr.app.core.projection.GovernanceEvaluatorIT.divergent;
import static io.identivyr.app.core.projection.ProjectionLab.grant;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.identivyr.access.EntityRef;
import io.identivyr.access.Reason;
import io.identivyr.app.core.access.SourceLoader.Bounds;
import io.identivyr.app.core.governance.GovernanceEvaluator;
import io.identivyr.app.core.governance.GovernanceEvaluator.Evaluated;
import io.identivyr.app.core.governance.GovernanceEvaluator.RefusedException;
import io.identivyr.app.core.governance.GovernanceEvaluator.RunInProgress;
import io.identivyr.app.core.projection.GovernanceEvaluatorIT.Enterprise;
import io.identivyr.app.core.projection.GovernanceEvaluatorIT.Privileged;
import io.identivyr.app.core.projection.ProjectionLab.Run;
import io.identivyr.governance.Assessment;
import io.identivyr.governance.Assessment.Outcome;
import io.identivyr.governance.Comparison;
import io.identivyr.governance.Comparison.Change;
import io.identivyr.governance.Comparison.Open;
import io.identivyr.governance.Evaluation;
import io.identivyr.governance.Finding;
import io.identivyr.governance.Finding.PersonProblem;
import io.identivyr.governance.Finding.PersonalRoleWithoutPerson;
import io.identivyr.governance.GovernanceRules;
import io.identivyr.governance.Rule;
import io.identivyr.governance.Severity;
import io.identivyr.observation.CoverageStatus;
import io.identivyr.observation.projection.CurrentStateProjection;
import java.time.Duration;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.stream.Collectors;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/** G02 on the login roles of PostgreSQL (ADR-051 §15), on evidence that went through the real store and projection. */
class LoginRolesIT {

    private static final String CLUSTER = "cluster";

    /** The enterprise of the other rules, with one PostgreSQL server next to it. */
    private static final class Server {

        final Enterprise x;
        final String pg = ProjectionLab.key("pg");
        final Map<String, Map<String, String>> roles = new LinkedHashMap<>();
        int tables;

        Server(Enterprise x) {
            this.x = x;
            configure(pg, "sys-1");
            role("10", "postgres", "true").role("3373", "pg_monitor", "false").role("16384", "app", "true").role("16385", "ann", "true")
                    .role("16386", "readers", "false");
        }

        private void configure(String source, String system) {
            x.lab.configure(source, "pg-1", "postgresql", system, grant(CLUSTER, List.of("pg.database", "pg.role", "pg.role-membership"),
                    List.of("pg.granted-role")));
        }

        Server role(String oid, String name, String canLogin) {
            roles.put(oid, Enterprise.with(Map.of(), "name", name, "can_login", canLogin,
                    "predefined", Boolean.toString(Integer.parseInt(oid) < 16384)));
            return this;
        }

        Run run() {
            Run run = x.lab.run(pg);
            roles.forEach((oid, f) -> run.observed(CLUSTER, "pg.role", oid, f));
            for (int i = 0; i < tables; i++) {
                run.object(CLUSTER, "pg.database", "d" + i).object(CLUSTER, "pg.role-membership", "m" + i)
                        .relationship(CLUSTER, "pg.granted-role", "pg.role-membership", "m" + i, "pg.role", "16384");
            }
            return run;
        }

        Server read() {
            run().publish();
            x.lab.advance(Duration.ofMinutes(5));
            return this;
        }

        /** @param personal a name, or what {@link #of(String, String)} gives */
        Server declare(Object... personal) {
            x.databaseServers = List.of(Map.of("source", pg, "personalRoles", List.of(personal)));
            return this;
        }

        Server owner(String role, String employee) {
            x.owner(pg, "pg.role", "", role, employee);
            return this;
        }

        Set<String> found(Evaluation e) {
            return e.findings().stream().filter(f -> f.object().source().equals(pg)).map(f -> f.rule() + " " + f.object().nativeId())
                    .collect(Collectors.toSet());
        }

        Assessment of(Evaluation e, String oid) {
            return x.assessment(e, Rule.G02, pg, "pg.role", oid);
        }

        Change change(Evaluation before, Evaluation now, String oid) {
            List<Open> open = before.findings().stream().map(Open::of).toList();
            Finding f = before.findings().stream().filter(y -> y.object().equals(new EntityRef(pg, "pg.role", oid))).findFirst().orElseThrow();
            return Comparison.compare(before.evaluatedAt(), open, now).stream().filter(t -> t.key().equals(f.key())).findFirst().orElseThrow().change();
        }
    }

    /** The role is declared to be of this person. */
    private static Map<String, String> of(String role, String person) {
        return Map.of("name", role, "person", person);
    }

    private static Set<String> codes(Assessment a) {
        return a.reasons().stream().map(Reason::code).collect(Collectors.toSet());
    }

    @Test
    @DisplayName("Every login role without an answer is a finding, the first superuser included, and it closes with its proof")
    void theLifeOfAFinding() {
        Server s = new Server(new Enterprise());
        s.x.discover();
        s.read().declare("ann");
        Evaluation first = s.x.evaluate();
        assertThat(s.found(first)).containsExactlyInAnyOrder("G02 10", "G02 16384");
        assertThat(codes(s.of(first, "16385"))).containsExactly("declared-personal");
        assertThat(codes(s.of(first, "16386"))).containsExactly("login-not-allowed");
        assertThat(s.of(first, "3373").outcome()).isEqualTo(Outcome.COMPLIANT);

        s.owner("app", "E1").owner("postgres", "E2");
        Evaluation second = s.x.evaluate();
        assertThat(s.change(first, second, "16384")).isEqualTo(Change.CLOSED_COMPLIANT);
        assertThat(s.change(first, second, "10")).as("its owner left").isEqualTo(Change.CHANGED);
        var stored = s.x.lab.object(s.pg, "pg.role", "16384").latestObservation();
        assertThat(s.of(second, "16384").evidence().getFirst().observed().observationId()).isEqualTo(stored.observationId());
        assertThat(s.of(second, "16384").coverage()).singleElement().satisfies(c -> {
            assertThat(c.type()).isEqualTo("pg.role");
            assertThat(c.runId()).isEqualTo(stored.runId());
        });

        // ALTER ROLE ... NOLOGIN, and DROP ROLE, each seen by a complete reading.
        s.role("10", "postgres", "false").read();
        Evaluation off = s.x.evaluate();
        assertThat(s.change(second, off, "10")).isEqualTo(Change.CLOSED_COMPLIANT);
        assertThat(s.of(off, "10").evidence()).singleElement().satisfies(p -> {
            assertThat(p.values()).containsExactly(Map.entry("can_login", "false"));
            assertThat(p.observed().observationId()).isEqualTo(s.x.lab.object(s.pg, "pg.role", "10").latestObservation().observationId());
        });
        // The login is given back: the same finding opens again.
        s.role("10", "postgres", "true").read();
        assertThat(Comparison.compare(off.evaluatedAt(), off.findings().stream().map(Open::of).toList(), s.x.evaluate()))
                .extracting(t -> t.change()).containsExactly(Change.NEW);
        assertThat(s.found(s.x.evaluate())).containsExactly("G02 10");
        s.roles.remove("10");
        s.read();
        assertThat(s.change(second, s.x.evaluate(), "10")).isEqualTo(Change.CLOSED_ABSENT);
    }

    @Test
    @DisplayName("A person leaves, their record goes, they come back: the finding on their role opens, stays and closes with its proof")
    void aPersonLeavesAndComesBack() {
        Server s = new Server(new Enterprise());
        s.x.discover();
        s.read().declare(of("ann", "E1"), "postgres", of("app", "E3"));
        Evaluation employed = s.x.evaluate();
        assertThat(s.found(employed)).as("on leave is not gone").isEmpty();
        assertThat(codes(s.of(employed, "16385"))).containsExactly("declared-person-employed");

        s.x.employees.put("E1", "terminated");
        s.x.discover();
        Evaluation left = s.x.evaluate();
        assertThat(left.findings().stream().filter(f -> f.object().source().equals(s.pg))).singleElement().satisfies(f -> {
            assertThat(f.object().nativeId()).isEqualTo("16385");
            assertThat(f.severity()).isEqualTo(Severity.HIGH);
            assertThat(f.detail()).isEqualTo(new PersonalRoleWithoutPerson(PersonProblem.PERSON_TERMINATED, new EntityRef(s.x.hr, "hr.employee", "E1")));
            assertThat(f.evidence()).extracting(p -> p.observed().observationId()).containsExactly(
                    s.x.lab.object(s.pg, "pg.role", "16385").latestObservation().observationId(),
                    s.x.lab.object(s.x.hr, "hr.employee", "E1").latestObservation().observationId());
            assertThat(f.coverage()).extracting(c -> c.source() + " " + c.type()).containsExactlyInAnyOrder(s.pg + " pg.role", s.x.hr + " hr.employee");
        });

        // HR deletes the record of who left: it is the same finding, not a lighter one.
        s.x.employees.remove("E1");
        s.x.discover();
        Evaluation deleted = s.x.evaluate();
        assertThat(s.change(left, deleted, "16385")).isEqualTo(Change.CHANGED);
        assertThat(deleted.findings().stream().filter(f -> f.object().source().equals(s.pg))).singleElement().satisfies(f -> {
            assertThat(f.severity()).isEqualTo(Severity.HIGH);
            assertThat(((PersonalRoleWithoutPerson) f.detail()).problem()).isEqualTo(PersonProblem.PERSON_NO_LONGER_IN_HR);
        });

        s.x.employees.put("E1", "active");
        s.x.discover();
        Evaluation back = s.x.evaluate();
        assertThat(s.change(deleted, back, "16385")).isEqualTo(Change.CLOSED_COMPLIANT);
        assertThat(codes(s.of(back, "16385"))).containsExactly("declared-person-employed");

        // The other two ways out are on the server: no login any more, and no role any more.
        s.x.employees.put("E1", "terminated");
        s.x.discover();
        Evaluation again = s.x.evaluate();
        assertThat(s.found(again)).containsExactly("G02 16385");
        s.role("16385", "ann", "false").read();
        Evaluation off = s.x.evaluate();
        assertThat(s.change(again, off, "16385")).isEqualTo(Change.CLOSED_COMPLIANT);
        assertThat(codes(s.of(off, "16385"))).containsExactly("login-not-allowed");
        s.roles.remove("16385");
        s.read();
        assertThat(s.change(again, s.x.evaluate(), "16385")).isEqualTo(Change.CLOSED_ABSENT);
    }

    @Test
    @DisplayName("HR data that is not whole, old, empty or never read says that nobody left, and closes nothing")
    void weakPeopleAccuseNobody() {
        for (String how : List.of("failed", "partial", "old", "empty", "never")) {
            Server s = new Server(new Enterprise());
            // E1 works here, E2 left, nobody ever saw E-none.
            s.declare(of("app", "E1"), of("ann", "E2"), of("postgres", "E-none"));
            if (how.equals("never")) {
                s.read();
                Evaluation e = s.x.evaluate();
                assertThat(s.found(e)).containsExactly("G05 G02");
                for (String oid : List.of("10", "16384", "16385")) {
                    assertThat(codes(s.of(e, oid))).containsExactly("people-not-completely-read");
                }
                continue;
            }
            s.x.discover();
            s.read();
            Evaluation before = s.x.evaluate();
            assertThat(s.found(before)).as(how).containsExactlyInAnyOrder("G02 16385", "G02 10");
            assertThat(before.findings().stream().filter(f -> f.object().nativeId().equals("10"))).singleElement().satisfies(f -> {
                assertThat(f.severity()).isEqualTo(Severity.MEDIUM);
                assertThat(((PersonalRoleWithoutPerson) f.detail()).problem()).isEqualTo(PersonProblem.UNKNOWN_PERSON);
            });
            Map<String, String> people = new LinkedHashMap<>(s.x.employees);
            s.x.employees.clear();
            switch (how) {
                case "failed" -> s.x.hrRun().fail();
                case "partial" -> s.x.hrRun().status("source", "hr.employee", CoverageStatus.PARTIAL).publish();
                case "old" -> s.x.lab.advance(Duration.ofDays(30));
                default -> s.x.hrRun().publish();
            }
            s.read();
            Evaluation now = s.x.evaluate();
            assertThat(s.found(now)).as(how).containsExactly("G05 G02");
            for (String oid : List.of("10", "16384", "16385")) {
                assertThat(s.of(now, oid).outcome()).as(how + " " + oid).isEqualTo(Outcome.NOT_EVALUABLE);
            }
            assertThat(s.change(before, now, "10")).as(how).isEqualTo(Change.NOT_VERIFIABLE);
            assertThat(s.change(before, now, "16385")).as(how).isEqualTo(Change.NOT_VERIFIABLE);
            s.x.employees.putAll(people);
            s.x.discover();
            assertThat(s.found(s.read().x.evaluate())).as(how).containsExactlyInAnyOrder("G02 16385", "G02 10");
        }
    }

    @Test
    @DisplayName("A role created again with the same name inherits the declaration; the old finding closes as absent")
    void recreated() {
        Server s = new Server(new Enterprise());
        s.x.discover();
        s.read().declare("ann", "postgres");
        Evaluation before = s.x.evaluate();
        s.roles.remove("16384");
        s.role("20000", "app", "true").read();
        Evaluation now = s.x.evaluate();
        assertThat(s.change(before, now, "16384")).isEqualTo(Change.CLOSED_ABSENT);
        assertThat(s.found(now)).containsExactly("G02 20000");
        s.owner("app", "E1");
        assertThat(s.found(s.x.evaluate())).isEmpty();
    }

    @Test
    @DisplayName("A failed, partial, old or missing reading closes nothing, and the control says so")
    void weakEvidenceClosesNothing() {
        for (String how : List.of("failed", "partial", "old", "never", "another server")) {
            Server s = new Server(new Enterprise());
            s.x.discover();
            if (how.equals("never")) {
                s.declare();
                Evaluation e = s.x.evaluate();
                assertThat(s.found(e)).containsExactly("G05 G02");
                continue;
            }
            s.read().declare("ann", "postgres");
            Evaluation before = s.x.evaluate();
            assertThat(s.found(before)).as(how).containsExactly("G02 16384");
            s.roles.clear();
            switch (how) {
                case "failed" -> s.run().fail();
                case "partial" -> s.run().status(CLUSTER, "pg.role", CoverageStatus.PARTIAL).publish();
                case "old" -> s.x.lab.advance(Duration.ofDays(30));
                default -> s.configure(s.pg, "sys-2");
            }
            s.x.lab.advance(Duration.ofMinutes(5));
            Evaluation now = s.x.evaluate();
            assertThat(s.change(before, now, "16384")).as(how).isEqualTo(Change.NOT_VERIFIABLE);
            assertThat(s.found(now)).as(how).containsExactly("G05 G02");
            assertThat(now.assessments().stream().filter(a -> a.object().source().equals(s.pg) && a.rule() == Rule.G02))
                    .as(how).isNotEmpty().allMatch(a -> a.outcome() == Outcome.NOT_EVALUABLE);
        }
    }

    @Test
    @DisplayName("A partial reading judges nothing, not even the roles it shows, and the control says so")
    void partialReading() {
        Server s = new Server(new Enterprise());
        s.x.discover();
        s.declare("ann", "postgres").run().status(CLUSTER, "pg.role", CoverageStatus.PARTIAL).publish();
        s.x.lab.advance(Duration.ofMinutes(5));
        Evaluation e = s.x.evaluate();
        assertThat(s.found(e)).containsExactly("G05 G02");
        for (String oid : s.roles.keySet()) {
            assertThat(s.of(e, oid).outcome()).as(oid).isEqualTo(Outcome.NOT_EVALUABLE);
        }
    }

    @Test
    @DisplayName("A run of a server that is not published yet is named, and its roles are not judged")
    void aRunOnItsWay() {
        Server s = new Server(new Enterprise());
        s.x.discover();
        s.read().declare("ann", "postgres");
        s.role("16387", "later", "true");
        Run run = s.run().delivered();
        Evaluated during = s.x.evaluated(s.x.declarations(), BOUNDS);
        assertThat(during.inProgress()).containsExactly(new RunInProgress(s.pg, run.id.value(), "OPEN"));
        assertThat(s.found(during.evaluation())).containsExactly("G02 16384");

        assertThat(run.complete().status()).isEqualTo("PUBLISHED");
        Evaluated after = s.x.evaluated(s.x.declarations(), BOUNDS);
        assertThat(after.inProgress()).isEmpty();
        assertThat(s.found(after.evaluation())).containsExactlyInAnyOrder("G02 16384", "G02 16387");
    }

    /** Another server can hold a role with the same identifier. A source stays bound to the first one, so its findings and exceptions do too. */
    @Test
    @DisplayName("Another server behind the same source is refused, and no exception of the old one covers its roles")
    void anotherServer() {
        Server s = new Server(new Enterprise());
        s.x.discover();
        s.read().declare("ann", "postgres");
        Finding old = s.x.evaluate().findings().getFirst();
        s.x.exceptions.add(Map.of("findingKey", old.key().value(), "condition", old.condition(), "reason", "r", "approvedBy", "a",
                "expiresAt", "2099-01-01T00:00:00Z"));
        assertThat(s.x.evaluate().findings()).singleElement().satisfies(f -> assertThat(f.acceptance()).isPresent());

        s.role("16384", "other", "true");
        assertThat(s.run().reports("sys-2").delivered().complete().status()).isEqualTo("REJECTED");
        s.configure(s.pg, "sys-2");
        // Also when the configuration names the new server: its run does not even start.
        assertThatThrownBy(() -> s.run().reports("sys-2").delivered()).hasMessageContaining("source-identity-changed");
        s.x.lab.advance(Duration.ofMinutes(5));
        assertThat(s.found(s.x.evaluate())).containsExactly("G05 G02");

        // The way out is a new source, where the same identifier is another object.
        Server next = new Server(s.x);
        next.role("16384", "other", "true").read().declare("ann", "postgres");
        assertThat(s.x.evaluate().findings()).singleElement().satisfies(f -> {
            assertThat(f.object()).isEqualTo(new EntityRef(next.pg, "pg.role", "16384"));
            assertThat(f.acceptance()).isEmpty();
        });
    }

    @Test
    @DisplayName("The roles are read in the session of the correlation and of the other sources")
    void oneSession() {
        Server s = new Server(new Enterprise());
        s.x.discover();
        s.read().declare("ann", "postgres");
        JdbcCurrentStateProjection real = s.x.lab.projection();
        AtomicInteger sessions = new AtomicInteger();
        CurrentStateProjection counted = new CurrentStateProjection() {
            @Override
            public <T> T read(Reader<T> reader) {
                sessions.incrementAndGet();
                return real.read(reader);
            }
        };
        assertThat(s.found(new GovernanceEvaluator(counted, s.x.identity(), BOUNDS).evaluate(s.x.declarations()).evaluation()))
                .containsExactly("G02 16384");
        assertThat(sessions).hasValue(1);
    }

    @Test
    @DisplayName("G04 answers the same with and without the server, down to the digests of the memberships")
    void privilegedGroups() {
        Privileged p = new Privileged();
        p.run("0.2.0").publish();
        Server s = new Server(p.x);
        s.read();
        Evaluation without = p.evaluate();
        assertThat(Privileged.outcomes(without)).containsValues("COMPLIANT", "VIOLATION");
        s.declare("ann");
        Evaluation with = p.evaluate();
        assertThat(with.findings().stream().filter(f -> !f.object().source().equals(s.pg)).toList()).isEqualTo(without.findings());
        assertThat(with.assessments().stream().filter(a -> !a.object().source().equals(s.pg)).toList()).isEqualTo(without.assessments());
    }

    @Test
    @DisplayName("A role without its name or its login attribute is not judged")
    void missingFacts() {
        for (String fact : List.of("name", "can_login")) {
            for (String value : fact.equals("name") ? List.of("-") : List.of("-", "maybe")) {
                Server s = new Server(new Enterprise());
                s.x.discover();
                s.roles.put("16384", Enterprise.with(s.roles.get("16384"), fact, value));
                s.read().declare("ann", "postgres");
                Evaluation e = s.x.evaluate();
                assertThat(s.of(e, "16384").outcome()).as(fact + " " + value).isEqualTo(Outcome.NOT_EVALUABLE);
                assertThat(s.of(e, "16384").reasons()).contains(new Reason("fact-not-observed", fact));
                assertThat(s.found(e)).containsExactly("G05 G02");
            }
        }
    }

    @Test
    @DisplayName("The other rules answer as before, whatever the server holds, and a document that does not list it changes nothing")
    void theOtherRulesDoNotChange() {
        Server s = new Server(divergent());
        s.x.discover();
        s.read();
        Evaluation without = s.x.evaluate();
        assertThat(without.findings()).hasSameSizeAs(VIOLATIONS);
        assertThat(without.assessments()).noneMatch(a -> a.object().source().equals(s.pg));
        s.declare("ann");
        Evaluation with = s.x.evaluate();
        assertThat(with.findings().stream().filter(f -> !f.object().source().equals(s.pg)).toList()).isEqualTo(without.findings());
        assertThat(with.assessments().stream().filter(a -> !a.object().source().equals(s.pg)).toList()).isEqualTo(without.assessments());
        assertThat(with.epochs()).isEqualTo(without.epochs());
        assertThat(s.x.assessment(with, Rule.G05, s.pg, "governance.control", "G02").outcome()).isEqualTo(Outcome.COMPLIANT);
        assertThat(GovernanceRules.control(Rule.G02, s.pg)).isEqualTo(new EntityRef(s.pg, "governance.control", "G02"));
    }

    @Test
    @DisplayName("Only the roles of a server count for the bound, so a large one does not stop the evaluation")
    void aLargeServer() {
        Server s = new Server(new Enterprise());
        s.x.discover();
        s.tables = 60;
        s.read().declare("ann", "postgres");
        // Five employees and five roles; the server holds 185 objects and relationships.
        for (int page : new int[] {1, 3, 500}) {
            Evaluation e = s.x.evaluate(s.x.declarations(), new Bounds(10, 10, 1000, page, Duration.ofMinutes(1)));
            assertThat(s.found(e)).as("page " + page).containsExactly("G02 16384");
        }
        // Five and five: the people are what the others are judged with, so they stay.
        assertThat(s.x.evaluated(s.x.declarations(), new Bounds(10, 9, 1000, 500, Duration.ofMinutes(1))).overBound())
                .isEqualTo(Map.of(s.pg, Set.of("too-many-items")));
        refused("bound:too-many-sources", s.x, new Bounds(3, 1000, 1000, 500, Duration.ofMinutes(1)));
    }

    @Test
    @DisplayName("A server that is unknown or of another kind is refused, never read as empty")
    void refusals() {
        Server s = new Server(new Enterprise());
        s.x.discover();
        s.read();
        s.x.databaseServers = List.of(Map.of("source", s.pg + "x", "personalRoles", new ArrayList<>()));
        refused("declared-source-unknown", s.x, BOUNDS);
        Enterprise other = new Enterprise(s.x.lab);
        s.x.databaseServers = List.of(Map.of("source", other.k8s, "personalRoles", List.of()));
        refused("declared-source-of-another-kind", s.x, BOUNDS);
    }

    private static void refused(String code, Enterprise x, Bounds bounds) {
        assertThatThrownBy(() -> x.evaluate(x.declarations(), bounds)).isInstanceOfSatisfying(RefusedException.class,
                r -> assertThat(r.code()).isEqualTo(code));
    }
}
