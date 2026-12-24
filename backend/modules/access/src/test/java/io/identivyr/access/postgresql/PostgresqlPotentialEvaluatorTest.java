package io.identivyr.access.postgresql;

import static io.identivyr.access.postgresql.PgWorld.database;
import static io.identivyr.access.postgresql.PgWorld.relation;
import static io.identivyr.access.postgresql.PgWorld.toRole;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatIllegalArgumentException;

import io.identivyr.access.AccessEvaluator;
import io.identivyr.access.AccessQuery;
import io.identivyr.access.AccessResult;
import io.identivyr.access.AccessResult.Confirmed;
import io.identivyr.access.AccessResult.Currency;
import io.identivyr.access.AccessResult.Denied;
import io.identivyr.access.AccessResult.Layer;
import io.identivyr.access.AccessResult.Outcome;
import io.identivyr.access.AccessResult.Potential;
import io.identivyr.access.Condition;
import io.identivyr.access.DependencyRequest;
import io.identivyr.access.EvaluationProvenance;
import io.identivyr.access.Reason;
import io.identivyr.access.Witness.Step;
import io.identivyr.access.Witness.StepKind;
import io.identivyr.access.Work;
import io.identivyr.access.inverse.InverseAnswer;
import io.identivyr.access.inverse.InverseChecks;
import io.identivyr.access.inverse.InverseEvaluator;
import io.identivyr.access.postgresql.potential.PostgresqlPotentialEvaluator;
import io.identivyr.observation.projection.Projection.IdentityConfidence;
import io.identivyr.observation.projection.Projection.Applicability;
import java.util.List;
import java.util.function.LongFunction;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

/** One step to a privilege of PostgreSQL: what is one, what looks like one and is not, and what an answer says of the rest. */
class PostgresqlPotentialEvaluatorTest {

    private static final String S = "20001";
    private static final String READER = "20002";
    private static final String MIDDLE = "20003";
    private static final PostgresqlRequest SELECT = relation("30000", "SELECT");

    /** READER may read the table; S and MIDDLE are roles without anything. */
    private static PgWorld world() {
        PgWorld w = PgWorld.cluster().role(S).role(READER).role(MIDDLE).role("20009").relation("30000", "table", "20009", "explicit");
        w.grant("30000", 0, READER, "SELECT");
        return w;
    }

    private static AccessResult ask(PgWorld w, PostgresqlRequest q) {
        return PostgresqlPotentialPropertiesTest.ask(new PostgresqlPotentialEvaluator(), w.facts(), S, q);
    }

    /** The step of a POTENTIAL and the role it leads to; the outcome of any other answer. */
    private static String step(AccessResult a) {
        return a instanceof Potential p ? p.enabling().steps().stream().filter(s -> s.kind() == StepKind.IDENTITY_SWITCH).map(s -> s.name() + " " + s.to().nativeId())
                .findFirst().orElseThrow() : a.outcome().name();
    }

    private static List<String> undecided(AccessResult a) {
        return a.reasons().stream().filter(r -> r.code().equals("step-not-decided")).map(Reason::detail).toList();
    }

    @ParameterizedTest(name = "membership with options {0}: {1}")
    @CsvSource({"i, CONFIRMED", "is, CONFIRMED", "s, set-role 20002", "a, admin-self-grant 20002", "sa, set-role 20002", "-, DENIED"})
    void byTheOptionOfTheMembership(String options, String expected) {
        PgWorld w = world();
        w.member(S, READER, options);
        assertThat(step(ask(w, SELECT))).isEqualTo(expected);
    }

    @ParameterizedTest(name = "{0} to a role with {1}: {2}")
    @CsvSource({
        // A switch needs SET all the way, or the inheritance of the role it leads to.
        "s, s, set-role 20002", "s, i, set-role 20003", "i, s, DENIED", "a, s, DENIED", "s, -, DENIED",
        // A grant needs ADMIN, held by the role or by one whose privileges it has already. A switch before it would be a second step.
        "i, a, admin-self-grant 20002", "s, a, DENIED", "a, a, DENIED", "a, i, admin-self-grant 20003", "-, a, DENIED"})
    void overTwoMemberships(String first, String second, String expected) {
        PgWorld w = world();
        w.member(S, MIDDLE, first);
        w.member(MIDDLE, READER, second);
        assertThat(step(ask(w, SELECT))).isEqualTo(expected);
    }

    @Test
    @DisplayName("The witness has what allows the statement, the statement, and what the other role has; it is never contemporary")
    void witness() {
        PgWorld w = world();
        String id = w.member(S, READER, "s");
        Potential p = (Potential) ask(w, SELECT);
        assertThat(p.layer()).isEqualTo(Layer.L1);
        assertThat(p.definitive()).isFalse();
        assertThat(p.provenance().evaluator()).isEqualTo("postgresql-privileges-potential");
        assertThat(p.openPreconditions()).containsExactly(Condition.of("session-runs-set-role", READER));
        List<Step> steps = p.enabling().steps();
        int at = steps.indexOf(steps.stream().filter(s -> s.kind() == StepKind.IDENTITY_SWITCH).findFirst().orElseThrow());
        assertThat(steps.get(at).applicability()).isEqualTo(Applicability.UNCERTAIN);
        assertThat(steps.subList(0, at)).extracting(s -> s.to().nativeId()).contains(id, READER);
        assertThat(steps.subList(at + 1, steps.size())).extracting(Step::name).contains("pg.acl-entry");
        w = world();
        w.member(S, READER, "a");
        assertThat(((Potential) ask(w, SELECT)).openPreconditions()).containsExactly(Condition.of("subject-changes-its-memberships", READER));
    }

    @Test
    @DisplayName("Whether a role may connect, and which roles it may switch to, is asked of the one that logged in: a switch is no step to it")
    void askedOfWhoLoggedIn() {
        PgWorld w = world();
        w.fact("pg.database " + PgWorld.DB, "acl_state", "explicit");
        w.grant("pg.database", PgWorld.DB, PgWorld.CLUSTER, 0, READER, "CONNECT,CREATE,TEMPORARY");
        w.member(S, READER, "s");
        assertThat(step(ask(w, database("CONNECT")))).isEqualTo("DENIED");
        assertThat(step(ask(w, database("CREATE")))).isEqualTo("set-role 20002");
        assertThat(step(ask(w, database("TEMPORARY")))).isEqualTo("set-role 20002");
        w.member(S, READER, "a");
        AccessResult connect = ask(w, database("CONNECT"));
        assertThat(step(connect)).isEqualTo("admin-self-grant 20002");
        PgWorld only = world();
        only.fact("pg.database " + PgWorld.DB, "acl_state", "explicit");
        only.grant("pg.database", PgWorld.DB, PgWorld.CLUSTER, 0, READER, "CREATE");
        only.member(S, READER, "a");
        assertThat(((Potential) ask(only, database("CREATE"))).openPreconditions()).containsExactly(Condition.of("subject-changes-its-memberships", READER));
        assertThat(((Potential) connect).openPreconditions()).containsExactlyInAnyOrder(Condition.of("subject-changes-its-memberships", READER),
                Condition.of("session-in-another-database", PgWorld.DB));

        PgWorld x = world();
        x.member(S, MIDDLE, "s");
        x.member(MIDDLE, READER, "i");
        assertThat(step(ask(x, toRole(READER, "SET")))).isEqualTo("DENIED");
        assertThat(step(ask(x, toRole(READER, "USAGE")))).isEqualTo("set-role 20003");
        PgWorld y = world();
        y.member(S, MIDDLE, "a");
        y.member(MIDDLE, READER, "s");
        assertThat(step(ask(y, toRole(READER, "SET")))).as("granted with SET").isEqualTo("admin-self-grant 20003");
        assertThat(step(ask(y, toRole(MIDDLE, "USAGE")))).as("a role has itself").isEqualTo("admin-self-grant 20003");
    }

    @Test
    @DisplayName("A superuser can be switched to and not granted; whether a role is one has to be known")
    void superuser() {
        PgWorld w = world();
        w.fact("pg.role " + READER, "superuser", "true");
        w.member(S, READER, "a");
        assertThat(step(ask(w, SELECT))).isEqualTo("DENIED");
        assertThat(undecided(ask(w, SELECT))).isEmpty();
        w.fact("pg.role " + READER, "superuser", null);
        assertThat(step(ask(w, SELECT))).isEqualTo("DENIED");
        assertThat(undecided(ask(w, SELECT))).containsExactly("admin-self-grant/20002/facts-not-readable");
        w.fact("pg.role " + READER, "superuser", "true");
        w.member(S, READER, "s");
        assertThat(step(ask(w, relation("30000", "DELETE")))).isEqualTo("set-role 20002");
    }

    @Test
    @DisplayName("To own the object, or a role that could be made to, is no step (ST16); a predefined role is one like the others")
    void ownerAndPredefined() {
        PgWorld w = world().relation("30001", "table", S, "empty");
        AccessResult own = ask(w, relation("30001", "SELECT"));
        assertThat(step(own)).isEqualTo("DENIED");
        assertThat(own.reasons()).extracting(Reason::code).contains("owner-can-grant");
        w.member(S, "6181", "a");
        assertThat(step(ask(w, relation("30001", "SELECT")))).isEqualTo("admin-self-grant 6181");
    }

    @Test
    @DisplayName("The owner of the database, switched to, is pg_database_owner in it")
    void databaseOwner() {
        PgWorld w = world();
        w.relationships.remove("pg.owned-by 5>10");
        w.link("pg.owned-by", "pg.database", PgWorld.DB, "pg.role", MIDDLE, PgWorld.CLUSTER);
        w.relation("30001", "table", "6171", "default");
        w.member(S, MIDDLE, "s");
        assertThat(step(ask(w, relation("30001", "DELETE")))).isEqualTo("set-role 20003");
    }

    @Test
    @DisplayName("What the role has already is CONFIRMED by the same witness, and of two steps the one that changes nothing is told")
    void precedence() {
        PgWorld w = world();
        w.member(S, READER, "i");
        w.member(S, READER, "s");
        assertThat(((Confirmed) ask(w, SELECT)).witness()).isEqualTo(((Confirmed) w.ask(S, SELECT)).witness());
        PgWorld x = world();
        x.member(S, READER, "a");
        x.member(S, MIDDLE, "s");
        x.member(MIDDLE, READER, "s");
        assertThat(step(ask(x, SELECT))).startsWith("set-role");
    }

    @Test
    @DisplayName("Of two ways to the same role the one on fewer uncertain facts is told, then the shorter; a certain way leaves no doubt about it")
    void bestWay() {
        // MIDDLE has the lower number of the two that hold ADMIN, and comes first: the longer way must not win for that.
        String last = "20005";
        PgWorld w = world().role(last);
        w.member(last, MIDDLE, "i");
        w.member(MIDDLE, READER, "a");
        String near = w.member(last, READER, "a");
        assertThat(w.facts().roleSteps(last, Work.unlimited())).singleElement().satisfies(s -> assertThat(s.steps()).hasSize(4));
        w.state("pg.membership " + near, Applicability.UNCERTAIN);
        assertThat(w.facts().roleSteps(last, Work.unlimited())).singleElement().satisfies(s -> assertThat(s.steps()).hasSize(8));
        w.state("pg.membership " + near, Applicability.UNKNOWN);
        assertThat(w.facts().roleSteps(last, Work.unlimited())).filteredOn(s -> s.kind() == RoleStep.Kind.ADMIN_SELF_GRANT).singleElement()
                .satisfies(s -> assertThat(s.doubt()).isNull());

        PgWorld x = world().role(last);
        x.grant("30000", 0, last, "SELECT");
        x.member(S, MIDDLE, "s");
        x.member(MIDDLE, last, "s");
        String direct = x.member(S, READER, "s");
        assertThat(step(ask(x, SELECT))).isEqualTo("set-role 20002");
        x.state("pg.membership " + direct, Applicability.UNCERTAIN);
        assertThat(step(ask(x, SELECT))).isEqualTo("set-role 20005");
    }

    @Test
    @DisplayName("A certain step is told although the direct access is not known")
    void potentialBeforeUnknown() {
        PgWorld w = world();
        w.member(S, READER, "s");
        w.state("pg.membership " + w.member(S, READER, "i"), Applicability.UNKNOWN);
        assertThat(w.ask(S, SELECT).outcome()).isEqualTo(Outcome.UNKNOWN);
        assertThat(step(ask(w, SELECT))).isEqualTo("set-role 20002");
    }

    @Test
    @DisplayName("A step that is not certain is none: the DENIED stays and names it, by the half that is not known")
    void undecidedSteps() {
        PgWorld w = world();
        String id = w.member(S, READER, "s");
        w.fact("pg.membership " + id, "set_option", null);
        AccessResult a = ask(w, SELECT);
        assertThat(a.outcome()).isEqualTo(Outcome.DENIED);
        assertThat(undecided(a)).containsExactly("set-role/20002/facts-not-readable");
        assertThat(undecided(ask(w, relation("30000", "DELETE")))).as("nothing depends on it").isEmpty();

        PgWorld x = world();
        id = x.member(S, READER, "a");
        x.fact("pg.membership " + id, "admin_option", null);
        assertThat(undecided(ask(x, SELECT))).containsExactly("admin-self-grant/20002/facts-not-readable");

        PgWorld y = world();
        y.member(S, READER, "s");
        y.state("pg.acl-entry relation:5.30000/20002/10", Applicability.UNKNOWN);
        assertThat(ask(y, SELECT).outcome()).isEqualTo(Outcome.DENIED);
        assertThat(undecided(ask(y, SELECT))).isNotEmpty().allMatch(d -> d.startsWith("set-role/20002/"));
    }

    @Test
    @DisplayName("ADMIN through a role that is only possibly inherited, and of a membership whose ends are not known, is a doubt")
    void possibleAdministrators() {
        PgWorld w = world();
        String via = w.member(S, MIDDLE, "i");
        w.member(MIDDLE, READER, "a");
        w.fact("pg.membership " + via, "inherit_option", null);
        assertThat(undecided(ask(w, SELECT))).contains("admin-self-grant/20002/facts-not-readable");

        PgWorld x = world();
        String id = x.member(MIDDLE, READER, "a");
        x.state("pg.member " + id + ">" + MIDDLE, Applicability.UNKNOWN);
        assertThat(undecided(ask(x, SELECT))).contains("admin-self-grant/20002/premise-unknown");

        PgWorld y = world();
        id = y.member(S, MIDDLE, "a");
        y.state("pg.granted-role " + id + ">" + MIDDLE, Applicability.UNKNOWN);
        assertThat(undecided(ask(y, SELECT))).contains("admin-self-grant/any/premise-unknown");

        PgWorld z = world();
        id = z.member(S, MIDDLE, "i");
        z.state("pg.granted-role " + id + ">" + MIDDLE, Applicability.UNKNOWN);
        assertThat(undecided(ask(z, SELECT))).contains("admin-self-grant/any/premise-unknown");
        id = z.member(S, MIDDLE, "s");
        z.state("pg.granted-role " + id + ">" + MIDDLE, Applicability.UNKNOWN);
        assertThat(undecided(ask(z, SELECT))).contains("set-role/any/premise-unknown");

        PgWorld u = world();
        u.member(S, READER, "a");
        u.state("pg.role " + READER, Applicability.UNKNOWN);
        assertThat(undecided(ask(u, SELECT))).contains("admin-self-grant/20002/premise-unknown");
        u.fact("pg.role " + READER, "superuser", "true");
        u.state("pg.role " + READER, Applicability.UNKNOWN);
        assertThat(undecided(ask(u, SELECT))).as("was a superuser once").contains("admin-self-grant/20002/premise-unknown");
        u.objects.remove("pg.role " + READER);
        assertThat(undecided(ask(u, SELECT))).contains("admin-self-grant/20002/unresolved-reference");
    }

    @Test
    @DisplayName("Every DENIED keeps the limits of the direct answer and names what is not modelled")
    void limits() {
        PgWorld w = world();
        w.member(S, READER, "-");
        Denied d = (Denied) ask(w, SELECT);
        assertThat(d.limits()).containsAll(((Denied) w.ask(S, SELECT)).limits());
        assertThat(d.limits()).filteredOn(r -> r.code().equals("path-not-modelled")).extracting(Reason::detail).containsExactly("createrole", "login-as-another-role",
                "more-than-one-step", "program-or-file-on-the-server", "security-definer-function", "setting-of-a-role-or-database", "view-of-another-role");
        assertThat(d.currency()).contains(Currency.UNCERTAIN);
    }

    @Test
    @DisplayName("Named are at most fifty steps, and that there are more is said")
    void manyUndecided() {
        PgWorld w = world();
        for (int i = 0; i < 60; i++) {
            String role = "" + (21000 + i);
            w.role(role).member(role, READER, "i");
            w.fact("pg.membership " + w.member(S, role, "s"), "set_option", null);
        }
        AccessResult a = ask(w, SELECT);
        assertThat(undecided(a)).hasSize(50);
        assertThat(a.reasons()).contains(new Reason("more-reasons", "step-not-decided"));
    }

    @Test
    @DisplayName("What no role can be answered about has no step, and is said once")
    void sameForEveryRole() {
        PgWorld w = world();
        w.member(S, READER, "s");
        for (PostgresqlRequest q : List.of(relation("1259", "SELECT"), relation("39999", "SELECT"))) {
            AccessResult a = ask(w, q);
            assertThat(a.outcome()).isEqualTo(Outcome.UNKNOWN);
            assertThat(a.reasons()).isEqualTo(w.ask(S, q).reasons());
        }
        w.state("pg.role " + S, Applicability.UNKNOWN);
        assertThat(ask(w, SELECT).reasons()).isEqualTo(w.ask(S, SELECT).reasons());
        assertThat(w.facts().roleSteps(S, Work.unlimited())).isEmpty();
        assertThat(w.facts().roleSteps("29999", Work.unlimited())).isEmpty();
    }

    @Test
    @DisplayName("The provenance names this evaluator, and that of another one is not accepted")
    void provenance() {
        PgWorld w = world();
        assertThatIllegalArgumentException().isThrownBy(() -> new PostgresqlPotentialEvaluator().evaluate(SELECT.askedFor(PgWorld.SOURCE, S), w.facts(),
                PostgresqlEvaluator.provenance(PgWorld.CONTEXT, PgWorld.SOURCE)));
        for (String role : List.of(S, READER)) {
            AccessResult a = PostgresqlPotentialPropertiesTest.ask(new PostgresqlPotentialEvaluator(), w.facts(), role, SELECT);
            assertThat(a.provenance().evaluator()).isEqualTo(PostgresqlPotentialEvaluator.NAME);
            assertThat(a.provenance().evaluatorVersion()).isEqualTo(PostgresqlPotentialEvaluator.VERSION);
        }
        assertThatIllegalArgumentException().isThrownBy(() -> new PostgresqlPotentialEvaluator(new PostgresqlEvaluator(), 0));
    }

    private static long work(AccessEvaluator<PostgresqlFacts> e, PostgresqlFacts facts, String role, PostgresqlRequest q) {
        AccessQuery asked = q.askedFor(PgWorld.SOURCE, role);
        EvaluationProvenance p = e instanceof PostgresqlEvaluator ? PostgresqlEvaluator.provenance(PgWorld.CONTEXT, PgWorld.SOURCE)
                : PostgresqlPotentialEvaluator.provenance(PgWorld.CONTEXT, PgWorld.SOURCE);
        return InverseChecks.work(work -> assertThat(e.evaluate(asked, facts, p, work)).isEqualTo(e.evaluate(asked, facts, p)));
    }

    @Test
    @DisplayName("The direct question, the search for steps, the question about every other role and every derivation count on the work that is shared")
    void sharedWork() {
        PgWorld w = world();
        w.member(S, MIDDLE, "s");
        w.member(MIDDLE, READER, "s");
        w.member(S, READER, "a");
        PostgresqlFacts facts = w.facts();
        PostgresqlEvaluator direct = new PostgresqlEvaluator();
        long search = InverseChecks.work(work -> assertThat(facts.roleSteps(S, work)).hasSize(3));
        // SET: three memberships looked at by those who come certain and again by those who do not, two derived, written with four and eight steps.
        // INHERIT: the two of S, twice, and none derived. ADMIN: the two of S, and one derived.
        assertThat(search).isEqualTo(3 + 3 + 2 * 14 + 4 + 8 + 2 + 2 + 2 + 14);
        int grant = ((Confirmed) w.ask(READER, SELECT)).witness().steps().size();
        long joined = 20 + 8 + grant + 20 + 4 + grant;
        assertThat(work(new PostgresqlPotentialEvaluator(), facts, S, SELECT)).isEqualTo(work(direct, facts, S, SELECT) + search
                + work(direct, facts, MIDDLE, SELECT) + work(direct, facts, READER, SELECT) + joined);

        // Who inherits a role reaches what that role administers by a longer way, and a reason costs two.
        PgWorld x = world();
        String via = x.member(S, MIDDLE, "i");
        String admin = x.member(MIDDLE, READER, "a");
        PostgresqlFacts inherited = x.facts();
        long before = InverseChecks.work(work -> inherited.roleSteps(S, work));
        assertThat(before).isEqualTo(1 + 1 + (2 + 2 + 14) + 2 + 14 + 4);
        x.fact("pg.membership " + admin, "admin_option", null);
        PostgresqlFacts open = x.facts();
        assertThat(work(new PostgresqlPotentialEvaluator(), open, S, SELECT)).isEqualTo(work(direct, open, S, SELECT)
                + InverseChecks.work(work -> open.roleSteps(S, work)) + work(direct, open, READER, SELECT) + 2);
        x.state("pg.member " + via + ">" + S, Applicability.UNKNOWN);
        PostgresqlFacts anybody = x.facts();
        // For SET, for INHERIT and for ADMIN: the membership that may be anybody's, and that of the role it may lead to.
        assertThat(InverseChecks.work(work -> anybody.roleSteps("20009", work))).isEqualTo(3 * 2);
    }

    @Test
    @DisplayName("Who has it or can take it, with less and less work: whoever is answered has the same answer, and the others are named")
    void inverseWithLessWork() {
        PgWorld w = world();
        w.member(S, MIDDLE, "s");
        w.member(MIDDLE, READER, "s");
        w.member("20009", READER, "a");
        AccessQuery q = SELECT.askedFor(PgWorld.SOURCE, S);
        // The catalog asks with the provenance of the direct evaluator.
        AccessEvaluator<PostgresqlFacts> potential = new AccessEvaluator<>() {

            private final PostgresqlPotentialEvaluator e = new PostgresqlPotentialEvaluator();

            @Override
            public Layer layer() {
                return e.layer();
            }

            @Override
            public DependencyRequest dependencies(AccessQuery query) {
                return e.dependencies(query);
            }

            @Override
            public AccessResult evaluate(AccessQuery query, PostgresqlFacts facts, EvaluationProvenance provenance, Work work) {
                return e.evaluate(query, facts, PostgresqlPotentialEvaluator.provenance(PgWorld.CONTEXT, PgWorld.SOURCE), work);
            }
        };
        PostgresqlSubjects everybody = new PostgresqlSubjects(PgWorld.source(IdentityConfidence.CONFIRMED), PgWorld.CONTEXT);
        LongFunction<InverseAnswer> withWork = work -> new InverseEvaluator<>(potential, everybody, 1_000, work).whoCan(q.action(), q.resource(), w.facts());
        InverseAnswer whole = withWork.apply(InverseEvaluator.MAX_WORK);
        assertThat(whole.potential()).extracting(l -> l.subject().nativeId()).containsExactly(S, MIDDLE, "20009");
        assertThat(InverseChecks.stopped(whole, withWork)).isGreaterThan(4);
    }
}
