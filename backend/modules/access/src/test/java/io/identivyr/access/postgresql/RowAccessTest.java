package io.identivyr.access.postgresql;

import static io.identivyr.access.postgresql.PgWorld.relation;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.identivyr.access.AccessEvaluator;
import io.identivyr.access.AccessQuery;
import io.identivyr.access.AccessResult;
import io.identivyr.access.AccessResult.Confirmed;
import io.identivyr.access.AccessResult.Currency;
import io.identivyr.access.AccessResult.Outcome;
import io.identivyr.access.AccessResult.Unknown;
import io.identivyr.access.Condition;
import io.identivyr.access.EvaluationRefusedException;
import io.identivyr.access.Reason;
import io.identivyr.access.Witness.Step;
import io.identivyr.access.Work;
import io.identivyr.access.inverse.InverseChecks;
import io.identivyr.access.postgresql.RowRequest.Command;
import io.identivyr.observation.projection.Projection.Applicability;
import io.identivyr.observation.projection.Projection.EntryResult;
import io.identivyr.observation.projection.Projection.EvaluationContext;
import io.identivyr.observation.projection.ProjectionEvidence.EntryKey;
import io.identivyr.observation.projection.ProjectionEvidence.Kind;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;
import java.util.function.Consumer;
import java.util.stream.IntStream;
import java.util.stream.Stream;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.EnumSource;
import org.junit.jupiter.params.provider.MethodSource;

/** Questions about rows (M2-7, ADR-049 §10 to §12): each layer by itself, and that the whole is never more than its weakest one. */
class RowAccessTest {

    private static final String T = "30000";
    private static final String TABLE = "pg.relation 5.30000";
    private static final LoginAssumption ADMITTED = LoginAssumption.WITHOUT_PASSWORD;

    /** Roles 20001 to 20005; a table of 20005 in a schema open to PUBLIC, with everything granted to 20001, and row security on. */
    private static PgWorld world() {
        PgWorld w = PgWorld.cluster();
        IntStream.rangeClosed(20001, 20005).forEach(i -> w.role("" + i));
        w.object("pg.schema", "5.40000", PgWorld.IN_DB, "20005", "name", "s", "acl_state", "explicit");
        w.grant("pg.schema", "5.40000", PgWorld.IN_DB, 0, "public", "USAGE");
        w.relation(T, "table", "20005", "explicit").fact(TABLE, "row_security", "true");
        w.grant(T, 0, "20001", "SELECT,INSERT,UPDATE,DELETE");
        return w;
    }

    private static AccessQuery query(String role, Command command) {
        return new RowRequest(command, relation(T, command.privilege)).askedFor(PgWorld.SOURCE, role);
    }

    private static RowAccess ask(PgWorld w, String role, Command command, LoginAssumption login) {
        return RowAccess.evaluate(query(role, command), w.facts(), PgWorld.CONTEXT, login);
    }

    private static RowAccess read(PgWorld w, String role) {
        return ask(w, role, Command.READ_ROWS, ADMITTED);
    }

    private static AccessResult rows(PgWorld w, String role) {
        RowSecurityEvaluator l2 = new RowSecurityEvaluator();
        return l2.evaluate(query(role, Command.READ_ROWS), w.facts(), l2.provenance(PgWorld.CONTEXT, PgWorld.SOURCE, ADMITTED));
    }

    private static AccessResult login(PgWorld w, String role, LoginAssumption login) {
        return ask(w, role, Command.READ_ROWS, login).layers().l3();
    }

    private static List<Outcome> outcomes(RowAccess a) {
        return Stream.concat(Stream.of(a.outcome()), a.layers().layers().stream().map(AccessResult::outcome)).toList();
    }

    private static List<String> names(AccessResult r) {
        return ((Confirmed) r).witness().steps().stream().map(Step::name).toList();
    }

    private static Set<String> codes(AccessResult r) {
        Set<String> out = new TreeSet<>();
        r.reasons().forEach(x -> out.add(x.code()));
        return out;
    }

    private static void unknown(AccessResult r, String code, String detail) {
        assertThat(r.outcome()).as("%s", r.reasons()).isEqualTo(Outcome.UNKNOWN);
        assertThat(r.reasons()).contains(new Reason(code, detail));
    }

    // --- The cases of the preparation ---------------------------------------------------------------------------------

    /** What cannot be decided from what is observed, and why. */
    private static final Map<String, String> UNDECIDED = Map.of("Q09", "policy-not-evaluated", "Q11", "role-settings-not-observed", "Q19", "view-definition-not-observed", "Q20",
            "view-definition-not-observed", "Q22", "columns-not-observed", "Q23", "columns-not-observed");

    static Stream<String[]> cases() {
        return GoldenCases.rows("golden-rows.tsv").stream();
    }

    @ParameterizedTest(name = "{0} {5}")
    @MethodSource("cases")
    @DisplayName("The 23 cases that a session ran agree, or are UNKNOWN for the reason that is expected")
    void golden(String id, String topic, String role, String table, String answer, String what) {
        PgWorld w = GoldenCases.world();
        String oid = named(w, "pg.role", "idv_diff_" + role);
        String relation = w.objects.values().stream().filter(o -> o.type().equals("pg.relation") && (o.applicableVersion().facts().get("schema") + "."
                + o.applicableVersion().facts().get("name")).equals(table)).findFirst().orElseThrow().nativeId();
        String database = relation.substring(0, relation.indexOf('.'));
        AccessQuery q = new RowRequest(Command.READ_ROWS, new PostgresqlRequest(PostgresqlRequest.Target.RELATION, "schema:idv_diff_golden." + table.substring(0, 1),
                database, relation, 0, "SELECT")).askedFor(PgWorld.SOURCE, oid);
        RowAccess a = RowAccess.evaluate(q, w.facts(), PgWorld.CONTEXT, ADMITTED);
        assertThat(RowAccess.evaluate(q, w.facts(), PgWorld.CONTEXT, null).outcome()).isNotEqualTo(Outcome.CONFIRMED);
        if (UNDECIDED.containsKey(id)) {
            assertThat(a.outcome()).isEqualTo(Outcome.UNKNOWN);
            assertThat(a.layers().layers()).anyMatch(l -> l.outcome() == Outcome.UNKNOWN && codes(l).equals(Set.of(UNDECIDED.get(id))));
            return;
        }
        assertThat(a.outcome()).as("%s", a).isEqualTo(Set.of("rows", "allowed").contains(answer) ? Outcome.CONFIRMED : Outcome.DENIED);
        assertThat(a.layers().l3().outcome()).isEqualTo(answer.equals("no-login") ? Outcome.DENIED : Outcome.CONFIRMED);
        if (answer.equals("zero")) {
            assertThat(outcomes(a)).as("allowed, and no row").containsExactly(Outcome.DENIED, Outcome.CONFIRMED, Outcome.DENIED, Outcome.CONFIRMED);
        } else if (answer.equals("denied")) {
            assertThat(a.layers().l1().outcome()).isEqualTo(Outcome.DENIED);
        }
    }

    private static String named(PgWorld w, String type, String name) {
        return w.objects.values().stream().filter(o -> o.type().equals(type) && name.equals(o.applicableVersion().facts().get("name"))).findFirst().orElseThrow().nativeId();
    }

    // --- Row security --------------------------------------------------------------------------------------------------

    @Test
    @DisplayName("Off, or not for the role: nothing is taken away; and the derivation says which of these it is")
    void notSubject() {
        PgWorld w = world();
        assertThat(rows(w, "20001").outcome()).isEqualTo(Outcome.DENIED);
        w.fact("pg.role 20001", "bypass_rls", "true");
        assertThat(names(rows(w, "20001"))).containsExactly("pg.role", "role-bypasses-row-security", "pg.relation");
        w.fact(TABLE, "force_row_security", "true");
        assertThat(rows(w, "20001").outcome()).as("FORCE is for the owner only").isEqualTo(Outcome.CONFIRMED);
        w.fact("pg.role 20001", "superuser", "true");
        assertThat(names(rows(w, "20001"))).contains("superuser-bypasses-row-security");
        w.fact(TABLE, "row_security", "false");
        assertThat(names(rows(w, "20003"))).as("FORCE alone does nothing").containsExactly("pg.role", "row-security-is-off", "pg.relation");
        assertThat(rows(w, "20003").currency()).contains(Currency.UNCERTAIN);
        assertThat(codes(rows(w, "20003"))).containsExactly("cross-consistency-scope");
    }

    @Test
    @DisplayName("The owner is exempt, and so is who inherits from it, unless the policies are forced; attributes are not inherited")
    void owner() {
        PgWorld w = world();
        assertThat(names(rows(w, "20005"))).containsExactly("pg.role", "pg.owned-by", "owner-bypasses-row-security", "pg.relation");
        w.member("20001", "20005", "i");
        w.member("20002", "20005", "sa");
        assertThat(names(rows(w, "20001"))).contains("pg.membership", "owner-bypasses-row-security");
        assertThat(rows(w, "20002").outcome()).isEqualTo(Outcome.DENIED);
        assertThat(rows(w, "20002").reasons()).contains(new Reason("identity-switch-available", "pg.role/20005"), new Reason("owner-can-change-row-security", "pg.role/20005"));
        PgWorld x = PgWorld.cluster();
        x.relationships.remove("pg.owned-by 5>10");
        x.role("20001").role("20004").link("pg.owned-by", "pg.database", "5", "pg.role", "20004", PgWorld.CLUSTER);
        x.relation(T, "table", "6171", "default").fact(TABLE, "row_security", "true");
        x.member("20001", "20004", "s");
        assertThat(rows(x, "20001").reasons()).as("the owner is pg_database_owner, of which the owner of this database is a member")
                .contains(new Reason("owner-can-change-row-security", "pg.role/6171"));
        w.fact(TABLE, "force_row_security", "true");
        assertThat(rows(w, "20005").outcome()).isEqualTo(Outcome.DENIED);
        assertThat(rows(w, "20005").reasons()).contains(new Reason("owner-can-change-row-security", "pg.role/20005"));
        assertThat(rows(w, "20001").outcome()).isEqualTo(Outcome.DENIED);
        assertThat(codes(rows(w, "20002"))).as("as the owner it would find none either").doesNotContain("identity-switch-available");
        w.fact("pg.role 20005", "bypass_rls", "true");
        assertThat(rows(w, "20001").outcome()).as("BYPASSRLS is not inherited").isEqualTo(Outcome.DENIED);
        assertThat(codes(rows(w, "20002"))).as("but a switch takes it on").contains("identity-switch-available");
    }

    @Test
    @DisplayName("The owner may be pg_database_owner, whose member is the owner of the database")
    void databaseOwner() {
        PgWorld w = world().relation(T, "table", null, "explicit").fact(TABLE, "row_security", "true");
        w.relationships.remove("pg.owned-by 5.30000>20005");
        w.link("pg.owned-by", "pg.relation", "5.30000", "pg.role", "6171", PgWorld.IN_SCHEMA);
        w.relationships.remove("pg.owned-by 5>10");
        w.link("pg.owned-by", "pg.database", "5", "pg.role", "20002", "cluster");
        assertThat(names(rows(w, "20002"))).contains("owner-is-pg-database-owner", "owner-bypasses-row-security");
        assertThat(rows(w, "20001").outcome()).isEqualTo(Outcome.DENIED);
    }

    @ParameterizedTest
    @CsvSource({"select, READ_ROWS", "insert, INSERT_ROWS", "update, UPDATE_ROWS", "delete, DELETE_ROWS", "all, READ_ROWS INSERT_ROWS UPDATE_ROWS DELETE_ROWS"})
    @DisplayName("A policy is for its command and its roles; one that applies is not evaluated, one that does not lets nothing through")
    void policies(String command, String applies) {
        PgWorld w = world();
        String p = w.policy("50000", T, command, true, "20002");
        w.member("20003", "20002", "i");
        w.member("20004", "20002", "s");
        for (Command c : Command.values()) {
            boolean here = List.of(applies.split(" ")).contains(c.name());
            for (String role : List.of("20002", "20003")) {
                AccessResult r = ask(w, role, c, ADMITTED).layers().l2();
                assertThat(r.outcome()).as("%s %s", role, c).isEqualTo(here ? Outcome.UNKNOWN : Outcome.DENIED);
                assertThat(!here || r.reasons().equals(Set.of(new Reason("policy-not-evaluated", "pg.policy/" + p)))).isTrue();
            }
            assertThat(ask(w, "20001", c, ADMITTED).layers().l2().outcome()).as("for another role").isEqualTo(Outcome.DENIED);
            AccessResult other = ask(w, "20004", c, ADMITTED).layers().l2();
            assertThat(other.outcome()).isEqualTo(Outcome.DENIED);
            assertThat(other.reasons().contains(new Reason("identity-switch-available", "pg.role/20002"))).as("by SET ROLE only").isEqualTo(here);
        }
        w.policy("50001", T, command, true, "public");
        assertThat(ask(w, "20001", Command.valueOf(applies.split(" ")[0]), ADMITTED).layers().l2().outcome()).isEqualTo(Outcome.UNKNOWN);
    }

    @Test
    @DisplayName("A restrictive policy gives nothing by itself, and neither does one without an expression for the command")
    void policiesThatGiveNothing() {
        PgWorld w = world();
        w.policy("50000", T, "all", false, "public");
        assertThat(rows(w, "20001").outcome()).isEqualTo(Outcome.DENIED);
        String p = "pg.policy " + w.policy("50001", T, "all", true, "public");
        w.fact(p, "has_using", "false");
        for (Command c : Command.values()) {
            assertThat(ask(w, "20001", c, ADMITTED).layers().l2().outcome()).as("WITH CHECK only: %s", c).isEqualTo(c == Command.INSERT_ROWS ? Outcome.UNKNOWN : Outcome.DENIED);
        }
        w.fact(p, "has_using", "true").fact(p, "has_with_check", "false");
        assertThat(ask(w, "20001", Command.INSERT_ROWS, ADMITTED).layers().l2().outcome()).as("USING counts for both").isEqualTo(Outcome.UNKNOWN);
        w.fact(p, "has_using", "false");
        assertThat(ask(w, "20001", Command.INSERT_ROWS, ADMITTED).layers().l2().outcome()).isEqualTo(Outcome.DENIED);
        w.fact(p, "has_using", null);
        unknown(ask(w, "20001", Command.INSERT_ROWS, ADMITTED).layers().l2(), "facts-not-readable", p.replace(' ', '/'));
        w.fact(p, "has_using", "false").fact(p, "has_with_check", null);
        unknown(ask(w, "20001", Command.INSERT_ROWS, ADMITTED).layers().l2(), "facts-not-readable", p.replace(' ', '/'));
        assertThat(rows(w, "20001").outcome()).as("WITH CHECK does not matter to a reader").isEqualTo(Outcome.DENIED);
    }

    @Test
    @DisplayName("The rows of a view, a materialized or a foreign table are not those that are observed; a sequence has none")
    void otherRelations() {
        Map.of("view", "view-definition-not-observed", "materialized-view", "materialized-view-state-not-observed", "foreign-table", "foreign-data-not-observed",
                "sequence", "no-such-request", "index", "facts-not-readable").forEach((kind, why) -> {
                    PgWorld w = world().fact(TABLE, "kind", kind).fact(TABLE, "row_security", "false");
                    unknown(rows(w, "20001"), why, "pg.relation/5.30000");
                    assertThat(read(w, "10").outcome()).as("a superuser too").isEqualTo(Outcome.UNKNOWN);
                });
        assertThat(rows(world().fact(TABLE, "kind", "partitioned-table"), "20001").outcome()).isEqualTo(Outcome.DENIED);
    }

    record Doubt(String what, Consumer<PgWorld> doubt, String code, String detail) {
        @Override
        public String toString() {
            return what;
        }
    }

    /** Each takes one certainty away from "no policy is for 20001": there is one for 20002, and 20001 is no member of it. */
    static Stream<Doubt> doubts() {
        String p = "pg.policy 5.50000";
        String name = "pg.policy/5.50000";
        return Stream.of(new Doubt("the policy", w -> w.state(p, Applicability.UNKNOWN), "premise-unknown", name),
                new Doubt("its relation", w -> w.state("pg.policy-on 5.50000>5.30000", Applicability.UNKNOWN), "premise-unknown", "pg.policy-on/5.50000>5.30000"),
                new Doubt("no relation", w -> w.relationships.remove("pg.policy-on 5.50000>5.30000"), "facts-incomplete", name),
                new Doubt("its role", w -> w.state("pg.policy-role 5.50000>20002", Applicability.UNKNOWN), "premise-unknown", "pg.policy-role/5.50000>20002"),
                new Doubt("a role that is missing", w -> w.fact(p, "role_count", "2"), "facts-incomplete", name),
                new Doubt("how many roles", w -> w.fact(p, "role_count", null), "facts-incomplete", name),
                new Doubt("PUBLIC", w -> w.fact(p, "applies_to_public", null), "facts-not-readable", name),
                new Doubt("a membership", w -> w.state("pg.membership " + w.member("20001", "20002", "i"), Applicability.UNKNOWN), "premise-unknown", "pg.membership/901"),
                new Doubt("a membership of the owner", w -> w.state("pg.membership " + w.member("20001", "20005", "i"), Applicability.UNKNOWN), "premise-unknown",
                        "pg.membership/901"),
                new Doubt("the owner", w -> w.state("pg.owned-by 5.30000>20005", Applicability.UNKNOWN), "premise-unknown", "pg.owned-by/5.30000>20005"),
                new Doubt("no owner", w -> w.relationships.remove("pg.owned-by 5.30000>20005"), "facts-incomplete", "pg.relation/5.30000"),
                new Doubt("row security", w -> w.fact(TABLE, "row_security", null), "facts-not-readable", "pg.relation/5.30000"),
                new Doubt("SUPERUSER", w -> w.fact("pg.role 20001", "superuser", null), "facts-not-readable", "pg.role/20001"),
                new Doubt("BYPASSRLS", w -> w.fact("pg.role 20001", "bypass_rls", "perhaps"), "facts-not-readable", "pg.role/20001"),
                new Doubt("the subject", w -> w.state("pg.role 20001", Applicability.UNKNOWN), "premise-unknown", "pg.role/20001"),
                new Doubt("no subject", w -> w.objects.remove("pg.role 20001"), "subject-not-observed", "pg.role/20001"),
                new Doubt("no relation at all", w -> w.objects.remove(TABLE), "object-not-observed", "pg.relation/5.30000"),
                new Doubt("a version that is not known", w -> w.role("6500", "pg_new"), "out-of-domain", "server-version"),
                new Doubt("the entry of the policies", w -> w.cover(new EntryKey(PgWorld.IN_SCHEMA, Kind.OBJECT, "pg.policy"), EntryResult.PARTIAL), "coverage-partial",
                        "pg/schema:app.s/OBJECT/pg.policy"),
                new Doubt("the entry of their roles", w -> w.coverage.remove(new EntryKey(PgWorld.IN_SCHEMA, Kind.RELATIONSHIP, "pg.policy-role")), "coverage-not-reported",
                        "pg/schema:app.s/RELATIONSHIP/pg.policy-role"));
    }

    @ParameterizedTest
    @MethodSource("doubts")
    @DisplayName("No row is DENIED while anything that could let one through is in doubt")
    void doubts(Doubt d) {
        PgWorld w = world();
        w.policy("50000", T, "select", true, "20002");
        assertThat(rows(w, "20001").outcome()).isEqualTo(Outcome.DENIED);
        d.doubt().accept(w);
        AccessResult r = rows(w, "20001");
        assertThat(r.outcome()).isEqualTo(Outcome.UNKNOWN);
        assertThat(r.reasons()).anyMatch(x -> x.code().equals(d.code()));
        if (!d.code().startsWith("coverage")) {
            assertThat(r.reasons()).contains(new Reason(d.code(), d.detail()));
        }
    }

    @Test
    @DisplayName("No DENIED of any layer without each of the entries it depends on, and those of the relation are among them")
    void everyEntry() {
        PgWorld w = world().fact("pg.role 20001", "can_login", "false");
        AccessQuery q = query("20001", Command.READ_ROWS);
        Set<String> rows = new TreeSet<>();
        for (RowLayer layer : List.of(new RowSecurityEvaluator(), new LoginEvaluator())) {
            assertThat(layer.evaluate(q, w.facts(), layer.provenance(PgWorld.CONTEXT, "pg", null)).outcome()).isEqualTo(Outcome.DENIED);
            for (EntryKey k : layer.dependencies(q).entries().get("pg")) {
                PgWorld less = w.copy();
                less.coverage.remove(k);
                AccessResult r = layer.evaluate(q, less.facts(), layer.provenance(PgWorld.CONTEXT, "pg", null));
                assertThat(r.outcome()).as("%s without %s", layer.layer(), k).isEqualTo(Outcome.UNKNOWN);
                if (k.partition().equals(PgWorld.IN_SCHEMA)) {
                    rows.add(k.type());
                }
            }
        }
        assertThat(new LoginEvaluator().dependencies(q).entries().get("pg")).extracting(EntryKey::type).containsExactlyInAnyOrder("pg.role", "pg.database");
        assertThat(((AccessResult.Denied) rows(world(), "20001")).limits()).contains(Reason.of("cross-consistency-scope"), Reason.of("indirect-paths-not-modelled"));
        assertThat(rows).containsExactly("pg.owned-by", "pg.policy", "pg.policy-on", "pg.policy-role", "pg.relation");
    }

    @Test
    @DisplayName("Doubts that cannot matter do not count: what a policy says that is for others, and FORCE for who is not the owner")
    void harmlessDoubts() {
        PgWorld w = world();
        String p = "pg.policy " + w.policy("50000", T, "delete", true, "20002");
        w.state("pg.policy-role 5.50000>20002", Applicability.UNKNOWN);
        assertThat(rows(w, "20001").outcome()).as("for another command").isEqualTo(Outcome.DENIED);
        w.fact(p, "command", "select").fact(p, "permissive", "false");
        assertThat(rows(w, "20001").outcome()).as("restrictive").isEqualTo(Outcome.DENIED);
        w.fact(p, "permissive", null);
        assertThat(rows(w, "20001").outcome()).isEqualTo(Outcome.UNKNOWN);
        w.fact(p, "permissive", "true").fact(p, "command", "other");
        assertThat(rows(w, "20001").outcome()).as("a command that is not known").isEqualTo(Outcome.UNKNOWN);
        w = world().fact(TABLE, "force_row_security", null);
        assertThat(rows(w, "20001").outcome()).isEqualTo(Outcome.DENIED);
        unknown(rows(w, "20005"), "facts-not-readable", "pg.relation/5.30000");
        w.fact(TABLE, "force_row_security", "true").state("pg.owned-by 5.30000>20005", Applicability.UNKNOWN);
        assertThat(rows(w, "20001").outcome()).as("nobody is exempt as owner").isEqualTo(Outcome.DENIED);
        w = world();
        w.policy("50000", "30001", "select", true, "public");
        assertThat(rows(w, "20001").outcome()).as("a policy of another relation").isEqualTo(Outcome.DENIED);
        w = world().fact(TABLE, "row_security", "false").fact("pg.role 20001", "bypass_rls", null);
        assertThat(rows(w, "20001").outcome()).as("an attribute that is not needed").isEqualTo(Outcome.CONFIRMED);
    }

    @Test
    @DisplayName("What the role could do about it: a role to switch to, one to take, and one that cannot be told")
    void openWays() {
        PgWorld w = world();
        w.policy("50000", T, "select", true, "20002");
        w.member("20001", "20003", "a");
        assertThat(codes(rows(w, "20001"))).as("20003 finds no row either").containsExactly("assumption", "cross-consistency-scope", "indirect-paths-not-modelled");
        w.member("20003", "20002", "i");
        assertThat(rows(w, "20001").reasons()).contains(new Reason("role-change-available", "pg.role/20002"));
        w.member("20001", "20004", "s");
        w.state("pg.membership " + w.member("20004", "20002", "i"), Applicability.UNKNOWN);
        assertThat(rows(w, "20001").reasons()).contains(new Reason("identity-switch-available", "pg.role/20002")).noneMatch(r -> r.code().equals("role-change-available"));
        w = world();
        w.member("20001", "20004", "s");
        w.fact("pg.role 20004", "bypass_rls", null);
        assertThat(rows(w, "20001").reasons()).contains(new Reason("identity-switch-available", "pg.role/20004"));
        w.fact("pg.role 20004", "bypass_rls", "false").fact("pg.role 20004", "superuser", "true");
        assertThat(rows(w, "20001").reasons()).contains(new Reason("identity-switch-available", "pg.role/20004"));
        w = world();
        w.policy("50000", T, "delete", true, "20002");
        w.member("20001", "20002", "s");
        assertThat(codes(rows(w, "20001"))).as("a policy that lets nothing through for this command").doesNotContain("identity-switch-available");
        PgWorld x = world();
        x.member("20001", "20003", "s");
        x.member("20001", "20004", "s");
        x.policy("50000", T, "select", true, "20002");
        x.relationships.remove("pg.granted-role " + x.member("20003", "20002", "i") + ">20002");
        assertThat(rows(x, "20001").reasons()).contains(new Reason("identity-switch-available", "pg.role/any"));
    }

    // --- The login ----------------------------------------------------------------------------------------------------

    @Test
    @DisplayName("Without an assumption the login is not decided, and the answer names what would decide it")
    void noAssumption() {
        PgWorld w = world().fact(TABLE, "row_security", "false");
        Unknown u = (Unknown) login(w, "20001", null);
        assertThat(u.reasons()).containsExactly(Reason.of("pg-hba-not-observed"));
        assertThat(u.residual()).containsExactly(Condition.of("login-admitted", "pg.database/5"));
        assertThat(outcomes(ask(w, "20001", Command.READ_ROWS, null))).containsExactly(Outcome.UNKNOWN, Outcome.CONFIRMED, Outcome.CONFIRMED, Outcome.UNKNOWN);
        assertThat(login(w, "10", null).outcome()).as("a superuser too").isEqualTo(Outcome.UNKNOWN);
        w.fact("pg.role 20001", "valid_until", "2000-01-01T00:00:00Z");
        assertThat(codes(login(w, "20001", null))).containsExactly("password-expired", "pg-hba-not-observed");
    }

    @ParameterizedTest
    @EnumSource(LoginAssumption.class)
    @DisplayName("With one, the answer is CONFIRMED on that condition and never definitive")
    void assumption(LoginAssumption login) {
        PgWorld w = world().fact(TABLE, "row_security", "false");
        RowAccess a = ask(w, "20001", Command.READ_ROWS, login);
        assertThat(outcomes(a)).containsOnly(Outcome.CONFIRMED);
        assertThat(a.layers().conditionalOn()).containsExactly(LoginAssumption.KEY);
        assertThat(a.layers().definitive()).isFalse();
        assertThat(a.causes()).isEmpty();
        assertThat(names(a.layers().l3())).containsExactly("pg.role", LoginAssumption.KEY, "pg.database", "database-of-the-relation");
        assertThat(a.layers().l3().provenance().assumptions()).containsExactly(Map.entry(LoginAssumption.KEY, login.value));
        assertThat(names(a.layers().l1())).containsSubsequence("public-has-the-default-privileges", "also-needed", "public-is-every-role", "also-needed", "pg.acl-grantee");
    }

    record Refusal(String key, String fact, String value, boolean superuserToo, String code) {
    }

    static Stream<Refusal> refusals() {
        return Stream.of(new Refusal("pg.role 20001", "can_login", "false", true, "role-cannot-log-in"),
                new Refusal("pg.role 20001", "connection_limit", "0", false, "role-connection-limit-is-zero"),
                new Refusal("pg.database 5", "connection_limit", "0", false, "database-connection-limit-is-zero"),
                new Refusal("pg.database 5", "connection_limit", "-2", true, "database-is-invalid"),
                new Refusal("pg.database 5", "allow_connections", "false", true, "database-takes-no-connection"));
    }

    @ParameterizedTest
    @MethodSource("refusals")
    @DisplayName("What is observed can refuse a login, a superuser's too unless it is a limit; one that cannot be read leaves it open")
    void refused(Refusal x) {
        for (boolean superuser : List.of(false, true)) {
            PgWorld w = world().fact("pg.role 20001", "superuser", "" + superuser).fact(x.key(), x.fact(), x.value());
            RowAccess a = read(w, "20001");
            boolean denied = !superuser || x.superuserToo();
            assertThat(a.layers().l3().outcome()).isEqualTo(denied ? Outcome.DENIED : Outcome.CONFIRMED);
            assertThat(a.outcome()).isEqualTo(!superuser || x.superuserToo() ? Outcome.DENIED : Outcome.CONFIRMED);
            assertThat(a.causes().contains(Reason.of(x.code()))).isEqualTo(denied);
            assertThat(login(w, "20001", null).outcome()).as("needs no assumption").isEqualTo(denied ? Outcome.DENIED : Outcome.UNKNOWN);
            assertThat(codes(login(w, "20001", null))).contains(denied ? "indirect-paths-not-modelled" : "pg-hba-not-observed");
            w.fact(x.key(), x.fact(), null);
            unknown(login(w, "20001", ADMITTED), "facts-not-readable", x.key().replace(' ', '/'));
        }
        PgWorld w = world().fact("pg.role 20001", "superuser", null).fact(x.key(), x.fact(), x.value());
        assertThat(login(w, "20001", ADMITTED).outcome()).isEqualTo(x.superuserToo() ? Outcome.DENIED : Outcome.UNKNOWN);
        w = world().fact(x.key(), x.fact(), x.value());
        w.cover(new EntryKey("cluster", Kind.OBJECT, "pg.role"), EntryResult.PARTIAL);
        assertThat(login(w, "20001", ADMITTED).outcome()).as("an incomplete run").isEqualTo(Outcome.UNKNOWN);
    }

    @ParameterizedTest
    @CsvSource({"2000-01-01T00:00:00Z, true", "2100-01-01T00:00:00Z, false", "infinity, false", "-infinity, true", "2026-12-23T00:00:00Z, false", "2026-12-22T23:59:59Z, true"})
    @DisplayName("VALID UNTIL ends a password and nothing else")
    void expiry(String until, boolean expired) {
        PgWorld w = world().fact("pg.role 20001", "valid_until", until);
        assertThat(login(w, "20001", LoginAssumption.PASSWORD).outcome()).isEqualTo(expired ? Outcome.DENIED : Outcome.CONFIRMED);
        assertThat(login(w, "20001", LoginAssumption.WITHOUT_PASSWORD).outcome()).isEqualTo(Outcome.CONFIRMED);
        assertThat(ask(w, "20001", Command.READ_ROWS, LoginAssumption.PASSWORD).causes().contains(Reason.of("password-expired"))).isEqualTo(expired);
        w.fact("pg.role 20001", "valid_until", "44 BC");
        unknown(login(w, "20001", LoginAssumption.PASSWORD), "facts-not-readable", "pg.role/20001");
    }

    @Test
    @DisplayName("A role or a database that is not observed, or in doubt, and a version that is not known leave the login open")
    void loginInDoubt() {
        PgWorld w = world();
        w.state("pg.role 20001", Applicability.UNKNOWN);
        unknown(login(w, "20001", ADMITTED), "premise-unknown", "pg.role/20001");
        w = world();
        w.objects.remove("pg.database 5");
        unknown(login(w, "20001", ADMITTED), "object-not-observed", "pg.database/5");
        unknown(login(world().role("6500", "pg_new"), "20001", ADMITTED), "out-of-domain", "server-version");
        unknown(login(world().fact("pg.role 20001", "connection_limit", "many"), "20001", ADMITTED), "facts-not-readable", "pg.role/20001");
    }

    // --- Privileges, and the whole ------------------------------------------------------------------------------------

    @Test
    @DisplayName("CONNECT, USAGE and the privilege are all needed, and each has its own answer")
    void privileges() {
        PgWorld w = world().fact(TABLE, "row_security", "false");
        w.objects.keySet().removeIf(k -> k.contains("schema:5.40000"));
        w.relationships.keySet().removeIf(k -> k.contains("schema:5.40000"));
        w.fact("pg.schema 5.40000", "acl_state", "empty");
        RowAccess a = read(w, "20001");
        assertThat(a.privileges()).extracting(p -> p.query().action().name()).containsExactly("CONNECT", "USAGE", "SELECT");
        assertThat(a.privileges()).extracting(AccessResult::outcome).containsExactly(Outcome.CONFIRMED, Outcome.DENIED, Outcome.CONFIRMED);
        assertThat(outcomes(a)).containsExactly(Outcome.DENIED, Outcome.DENIED, Outcome.CONFIRMED, Outcome.CONFIRMED);
        assertThat(a.causes()).containsExactly(new Reason("privilege-not-held", "USAGE"));
        w = world();
        w.fact("pg.database 5", "acl_state", "empty");
        w.member("20001", "20002", "s");
        w.grant("pg.database", "5", "cluster", 0, "20002", "CONNECT");
        w.fact("pg.database 5", "acl_state", "explicit");
        a = read(w, "20001");
        assertThat(codes(a.privileges().getFirst())).contains("identity-switch-available");
        assertThat(a.layers().l1().outcome()).isEqualTo(Outcome.DENIED);
        assertThat(codes(a.layers().l1())).as("no session, no switch").doesNotContain("identity-switch-available");
        for (String options : List.of("a", "sa", "s")) {
            // From another database: with ADMIN by GRANT ... WITH INHERIT TRUE, with SET if the role can grant.
            PgWorld x = w.copy();
            x.member("20003", "20002", options);
            AccessResult l1 = read(x, "20003").layers().l1();
            assertThat(l1.reasons()).as(options).contains(new Reason("role-change-available", "pg.role/20002"));
            assertThat(codes(l1)).as(options).doesNotContain("identity-switch-available");
        }
        assertThat(ask(world(), "20003", Command.DELETE_ROWS, ADMITTED).causes()).contains(new Reason("privilege-not-held", "DELETE"));
        w = world();
        w.member("20003", "20001", "s");
        assertThat(codes(read(w, "20003").layers().l1())).as("within the session there is one").contains("identity-switch-available");
    }

    /** Role 20003 cannot read the table; 20002 is the role that a session of it could begin as. */
    private static PgWorld startingAs(String options) {
        PgWorld w = world().fact(TABLE, "row_security", "false");
        w.member("20003", "20002", options);
        return w;
    }

    private static void perhaps(RowAccess a, String role) {
        assertThat(a.outcome()).isEqualTo(Outcome.UNKNOWN);
        assertThat(a.causes()).isEmpty();
        Set<Reason> why = Set.of(new Reason("role-settings-not-observed", "pg.role/" + role));
        assertThat(a.layers().layers()).anyMatch(l -> l.reasons().equals(why)).noneMatch(l -> l.outcome() == Outcome.DENIED);
    }

    @Test
    @DisplayName("Not denied while a session could begin as a role that gets to the rows: the settings that say so are not observed")
    void startsAsAnotherRole() {
        PgWorld w = startingAs("s");
        assertThat(read(w, "20003").outcome()).as("the other role has nothing").isEqualTo(Outcome.DENIED);
        w.grant(T, 0, "20002", "SELECT");
        perhaps(read(w, "20003"), "20002");
        assertThat(read(w, "20003").privileges().getLast().outcome()).as("the privilege itself is not held").isEqualTo(Outcome.DENIED);
        assertThat(ask(w, "20003", Command.DELETE_ROWS, ADMITTED).causes()).as("which it does not have").containsExactly(new Reason("privilege-not-held", "DELETE"));
        assertThat(ask(w, "20003", Command.READ_ROWS, null).outcome()).isEqualTo(Outcome.UNKNOWN);
        for (String options : List.of("a", "")) {
            PgWorld x = startingAs(options);
            x.grant(T, 0, "20002", "SELECT");
            assertThat(read(x, "20003").outcome()).as("no SET: %s", options).isEqualTo(Outcome.DENIED);
        }
        w = startingAs("s");
        w.grant(T, 1, "20002", "SELECT");
        assertThat(codes(read(w, "20003").privileges().getLast())).as("no notice says it").doesNotContain("identity-switch-available");
        perhaps(read(w, "20003"), "20002");
        w = startingAs("s");
        w.member("20002", "20004", "i");
        String entry = w.grant(T, 1, "20004", "SELECT");
        perhaps(read(w, "20003"), "20002");
        w.relationships.remove("pg.acl-grantee " + entry + ">20004");
        assertThat(read(w, "20003").outcome()).as("granted to nobody knows whom").isEqualTo(Outcome.UNKNOWN);
        w = startingAs("s");
        entry = w.grant(T, 1, "20002", "INSERT");
        assertThat(read(w, "20003").outcome()).as("another privilege on the column").isEqualTo(Outcome.DENIED);
        w.fact("pg.acl-entry " + entry, "privileges", null);
        assertThat(read(w, "20003").outcome()).as("which privileges was not read").isEqualTo(Outcome.UNKNOWN);
        w = world().fact(TABLE, "row_security", "false");
        w.fact("pg.membership " + w.member("20003", "20002", "s"), "set_option", null);
        w.grant(T, 1, "20002", "SELECT");
        perhaps(read(w, "20003"), "20002");
        w = startingAs("s").fact("pg.role 20002", "superuser", "true");
        perhaps(read(w, "20003"), "20002");
        w = startingAs("s");
        w.member("20002", "20004", "s");
        w.member("20004", "20001", "i");
        perhaps(read(w, "20003"), "20004");
        w.cover(new EntryKey("cluster", Kind.OBJECT, "pg.membership"), EntryResult.PARTIAL);
        assertThat(read(w, "20003").outcome()).as("memberships not observed as a whole").isEqualTo(Outcome.UNKNOWN);
        w = startingAs("s");
        w.relationships.remove("pg.granted-role " + w.member("20003", "20002", "s") + ">20002");
        assertThat(read(w, "20003").outcome()).as("a role that is not known").isEqualTo(Outcome.UNKNOWN);
    }

    @Test
    @DisplayName("Every part that denies has to be one that such a role could have")
    void everyPart() {
        PgWorld w = world();
        w.member("20003", "20001", "s");
        assertThat(read(w, "20003").outcome()).as("20001 may read, and finds no row").isEqualTo(Outcome.DENIED);
        w = world();
        w.member("20003", "20002", "s");
        w.fact("pg.role 20002", "bypass_rls", "true");
        assertThat(read(w, "20003").outcome()).as("20002 would find every row, and may not read").isEqualTo(Outcome.DENIED);
        assertThat(read(w, "20003").causes()).containsExactlyInAnyOrder(new Reason("privilege-not-held", "SELECT"), Reason.of("no-policy-lets-a-row-through"));
        w.grant(T, 0, "20002", "SELECT");
        perhaps(read(w, "20003"), "20002");
        w.objects.keySet().removeIf(k -> k.contains("schema:5.40000"));
        w.relationships.keySet().removeIf(k -> k.contains("schema:5.40000"));
        w.fact("pg.schema 5.40000", "acl_state", "empty");
        assertThat(read(w, "20003").outcome()).as("nor may 20002 use the schema").isEqualTo(Outcome.DENIED);
        w = world().fact("pg.role 20002", "bypass_rls", "true");
        w.member("20003", "20002", "s");
        w.grant(T, 1, "public", "SELECT");
        perhaps(read(w, "20003"), "20002");
        w = world();
        w.member("20001", "20002", "s");
        w.grant(T, 0, "20002", "SELECT");
        w.policy("50000", T, "select", true, "20002");
        perhaps(read(w, "20001"), "20002");
        assertThat(read(w, "20001").layers().l1().outcome()).isEqualTo(Outcome.CONFIRMED);
    }

    @Test
    @DisplayName("A login or a CONNECT that is refused stays refused: the settings are read later, and CONNECT is that of the role that logs in")
    void refusedBeforeTheSettings() {
        PgWorld w = startingAs("s").fact("pg.role 20003", "can_login", "false");
        w.grant(T, 0, "20002", "SELECT");
        assertThat(read(w, "20003").causes()).containsExactlyInAnyOrder(Reason.of("role-cannot-log-in"), new Reason("privilege-not-held", "SELECT"));
        w = startingAs("s").fact("pg.database 5", "acl_state", "empty");
        w.grant(T, 0, "20002", "SELECT");
        assertThat(read(w, "20003").outcome()).isEqualTo(Outcome.DENIED);
        w.fact("pg.database 5", "acl_state", "explicit").grant("pg.database", "5", "cluster", 0, "20003", "CONNECT");
        perhaps(read(w, "20003"), "20002");
    }

    @Test
    @DisplayName("Granted column by column it may be every column: not decided, except for DELETE, which has none")
    void columns() {
        PgWorld w = world().fact(TABLE, "row_security", "false");
        w.grant(T, 1, "20003", "SELECT,INSERT,UPDATE");
        for (Command c : Command.values()) {
            AccessResult l1 = ask(w, "20003", c, ADMITTED).layers().l1();
            assertThat(l1.outcome()).isEqualTo(c == Command.DELETE_ROWS ? Outcome.DENIED : Outcome.UNKNOWN);
            assertThat(c == Command.DELETE_ROWS || l1.reasons().equals(Set.of(new Reason("columns-not-observed", "pg.relation/schema:app.s/5.30000")))).isTrue();
        }
        unknown(read(world().fact(TABLE, "kind", "sequence"), "20004").layers().l1(), "columns-not-observed", "pg.relation/schema:app.s/5.30000");
    }

    @Test
    @DisplayName("The schema is found by the name in the partition: none or two of it decide nothing")
    void schema() {
        PgWorld w = world();
        w.object("pg.schema", "5.40001", PgWorld.IN_DB, "20005", "name", "other", "acl_state", "empty");
        w.object("pg.schema", "6.40002", "database:elsewhere", "20005", "name", "s", "acl_state", "empty");
        assertThat(read(w, "20001").layers().l1().outcome()).isEqualTo(Outcome.CONFIRMED);
        w.object("pg.schema", "5.40003", PgWorld.IN_DB, "20005", "name", "s", "acl_state", "empty");
        unknown(read(w, "20001").layers().l1(), "ambiguous-name", "pg.schema/database:app/s");
        w.objects.keySet().removeIf(k -> k.startsWith("pg.schema"));
        unknown(read(w, "20001").layers().l1(), "object-not-observed", "pg.schema/database:app/s");
    }

    @Test
    @DisplayName("One layer that denies is enough, whatever is not known about the others")
    void deniedBeforeUnknown() {
        PgWorld w = world();
        w.policy("50000", T, "all", true, "public");
        assertThat(outcomes(ask(w, "20003", Command.READ_ROWS, null))).containsExactly(Outcome.DENIED, Outcome.DENIED, Outcome.UNKNOWN, Outcome.UNKNOWN);
        assertThat(outcomes(ask(w, "20001", Command.READ_ROWS, ADMITTED))).containsExactly(Outcome.UNKNOWN, Outcome.CONFIRMED, Outcome.UNKNOWN, Outcome.CONFIRMED);
        w.cover(new EntryKey(PgWorld.IN_DB, Kind.OBJECT, "pg.schema"), EntryResult.PARTIAL);
        assertThat(read(w, "20003").layers().l1().outcome()).as("the privilege alone denies, on its own coverage").isEqualTo(Outcome.DENIED);
        w.cover(new EntryKey(PgWorld.IN_SCHEMA, Kind.OBJECT, "pg.acl-entry"), EntryResult.PARTIAL);
        assertThat(read(w, "20003").layers().l1().outcome()).isEqualTo(Outcome.UNKNOWN);
    }

    // --- Misuse and bounds --------------------------------------------------------------------------------------------

    @Test
    @DisplayName("Only the four commands, on a relation, of a role; and a catalog has rules of its own")
    void requests() {
        for (Command c : Command.values()) {
            RowRequest r = RowRequest.of(query("20001", c));
            assertThat(r.command()).isEqualTo(c);
            assertThat(r.askedFor("pg", "20001")).isEqualTo(query("20001", c));
        }
        assertThatThrownBy(() -> RowRequest.of(relation(T, "SELECT").askedFor("pg", "20001"))).isInstanceOf(IllegalArgumentException.class);
        AccessQuery q = query("20001", Command.READ_ROWS);
        assertThatThrownBy(() -> RowRequest.of(new AccessQuery(q.subject(), q.action(), PgWorld.column(T, 1, "SELECT").askedFor("pg", "20001").resource())))
                .isInstanceOf(IllegalArgumentException.class);
        AccessQuery catalog = new RowRequest(Command.READ_ROWS, relation("1259", "SELECT")).askedFor("pg", "20001");
        RowAccess a = RowAccess.evaluate(catalog, world().facts(), PgWorld.CONTEXT, ADMITTED);
        unknown(a.layers().l1(), "out-of-domain", "system-relation");
        unknown(a.layers().l2(), "out-of-domain", "system-relation");
        AccessQuery moved = new RowRequest(Command.READ_ROWS, new PostgresqlRequest(PostgresqlRequest.Target.RELATION, "schema:app.t", "5", "5.30000", 0, "SELECT")).askedFor("pg", "20001");
        unknown(RowAccess.evaluate(moved, world().fact(TABLE, "row_security", "false").facts(), PgWorld.CONTEXT, ADMITTED).layers().l2(), "object-not-observed", "pg.relation/5.30000");
    }

    @Test
    @DisplayName("The bound of row security holds at its exact value, and one below refuses instead of answering UNKNOWN")
    void bound() {
        PgWorld w = world();
        w.member("20001", "20002", "isa");
        w.policy("50000", T, "select", true, "20003");
        w.policy("50001", T, "delete", true, "20003");
        // Two policies; the membership twice in each of the searches for the privileges, for SET and for any option.
        assertThat(layer2(w, 8).outcome()).isEqualTo(Outcome.DENIED);
        assertThatThrownBy(() -> layer2(w, 7)).isInstanceOf(EvaluationRefusedException.class).hasMessageContaining("postgresql-max-steps");
        assertThatThrownBy(() -> new RowSecurityEvaluator(0)).isInstanceOf(IllegalArgumentException.class);
        RowPrivilegesEvaluator l1 = new RowPrivilegesEvaluator(1);
        assertThatThrownBy(() -> l1.evaluate(query("20001", Command.READ_ROWS), w.facts(), l1.provenance(PgWorld.CONTEXT, "pg", null))).isInstanceOf(EvaluationRefusedException.class);
        assertThatThrownBy(() -> new RowPrivilegesEvaluator(0)).isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> RowAccess.evaluate(query("20001", Command.READ_ROWS), w.facts(), PgWorld.CONTEXT, ADMITTED, 1, Work.unlimited())).isInstanceOf(EvaluationRefusedException.class);
    }

    @Test
    @DisplayName("The rules of the rows, and each of the three privileges, count on the work that several evaluations share")
    void sharedWork() {
        PgWorld w = world();
        w.member("20001", "20002", "isa");
        w.policy("50000", T, "select", true, "20003");
        w.policy("50001", T, "delete", true, "20003");
        AccessQuery q = query("20001", Command.READ_ROWS);
        RowSecurityEvaluator l2 = new RowSecurityEvaluator();
        // The eight steps of the bound of the evaluator itself, three derivations over the membership, and two policies with a role each.
        assertThat(work(l2, q, w)).isEqualTo(8 + 3 * 14 + 2 * (2 + 1));
        PostgresqlEvaluator single = new PostgresqlEvaluator();
        RowRequest request = RowRequest.of(q);
        long parts = Stream.of(request.connect(), request.usage("5.40000"), request.privilege())
                .mapToLong(r -> work(single, r.askedFor(PgWorld.SOURCE, "20001"), w)).peek(n -> assertThat(n).isPositive()).sum();
        assertThat(work(new RowPrivilegesEvaluator(), q, w)).isEqualTo(parts);
        // The whole: with exactly this much the same answer; with less none, also when it is row security that spends the last of it.
        long rows = work(l2, q, w);
        assertThat(RowAccess.evaluate(q, w.facts(), PgWorld.CONTEXT, ADMITTED, Work.atMost(parts + rows))).isEqualTo(read(w, "20001"));
        for (long less : new long[] {1, parts - 1, parts, parts + 1, parts + rows - 1}) {
            assertThatThrownBy(() -> RowAccess.evaluate(q, w.facts(), PgWorld.CONTEXT, ADMITTED, Work.atMost(less))).as("%s of %s", less, parts + rows)
                    .isInstanceOf(Work.ExhaustedException.class);
        }
    }

    /** What one question takes from the shared work. */
    private static long work(AccessEvaluator<PostgresqlFacts> e, AccessQuery q, PgWorld w) {
        var p = e instanceof RowLayer layer ? layer.provenance(PgWorld.CONTEXT, PgWorld.SOURCE, null) : PostgresqlEvaluator.provenance(PgWorld.CONTEXT, PgWorld.SOURCE);
        return InverseChecks.work(work -> assertThat(e.evaluate(q, w.facts(), p, work)).isEqualTo(e.evaluate(q, w.facts(), p)));
    }

    private static AccessResult layer2(PgWorld w, int steps) {
        RowSecurityEvaluator e = new RowSecurityEvaluator(steps);
        return e.evaluate(query("20001", Command.READ_ROWS), w.facts(), e.provenance(PgWorld.CONTEXT, "pg", null));
    }

    @Test
    @DisplayName("At most fifty reasons are named, and one more says that there are others")
    void reasons() {
        PgWorld w = world();
        IntStream.range(0, 50).forEach(i -> w.policy("" + (50000 + i), T, "all", true, "public"));
        assertThat(rows(w, "20001").reasons()).hasSize(50).noneMatch(r -> r.code().equals("more-reasons"));
        w.policy("50050", T, "all", true, "public");
        assertThat(rows(w, "20001").reasons()).hasSize(51).contains(Reason.of("more-reasons"));
    }

    @Test
    @DisplayName("Every layer says what it takes as given about the server, the settings that nothing observes included")
    void domain() {
        for (AccessResult r : List.of(read(world(), "20001").layers().l1(), read(world(), "20001").layers().l2(), read(world(), "20001").layers().l3())) {
            assertThat(r.provenance().domain()).as(r.provenance().evaluator())
                    .containsAllEntriesOf(PostgresqlEvaluator.provenance(PgWorld.CONTEXT, "pg").domain())
                    .containsEntry("row-security-setting", "on")
                    .containsEntry("constraints-triggers-and-rules", "not considered")
                    .containsEntry("login-event-triggers", "none")
                    .containsEntry("role-and-database-settings", "none that takes an access away")
                    .containsEntry("server-state", "accepts writes, not in recovery");
        }
    }

    @Test
    @DisplayName("Each evaluator refuses the provenance of another, an assumption it does not know and the facts of another source")
    void misuse() {
        PostgresqlFacts facts = world().facts();
        AccessQuery q = query("20001", Command.READ_ROWS);
        RowSecurityEvaluator l2 = new RowSecurityEvaluator();
        LoginEvaluator l3 = new LoginEvaluator();
        assertThatThrownBy(() -> l2.evaluate(q, facts, l3.provenance(PgWorld.CONTEXT, "pg", null))).isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> l2.evaluate(q, facts, PostgresqlEvaluator.provenance(PgWorld.CONTEXT, "pg"))).isInstanceOf(IllegalArgumentException.class);
        var p = l3.provenance(PgWorld.CONTEXT, "pg", null);
        assertThatThrownBy(() -> l3.evaluate(q, facts, changed(p, "1", p.domain(), Map.of()))).isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> l3.evaluate(q, facts, changed(p, "2", Map.of(), Map.of()))).isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> l3.evaluate(q, facts, changed(p, "2", p.domain(), Map.of(LoginAssumption.KEY, "perhaps")))).isInstanceOf(IllegalArgumentException.class);
        var rows = l2.provenance(PgWorld.CONTEXT, "pg", null);
        assertThatThrownBy(() -> l2.evaluate(q, facts, changed(rows, "2", rows.domain(), Map.of("another", "one")))).isInstanceOf(IllegalArgumentException.class);
        EvaluationContext other = new EvaluationContext(Instant.EPOCH, "cfg", Map.of("other", "e"));
        AccessQuery there = new RowRequest(Command.READ_ROWS, relation(T, "SELECT")).askedFor("other", "20001");
        assertThatThrownBy(() -> l3.evaluate(there, facts, l3.provenance(other, "other", null))).isInstanceOf(IllegalArgumentException.class);
        assertThat(l2.layer()).isEqualTo(AccessResult.Layer.L2);
        assertThat(new RowPrivilegesEvaluator().evaluate(q, facts, new RowPrivilegesEvaluator().provenance(PgWorld.CONTEXT, "pg", null)).outcome()).isEqualTo(Outcome.CONFIRMED);
        assertThat(new RowPrivilegesEvaluator().dependencies(q).entries().get("pg")).extracting(k -> k.partition() + " " + k.type())
                .contains("database:app pg.schema", "schema:app.s pg.relation", "cluster pg.database", "database:app pg.acl-entry");
    }

    private static io.identivyr.access.EvaluationProvenance changed(io.identivyr.access.EvaluationProvenance p, String version, Map<String, String> domain, Map<String, String> assumptions) {
        return new io.identivyr.access.EvaluationProvenance(p.evaluatedAt(), p.configurationDigest(), p.epochs(), p.evaluator(), version, domain, assumptions);
    }
}
