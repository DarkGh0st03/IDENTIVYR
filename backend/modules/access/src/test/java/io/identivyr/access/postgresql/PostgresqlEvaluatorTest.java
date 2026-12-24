package io.identivyr.access.postgresql;

import static io.identivyr.access.postgresql.PgWorld.column;
import static io.identivyr.access.postgresql.PgWorld.database;
import static io.identivyr.access.postgresql.PgWorld.relation;
import static io.identivyr.access.postgresql.PgWorld.schema;
import static io.identivyr.access.postgresql.PgWorld.toRole;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatIllegalArgumentException;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.identivyr.access.AccessResult;
import io.identivyr.access.AccessResult.Confirmed;
import io.identivyr.access.AccessResult.Currency;
import io.identivyr.access.AccessResult.Denied;
import io.identivyr.access.AccessResult.Layer;
import io.identivyr.access.AccessResult.Outcome;
import io.identivyr.access.EvaluationProvenance;
import io.identivyr.access.EvaluationRefusedException;
import io.identivyr.access.Reason;
import io.identivyr.access.Witness.Step;
import io.identivyr.observation.projection.Projection.Applicability;
import io.identivyr.observation.projection.Projection.CoverageEntryState;
import io.identivyr.observation.projection.Projection.EntryResult;
import io.identivyr.observation.projection.Projection.EvidenceScope;
import io.identivyr.observation.projection.ProjectionEvidence.EntryKey;
import io.identivyr.observation.projection.ProjectionEvidence.Kind;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;
import java.util.UUID;
import java.util.function.Consumer;
import java.util.stream.IntStream;
import java.util.stream.Stream;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.EnumSource;
import org.junit.jupiter.params.provider.MethodSource;
import org.junit.jupiter.params.provider.ValueSource;

/** The rules of ADR-049 one by one, and above all what is not known: it is UNKNOWN with its reason, never DENIED. */
class PostgresqlEvaluatorTest {

    private static final String T = "30000";
    private static final PostgresqlRequest SELECT = relation(T, "SELECT");
    private static final String READ_ALL = "6181";
    private static final String WRITE_ALL = "6182";
    private static final String DATABASE_OWNER = "6171";

    /** Roles 20001 to 20005, and a table of 20005 with an explicit ACL that gives SELECT to 20002. */
    private static PgWorld world() {
        PgWorld w = PgWorld.cluster();
        IntStream.rangeClosed(20001, 20005).forEach(i -> w.role("" + i));
        w.relation(T, "table", "20005", "explicit");
        w.grant(T, 0, "20002", "SELECT");
        return w;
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

    private static List<String> names(AccessResult r) {
        return ((Confirmed) r).witness().steps().stream().map(Step::name).toList();
    }

    // --- Derivations ---------------------------------------------------------------------------------------------------

    @Test
    @DisplayName("The witness goes from the role to the object through every fact it rests on")
    void witness() {
        PgWorld w = world();
        String m = w.member("20001", "20002", "i");
        Confirmed c = (Confirmed) w.ask("20001", SELECT);
        assertThat(c.layer()).isEqualTo(Layer.L1);
        assertThat(names(c)).containsExactly("pg.role", "pg.member", "pg.membership", "pg.granted-role", "pg.role", "pg.acl-grantee", "pg.acl-entry", "pg.acl-on",
                "pg.relation");
        assertThat(c.witness().steps().get(2).to().nativeId()).isEqualTo(m);
        assertThat(c.witness().steps().getFirst().from()).isEqualTo(c.query().subject().ref());
        assertThat(c.witness().steps().getLast().to()).isEqualTo(c.query().resource().ref());
    }

    @Test
    @DisplayName("Roles and the objects of a database are never known to be of one moment; one scope is (OD-06)")
    void currency() {
        PgWorld w = world();
        w.member("20001", "20002", "i");
        assertThat(w.ask("20002", SELECT).currency()).contains(Currency.UNCERTAIN);
        assertThat(codes(w.ask("20002", SELECT))).containsExactly("cross-consistency-scope");
        assertThat(w.ask("10", SELECT).currency()).as("a superuser too: the object and the role").contains(Currency.UNCERTAIN);
        assertThat(w.ask("20001", toRole("20002", "USAGE")).currency()).contains(Currency.CONTEMPORARY);
        assertThat(w.ask("20001", database("CONNECT")).currency()).contains(Currency.CONTEMPORARY);
        // Two runs of the cluster's own entries are two moments as well.
        EntryKey roles = new EntryKey("cluster", Kind.OBJECT, "pg.role");
        var entry = w.coverage.get(roles);
        w.coverage.put(roles, new CoverageEntryState(roles, true, true, EntryResult.COMPLETE_ELIGIBLE, null, null, null, null, null,
                entry.freshness(), List.of(), new EvidenceScope(new UUID(1, 1), "cluster")));
        assertThat(w.ask("20001", database("CONNECT")).currency()).contains(Currency.UNCERTAIN);
        w.coverage.remove(roles);
        assertThat(w.ask("20001", toRole("20002", "USAGE")).currency()).as("no scope is not one scope").contains(Currency.UNCERTAIN);
        w.coverage.clear();
        assertThat(w.ask("20001", toRole("20002", "USAGE")).currency()).as("nor if none is known").contains(Currency.UNCERTAIN);
    }

    @Test
    @DisplayName("An uncertain premise qualifies the answer, and a contemporary derivation is preferred to it")
    void prefersContemporary() {
        PgWorld w = world();
        String direct = w.member("20001", "20002", "i");
        w.state("pg.membership " + direct, Applicability.UNCERTAIN);
        assertThat(w.ask("20001", toRole("20002", "USAGE")).currency()).contains(Currency.UNCERTAIN);
        w.member("20001", "20003", "i");
        w.member("20003", "20002", "i");
        Confirmed c = (Confirmed) w.ask("20001", toRole("20002", "USAGE"));
        assertThat(c.currency()).as("the longer way is the certain one").contains(Currency.CONTEMPORARY);
        assertThat(c.witness().steps()).hasSize(10);
        // The same between two grants: that to the role itself is the shorter way, and the one in doubt.
        PgWorld x = world();
        x.member("20001", "20002", "i");
        x.state("pg.acl-entry " + x.grant(T, 0, "20001", "SELECT"), Applicability.UNCERTAIN);
        assertThat(names(x.ask("20001", SELECT))).contains("pg.membership");
    }

    @Test
    @DisplayName("Of equal derivations the one with the lowest ids is given")
    void equalDerivations() {
        PgWorld w = world();
        w.member("20001", "20003", "i");
        w.member("20001", "20004", "i");
        w.member("20001", "20005", "i");
        w.member("20004", "20002", "i");
        w.member("20005", "20002", "i");
        assertThat(((Confirmed) w.ask("20001", toRole("20002", "USAGE"))).witness().steps()).extracting(s -> s.to().nativeId()).contains("20004");
    }

    @ParameterizedTest
    @CsvSource({"i,  CONFIRMED, CONFIRMED, DENIED", "s,  CONFIRMED, DENIED, CONFIRMED", "a,  CONFIRMED, DENIED, DENIED", "'', CONFIRMED, DENIED, DENIED",
            "is, CONFIRMED, CONFIRMED, CONFIRMED"})
    @DisplayName("Each option of a membership gives its own answer, and being a member needs none")
    void options(String options, Outcome member, Outcome usage, Outcome set) {
        PgWorld w = world();
        w.member("20001", "20002", options);
        w.fact("pg.role 20001", "inherit", "false");
        assertThat(w.ask("20001", toRole("20002", "MEMBER")).outcome()).isEqualTo(member);
        assertThat(w.ask("20001", toRole("20002", "USAGE")).outcome()).isEqualTo(usage);
        assertThat(w.ask("20001", toRole("20002", "SET")).outcome()).isEqualTo(set);
        assertThat(w.ask("20001", SELECT).outcome()).as("a privilege needs INHERIT, whatever the attribute of the role").isEqualTo(usage);
    }

    @Test
    @DisplayName("The attribute NOINHERIT decides nothing, and one inheriting grant of several is enough")
    void severalGrantsOfOneMembership() {
        PgWorld w = world();
        w.member("20001", "20002", "s");
        assertThat(w.ask("20001", SELECT).outcome()).isEqualTo(Outcome.DENIED);
        w.member("20001", "20002", "i");
        w.member("20001", "20002", "a");
        assertThat(w.ask("20001", SELECT).outcome()).isEqualTo(Outcome.CONFIRMED);
    }

    @Test
    @DisplayName("A role is itself; the owner of a database is pg_database_owner in it, and for nobody's question about roles")
    void itself() {
        PgWorld w = world();
        for (String p : List.of("MEMBER", "USAGE", "SET")) {
            assertThat(w.ask("20001", toRole("20001", p)).outcome()).isEqualTo(Outcome.CONFIRMED);
        }
        assertThat(w.ask("10", toRole("20001", "SET")).outcome()).as("a superuser").isEqualTo(Outcome.CONFIRMED);
        assertThat(w.ask("20001", toRole("10", "MEMBER")).outcome()).isEqualTo(Outcome.DENIED);
    }

    @Test
    @DisplayName("SUPERUSER counts for the role that has it, and is not inherited")
    void superuser() {
        PgWorld w = world();
        w.member("20001", "20003", "is").toString();
        w.fact("pg.role 20003", "superuser", "true");
        assertThat(names(w.ask("20003", relation(T, "DELETE")))).containsExactly("pg.role", "superuser-bypasses-every-check", "pg.relation");
        AccessResult r = w.ask("20001", relation(T, "DELETE"));
        assertThat(r.outcome()).isEqualTo(Outcome.DENIED);
        assertThat(r.reasons()).as("but it can become it").contains(new Reason("identity-switch-available", "pg.role/20003"));
        w.fact("pg.role 20001", "superuser", null);
        unknown(w.ask("20001", relation(T, "DELETE")), "facts-not-readable", "pg.role/20001");
        assertThat(w.ask("20001", toRole("20003", "USAGE")).outcome()).as("what is true anyhow stays true").isEqualTo(Outcome.CONFIRMED);
    }

    @Test
    @DisplayName("Default, empty and explicit are three cases")
    void aclStates() {
        PgWorld w = world().relation("30001", "table", "20005", "default").relation("30002", "table", "20005", "empty");
        assertThat(names(w.ask("20005", relation("30001", "TRUNCATE")))).containsExactly("pg.role", "pg.owned-by", "owner-has-the-default-privileges", "pg.relation");
        assertThat(w.ask("20005", relation("30002", "SELECT")).outcome()).isEqualTo(Outcome.DENIED);
        assertThat(codes(w.ask("20005", relation("30002", "SELECT")))).contains("owner-can-grant");
        assertThat(w.ask("20005", SELECT).outcome()).as("an explicit ACL without the owner").isEqualTo(Outcome.DENIED);
        assertThat(w.ask("20001", relation("30001", "SELECT")).outcome()).as("nothing for PUBLIC").isEqualTo(Outcome.DENIED);
        w.member("20001", "20005", "i");
        assertThat(w.ask("20001", relation("30001", "SELECT")).outcome()).isEqualTo(Outcome.CONFIRMED);
    }

    @Test
    @DisplayName("Only a database gives PUBLIC something by default, and not CREATE")
    void databaseDefaults() {
        PgWorld w = world().object("pg.schema", "5.40000", PgWorld.IN_DB, "20005", "name", "s", "acl_state", "default");
        assertThat(names(w.ask("20001", database("CONNECT")))).containsExactly("pg.role", "public-has-the-default-privileges", "pg.database");
        assertThat(w.ask("20001", database("TEMPORARY")).outcome()).isEqualTo(Outcome.CONFIRMED);
        assertThat(w.ask("20001", database("CREATE")).outcome()).isEqualTo(Outcome.DENIED);
        assertThat(w.ask("20001", schema("40000", "USAGE")).outcome()).isEqualTo(Outcome.DENIED);
        assertThat(w.ask("20005", schema("40000", "CREATE")).outcome()).isEqualTo(Outcome.CONFIRMED);
        w.fact("pg.database 5", "acl_state", "empty");
        AccessResult r = w.ask("20001", database("CONNECT"));
        assertThat(r.outcome()).isEqualTo(Outcome.DENIED);
        assertThat(codes(r)).as("one moment").containsExactly("indirect-paths-not-modelled");
        assertThat(codes(w.ask("20001", database("TEMPORARY")))).containsExactly("indirect-paths-not-modelled");
    }

    @Test
    @DisplayName("PUBLIC is everybody, also as the grantee of one column")
    void toPublic() {
        PgWorld w = world();
        w.grant(T, 0, "public", "INSERT,UPDATE");
        w.grant(T, 2, "public", "SELECT");
        assertThat(names(w.ask("20001", relation(T, "UPDATE")))).containsExactly("pg.role", "public-is-every-role", "pg.acl-entry", "pg.acl-on", "pg.relation");
        assertThat(w.ask("20001", column(T, 2, "SELECT")).outcome()).isEqualTo(Outcome.CONFIRMED);
        assertThat(w.ask("20001", column(T, 1, "SELECT")).outcome()).isEqualTo(Outcome.DENIED);
        AccessResult whole = w.ask("20001", SELECT);
        assertThat(whole.outcome()).isEqualTo(Outcome.DENIED);
        assertThat(codes(whole)).contains("granted-on-columns");
        assertThat(codes(w.ask("20001", relation(T, "DELETE")))).doesNotContain("granted-on-columns");
    }

    @Test
    @DisplayName("A column that has no grant of its own is not known to exist, and a CONFIRMED says so")
    void unknownColumn() {
        PgWorld w = world();
        w.grant(T, 2, "20003", "UPDATE");
        assertThat(codes(w.ask("20002", column(T, 1, "SELECT")))).containsExactly("column-not-observed", "cross-consistency-scope");
        assertThat(codes(w.ask("20002", column(T, 2, "SELECT")))).containsExactly("cross-consistency-scope");
        assertThat(codes(w.ask("10", column(T, 1, "SELECT")))).contains("column-not-observed");
        assertThat(codes(w.ask("10", column(T, 2, "SELECT")))).doesNotContain("column-not-observed");
        assertThat(codes(w.ask("20002", SELECT))).doesNotContain("column-not-observed");
    }

    @Test
    @DisplayName("pg_database_owner is the owner of the database of the object")
    void databaseOwner() {
        PgWorld w = world();
        w.grant(T, 0, DATABASE_OWNER, "DELETE");
        w.object("pg.database", "6", PgWorld.CLUSTER, "20003", "name", "other", "acl_state", "default");
        w.relationships.remove("pg.owned-by 5>10");
        w.link("pg.owned-by", "pg.database", "5", "pg.role", "20004", PgWorld.CLUSTER);
        w.member("20001", "20004", "i");
        w.member("20002", "20004", "sa");
        PostgresqlRequest delete = relation(T, "DELETE");
        assertThat(names(w.ask("20004", delete))).startsWith("pg.role", "pg.owned-by", "owner-is-pg-database-owner", "pg.role", "pg.acl-grantee");
        assertThat(w.ask("20001", delete).outcome()).as("inherits from the owner").isEqualTo(Outcome.CONFIRMED);
        assertThat(w.ask("20002", delete).outcome()).as("does not inherit").isEqualTo(Outcome.DENIED);
        assertThat(w.ask("20003", delete).outcome()).as("owns another database").isEqualTo(Outcome.DENIED);
        // Without an owner it could be anybody.
        w.relationships.remove("pg.owned-by 5>20004");
        unknown(w.ask("20003", delete), "facts-incomplete", "pg.database/5");
        w.link("pg.owned-by", "pg.database", "5", "pg.role", "20004", PgWorld.CLUSTER).link("pg.owned-by", "pg.database", "5", "pg.role", "20003", PgWorld.CLUSTER);
        unknown(w.ask("20003", delete), "ambiguous-owner", "pg.database/5");
        unknown(w.ask("20005", delete), "ambiguous-owner", "pg.database/5");
        w.state("pg.owned-by 5>20003", Applicability.UNKNOWN);
        unknown(w.ask("20003", delete), "premise-unknown", "pg.owned-by/5>20003");
        assertThat(w.ask("20004", delete).outcome()).as("one whose state is unknown does not contradict the observed one").isEqualTo(Outcome.CONFIRMED);
    }

    @ParameterizedTest
    @CsvSource({"6181, SELECT", "6182, INSERT|UPDATE|DELETE", "6337, MAINTAIN", "3373, ''"})
    @DisplayName("A predefined role gives what the server gives it, and nothing else")
    void predefinedRoles(String role, String given) {
        PgWorld w = world().object("pg.schema", "5.40000", PgWorld.IN_DB, "20005", "name", "s", "acl_state", "default");
        w.member("20001", role, "i");
        for (String p : List.of("SELECT", "INSERT", "UPDATE", "DELETE", "TRUNCATE", "REFERENCES", "TRIGGER", "MAINTAIN")) {
            boolean yes = List.of(given.split("\\|")).contains(p);
            assertThat(w.ask("20001", relation(T, p)).outcome()).as(p).isEqualTo(yes ? Outcome.CONFIRMED : Outcome.DENIED);
            if (Set.of("SELECT", "INSERT", "UPDATE", "REFERENCES").contains(p)) {
                assertThat(w.ask("20001", column(T, 1, p)).outcome()).as(p).isEqualTo(yes ? Outcome.CONFIRMED : Outcome.DENIED);
            }
        }
        boolean data = role.equals(READ_ALL) || role.equals(WRITE_ALL);
        assertThat(w.ask("20001", schema("40000", "USAGE")).outcome()).isEqualTo(data ? Outcome.CONFIRMED : Outcome.DENIED);
        assertThat(w.ask("20001", schema("40000", "CREATE")).outcome()).isEqualTo(Outcome.DENIED);
        assertThat(w.ask("20001", database("CREATE")).outcome()).isEqualTo(Outcome.DENIED);
    }

    @Test
    @DisplayName("pg_read_all_data reads a sequence and pg_write_all_data sets it; neither has its USAGE")
    void predefinedRolesOnSequences() {
        PgWorld w = world().relation("30001", "sequence", "20005", "default");
        w.member("20001", READ_ALL, "i");
        w.member("20002", WRITE_ALL, "i");
        assertThat(w.ask("20001", relation("30001", "SELECT")).outcome()).isEqualTo(Outcome.CONFIRMED);
        assertThat(w.ask("20001", relation("30001", "USAGE")).outcome()).isEqualTo(Outcome.DENIED);
        assertThat(w.ask("20002", relation("30001", "UPDATE")).outcome()).isEqualTo(Outcome.CONFIRMED);
        AccessResult r = w.ask("20002", relation("30001", "SELECT"));
        assertThat(r.outcome()).isEqualTo(Outcome.DENIED);
        assertThat(codes(r)).as("its columns can be granted, and are not read").contains("columns-not-observed");
        assertThat(codes(w.ask("20002", relation("30001", "USAGE")))).doesNotContain("columns-not-observed");
        assertThat(codes(w.ask("20002", SELECT))).doesNotContain("columns-not-observed");
        for (String who : List.of("10", "20002")) {
            unknown(w.ask(who, column("30001", 1, "SELECT")), "columns-not-observed", "pg.relation/5.30001");
        }
    }

    // --- What a DENIED leaves open -------------------------------------------------------------------------------------

    private static final Reason INDIRECT = Reason.of("indirect-paths-not-modelled");

    @Test
    @DisplayName("Any option of a membership is a step towards a change: inherited first and administered then, and one that cannot be read")
    void changesByAnyOption() {
        PgWorld w = world();
        w.member("20001", "20003", "i");
        w.member("20003", "20002", "a");
        w.member("20003", "20005", "a");
        assertThat(w.ask("20001", relation(T, "SELECT")).reasons()).contains(new Reason("role-change-available", "pg.role/20002"), new Reason("owner-can-grant", "pg.role/20005"));
        PgWorld x = world();
        String none = "pg.membership " + x.member("20001", "20002", "");
        assertThat(codes(x.ask("20001", toRole("20002", "SET")))).as("a membership without options").containsExactly("indirect-paths-not-modelled");
        x.fact(none, "inherit_option", null);
        assertThat(codes(x.ask("20001", toRole("20002", "SET")))).as("the first option could be true, the others are not").contains("role-change-available");
    }

    @Test
    @DisplayName("A privilege of a database given to pg_database_owner is its owner's; one for PUBLIC and for a role could be anybody's")
    void granteesOfADatabase() {
        PgWorld w = world().fact("pg.database 5", "acl_state", "explicit");
        w.relationships.remove("pg.owned-by 5>10");
        w.link("pg.owned-by", "pg.database", "5", "pg.role", "20003", "cluster");
        w.grant("pg.database", "5", "cluster", 0, "6171", "CONNECT,CREATE");
        assertThat(names(w.ask("20003", database("CREATE")))).contains("owner-is-pg-database-owner");
        assertThat(w.ask("20003", database("CONNECT")).outcome()).isEqualTo(Outcome.CONFIRMED);
        assertThat(w.ask("20001", database("CONNECT")).outcome()).isEqualTo(Outcome.DENIED);
        PgWorld x = world();
        x.grant(T, 0, "public", "DELETE");
        x.link("pg.acl-grantee", "pg.acl-entry", "relation:5." + T + "/public/10", "pg.role", "20001", PgWorld.IN_SCHEMA);
        for (String role : List.of("20001", "20004")) {
            unknown(x.ask(role, relation(T, "DELETE")), "facts-incomplete", "pg.acl-entry/relation:5." + T + "/public/10");
        }
    }

    @Test
    @DisplayName("Who may switch to a role and also take it is told only of the switch, except for CONNECT: no session, no switch")
    void switchAndChange() {
        Reason change = new Reason("role-change-available", "pg.role/20002");
        Reason toSwitch = new Reason("identity-switch-available", "pg.role/20002");
        PgWorld w = world().fact("pg.database 5", "acl_state", "explicit");
        w.grant("pg.database", "5", "cluster", 0, "20002", "CONNECT,CREATE,TEMPORARY");
        w.member("20003", "20002", "sa");
        assertThat(w.ask("20003", database("CONNECT")).outcome()).isEqualTo(Outcome.DENIED);
        assertThat(w.ask("20003", database("CONNECT")).reasons()).contains(toSwitch, change);
        for (String privilege : List.of("CREATE", "TEMPORARY")) {
            assertThat(w.ask("20003", database(privilege)).outcome()).as(privilege).isEqualTo(Outcome.DENIED);
            assertThat(w.ask("20003", database(privilege)).reasons()).as(privilege).contains(toSwitch).doesNotContain(change);
        }
        w.member("20004", "20002", "a");
        assertThat(w.ask("20004", database("CREATE")).reasons()).as("without the switch it is told").contains(change).doesNotContain(toSwitch);
    }

    @Test
    @DisplayName("A DENIED names a role that may be switched to, one that may be taken, and what the owner may give itself")
    void openWays() {
        PgWorld w = world();
        w.member("20001", "20003", "s");
        assertThat(codes(w.ask("20001", SELECT))).as("a role without the privilege is no way").doesNotContain("identity-switch-available", "role-change-available");
        w.member("20003", "20002", "i");
        assertThat(w.ask("20001", SELECT).reasons()).as("the role to switch to, not the one that has the grant").contains(
                new Reason("identity-switch-available", "pg.role/20003"));
        w.member("20004", "20002", "a");
        assertThat(w.ask("20004", SELECT).reasons()).contains(new Reason("role-change-available", "pg.role/20002"));
        assertThat(codes(w.ask("20004", SELECT))).doesNotContain("identity-switch-available", "owner-can-grant");
        assertThat(w.ask("20004", toRole("20002", "SET")).reasons()).containsExactly(INDIRECT, new Reason("role-change-available", "pg.role/20002"));
        assertThat(w.ask("20001", toRole("20002", "USAGE")).reasons()).containsExactly(new Reason("identity-switch-available", "pg.role/20003"), INDIRECT);
        assertThat(w.ask("20001", toRole("20002", "SET")).reasons()).as("SET ROLE asks about the user of the session, also after a switch").containsExactly(INDIRECT,
                new Reason("role-change-available", "pg.role/20002"));
        assertThat(w.ask("20004", toRole("20003", "MEMBER")).reasons()).as("no membership leads there").containsExactly(INDIRECT);
        w.fact("pg.role 20002", "superuser", "true");
        assertThat(w.ask("20004", toRole("20003", "MEMBER")).reasons()).as("but one leads to a superuser").containsExactly(INDIRECT,
                new Reason("role-change-available", "pg.role/20002"));
        w.fact("pg.role 20002", "superuser", "false");
        w.member("20004", "20005", "s");
        assertThat(w.ask("20004", relation(T, "DELETE")).reasons()).contains(new Reason("owner-can-grant", "pg.role/20005"));
        assertThat(w.ask("20001", relation(T, "DELETE")).reasons()).noneMatch(r -> r.code().equals("owner-can-grant"));
    }

    @Test
    @DisplayName("A role that only might be switched to is named too, whatever is not known about it")
    void openWaysInDoubt() {
        PgWorld w = world();
        String m = w.member("20001", "20002", "s");
        w.state("pg.membership " + m, Applicability.UNKNOWN);
        unknown(w.ask("20001", SELECT), "premise-unknown", "pg.membership/" + m);
        w.state("pg.membership " + m, Applicability.CONTEMPORARY).fact("pg.membership " + m, "set_option", null);
        AccessResult r = w.ask("20001", SELECT);
        assertThat(r.outcome()).as("whether it may switch is not known, and that it does not inherit is").isEqualTo(Outcome.DENIED);
        assertThat(r.reasons()).contains(new Reason("identity-switch-available", "pg.role/20002"));
        w = world();
        w.member("20001", "20003", "s");
        m = w.member("20003", "20002", "i");
        w.state("pg.membership " + m, Applicability.UNKNOWN);
        assertThat(w.ask("20001", SELECT).reasons()).as("the second membership could allow a second switch").contains(
                new Reason("identity-switch-available", "pg.role/20002"));
        w.relationships.remove("pg.granted-role " + m + ">20002");
        assertThat(w.ask("20001", SELECT).reasons()).as("the role to switch to, whatever its membership leads to, and not the subject").contains(
                new Reason("identity-switch-available", "pg.role/20003"));
        w.member("20001", "20004", "s");
        assertThat(w.ask("20001", SELECT).reasons()).as("not said to be one of two").contains(new Reason("identity-switch-available", "pg.role/any"));
        PgWorld x = world();
        x.member("20001", "20003", "s");
        x.fact("pg.role 20003", "superuser", null);
        assertThat(codes(x.ask("20001", SELECT))).contains("identity-switch-available");
    }

    @Test
    @DisplayName("Every DENIED says that views, functions, programs and the like are not looked at")
    void indirectPaths() {
        PgWorld w = world().object("pg.schema", "5.40000", PgWorld.IN_DB, "20005", "name", "s", "acl_state", "default");
        for (PostgresqlRequest q : List.of(SELECT, column(T, 1, "UPDATE"), schema("40000", "USAGE"), database("CREATE"), toRole("20002", "USAGE"))) {
            assertThat(codes(w.ask("20001", q))).as("%s", q).contains("indirect-paths-not-modelled");
        }
        Denied d = (Denied) w.ask("20001", SELECT);
        assertThat(d.limits()).isEqualTo(d.reasons()).extracting(Reason::code).contains("cross-consistency-scope");
        assertThat(d.currency()).contains(Currency.UNCERTAIN);
        assertThat(w.ask("20001", toRole("20002", "USAGE")).currency()).as("a DENIED is never the last word").contains(Currency.UNCERTAIN);
    }

    // --- What is not known -----------------------------------------------------------------------------------------------

    static Stream<EntryKey> entries() {
        return new PostgresqlEvaluator().dependencies(SELECT.askedFor("pg", "20001")).entries().get("pg").stream();
    }

    @ParameterizedTest
    @MethodSource("entries")
    @DisplayName("No DENIED without complete coverage of every entry it rests on; a CONFIRMED needs only its premises")
    void coverage(EntryKey entry) {
        for (EntryResult result : EntryResult.values()) {
            PgWorld w = world();
            w.cover(entry, result);
            assertThat(w.ask("20001", SELECT).outcome()).as("%s", result).isEqualTo(result == EntryResult.COMPLETE_ELIGIBLE ? Outcome.DENIED : Outcome.UNKNOWN);
            assertThat(w.ask("20002", SELECT).outcome()).isEqualTo(Outcome.CONFIRMED);
        }
        PgWorld w = world();
        w.coverage.remove(entry);
        AccessResult r = w.ask("20001", SELECT);
        assertThat(r.outcome()).isEqualTo(Outcome.UNKNOWN);
        assertThat(r.reasons()).anyMatch(x -> x.code().startsWith("coverage-") && x.detail().contains(entry.type()));
    }

    @Test
    @DisplayName("The entries are those of the roles, of the owner of the database and of the object, and no others")
    void dependencies() {
        assertThat(entries().map(k -> k.partition() + " " + k.type())).containsExactlyInAnyOrder("cluster pg.role", "cluster pg.membership", "cluster pg.member",
                "cluster pg.granted-role", "cluster pg.database", "cluster pg.owned-by", "schema:app.s pg.relation", "schema:app.s pg.acl-entry",
                "schema:app.s pg.owned-by", "schema:app.s pg.acl-on", "schema:app.s pg.acl-grantee");
        PostgresqlEvaluator e = new PostgresqlEvaluator();
        assertThat(e.dependencies(toRole("20002", "SET").askedFor("pg", "20001")).entries().get("pg")).extracting(EntryKey::type)
                .containsExactlyInAnyOrder("pg.role", "pg.membership", "pg.member", "pg.granted-role");
        assertThat(e.dependencies(schema("40000", "USAGE").askedFor("pg", "20001")).entries().get("pg")).extracting(EntryKey::partition).contains("database:app");
        assertThat(e.layer()).isEqualTo(Layer.L1);
    }

    record Doubt(String what, Consumer<PgWorld> doubt, String code, String detail) {
        @Override
        public String toString() {
            return what;
        }
    }

    private static Doubt doubt(String what, Consumer<PgWorld> doubt, String code, String detail) {
        return new Doubt(what, doubt, code, detail);
    }

    private static final String ENTRY = "relation:5.30000/20002/10";

    /** 20001 is a member of 20002, which has SELECT: each of these takes one certainty of that away. */
    static Stream<Doubt> doubts() {
        String m = "pg.membership 901";
        return Stream.of(
                doubt("the membership", w -> w.state(m, Applicability.UNKNOWN), "premise-unknown", "pg.membership/901"),
                doubt("its member", w -> w.state("pg.member 901>20001", Applicability.UNKNOWN), "premise-unknown", "pg.member/901>20001"),
                doubt("its role", w -> w.state("pg.granted-role 901>20002", Applicability.UNKNOWN), "premise-unknown", "pg.granted-role/901>20002"),
                doubt("no member", w -> w.relationships.remove("pg.member 901>20001"), "facts-incomplete", "pg.membership/901"),
                doubt("no role", w -> w.relationships.remove("pg.granted-role 901>20002"), "facts-incomplete", "pg.membership/901"),
                doubt("two members", w -> w.link("pg.member", "pg.membership", "901", "pg.role", "20003", "cluster"), "facts-incomplete", "pg.membership/901"),
                doubt("no INHERIT option", w -> w.fact(m, "inherit_option", null), "facts-not-readable", "pg.membership/901"),
                doubt("an INHERIT option that is no option", w -> w.fact(m, "inherit_option", "yes"), "facts-not-readable", "pg.membership/901"),
                doubt("the granted role itself", w -> w.state("pg.role 20002", Applicability.UNKNOWN), "premise-unknown", "pg.role/20002"),
                doubt("the granted role is not there", w -> w.objects.remove("pg.role 20002"), "unresolved-reference", "pg.role/20002"),
                doubt("the grant", w -> w.state("pg.acl-entry " + ENTRY, Applicability.UNKNOWN), "premise-unknown", "pg.acl-entry/" + ENTRY),
                doubt("its grantee", w -> w.state("pg.acl-grantee " + ENTRY + ">20002", Applicability.UNKNOWN), "premise-unknown", "pg.acl-grantee/" + ENTRY + ">20002"),
                doubt("its object", w -> w.state("pg.acl-on " + ENTRY + ">5.30000", Applicability.UNKNOWN), "premise-unknown", "pg.acl-on/" + ENTRY + ">5.30000"),
                doubt("no grantee", w -> w.relationships.remove("pg.acl-grantee " + ENTRY + ">20002"), "facts-incomplete", "pg.acl-entry/" + ENTRY),
                doubt("no object", w -> w.relationships.remove("pg.acl-on " + ENTRY + ">5.30000"), "facts-incomplete", "pg.acl-entry/" + ENTRY),
                doubt("no privileges", w -> w.fact("pg.acl-entry " + ENTRY, "privileges", null), "facts-not-readable", "pg.acl-entry/" + ENTRY),
                doubt("no kind of object", w -> w.fact("pg.acl-entry " + ENTRY, "object_kind", null), "facts-not-readable", "pg.acl-entry/" + ENTRY),
                doubt("a column without its number", w -> w.fact("pg.acl-entry " + ENTRY, "object_kind", "column"), "facts-not-readable", "pg.acl-entry/" + ENTRY),
                doubt("PUBLIC and a role at once", w -> w.fact("pg.acl-entry " + ENTRY, "grantee_public", "maybe").relationships.remove("pg.acl-grantee " + ENTRY + ">20002"),
                        "facts-incomplete", "pg.acl-entry/" + ENTRY),
                doubt("no ACL state", w -> w.fact("pg.relation 5.30000", "acl_state", null), "facts-not-readable", "pg.relation/5.30000"),
                doubt("an ACL that is empty and has an entry", w -> w.fact("pg.relation 5.30000", "acl_state", "empty"), "contradictory-facts", "pg.relation/5.30000"),
                doubt("an ACL that is default and has an entry", w -> w.fact("pg.relation 5.30000", "acl_state", "default"), "contradictory-facts", "pg.relation/5.30000"),
                doubt("an explicit ACL without an entry", w -> {
                    w.objects.remove("pg.acl-entry " + ENTRY);
                    w.relationships.keySet().removeIf(k -> k.contains(ENTRY));
                }, "facts-incomplete", "pg.relation/5.30000"),
                doubt("the subject", w -> w.state("pg.role 20001", Applicability.UNKNOWN), "premise-unknown", "pg.role/20001"),
                doubt("no subject", w -> w.objects.remove("pg.role 20001"), "subject-not-observed", "pg.role/20001"),
                doubt("the relation", w -> w.state("pg.relation 5.30000", Applicability.UNKNOWN), "premise-unknown", "pg.relation/5.30000"),
                doubt("no relation", w -> w.objects.remove("pg.relation 5.30000"), "object-not-observed", "pg.relation/schema:app.s/5.30000"),
                doubt("no kind of relation", w -> w.fact("pg.relation 5.30000", "kind", null), "facts-not-readable", "pg.relation/5.30000"),
                doubt("a kind of relation that is not known", w -> w.fact("pg.relation 5.30000", "kind", "index"), "facts-not-readable", "pg.relation/5.30000"));
    }

    @ParameterizedTest
    @MethodSource("doubts")
    @DisplayName("What a derivation would need and is not certain gives UNKNOWN with its reason")
    void doubts(Doubt d) {
        PgWorld w = world();
        w.member("20001", "20002", "i");
        assertThat(w.ask("20001", SELECT).outcome()).isEqualTo(Outcome.CONFIRMED);
        d.doubt().accept(w);
        unknown(w.ask("20001", SELECT), d.code(), d.detail());
    }

    @Test
    @DisplayName("Entries that contradict the built-in privileges put these in doubt too, and a grant on a column is no entry of the relation")
    void contradictoryState() {
        PgWorld w = world();
        w.fact("pg.relation 5.30000", "acl_state", "default");
        unknown(w.ask("20005", SELECT), "contradictory-facts", "pg.relation/5.30000");
        w.relation("30001", "table", "20005", "explicit");
        w.grant("30001", 1, "20002", "SELECT");
        unknown(w.ask("20001", relation("30001", "SELECT")), "facts-incomplete", "pg.relation/5.30001");
    }

    @Test
    @DisplayName("A doubt that cannot matter does not count")
    void harmlessDoubts() {
        PgWorld w = world();
        String m = w.member("20003", "20002", "i");
        w.state("pg.membership " + m, Applicability.UNKNOWN);
        assertThat(w.ask("20001", SELECT).outcome()).as("the membership of another role").isEqualTo(Outcome.DENIED);
        w.grant(T, 0, "20004", "SELECT");
        w.state("pg.acl-entry relation:5.30000/20004/10", Applicability.UNKNOWN);
        assertThat(w.ask("20001", SELECT).outcome()).as("the grant to another role").isEqualTo(Outcome.DENIED);
        w.grant(T, 1, "20001", "SELECT");
        w.state("pg.acl-entry column:5.30000.1/20001/10", Applicability.UNKNOWN);
        assertThat(w.ask("20001", SELECT).outcome()).as("the grant on a column").isEqualTo(Outcome.DENIED);
        assertThat(codes(w.ask("20001", SELECT))).contains("granted-on-columns");
        assertThat(w.ask("20001", column(T, 2, "SELECT")).outcome()).isEqualTo(Outcome.DENIED);
        unknown(w.ask("20001", column(T, 1, "SELECT")), "premise-unknown", "pg.acl-entry/column:5.30000.1/20001/10");
        String no = w.member("20001", "20002", "s");
        w.fact("pg.membership " + no, "admin_option", null);
        assertThat(w.ask("20001", SELECT).outcome()).as("an option that is not asked about").isEqualTo(Outcome.DENIED);
    }

    @Test
    @DisplayName("An item that a complete run did not find is absent")
    void absent() {
        PgWorld w = world();
        String m = w.member("20001", "20002", "i");
        w.state("pg.membership " + m, Applicability.NOT_OBSERVED_IN_COMPLETE_RUN);
        assertThat(w.ask("20001", SELECT).outcome()).isEqualTo(Outcome.DENIED);
        w.state("pg.role 20001", Applicability.NOT_OBSERVED_IN_COMPLETE_RUN);
        unknown(w.ask("20001", SELECT), "subject-not-observed", "pg.role/20001");
    }

    @ParameterizedTest
    @EnumSource(Applicability.class)
    @DisplayName("Only two states make a premise")
    void states(Applicability a) {
        PgWorld w = world();
        String m = w.member("20001", "20002", "i");
        w.state("pg.membership " + m, a);
        boolean usable = a == Applicability.CONTEMPORARY || a == Applicability.UNCERTAIN;
        assertThat(w.ask("20001", SELECT).outcome() == Outcome.CONFIRMED).isEqualTo(usable);
    }

    @Test
    @DisplayName("A membership whose member or role cannot be told could be anybody's, to any role")
    void anybody() {
        PgWorld w = world();
        String m = w.member("20003", "20004", "i");
        w.relationships.remove("pg.granted-role " + m + ">20004");
        unknown(w.ask("20003", SELECT), "facts-incomplete", "pg.membership/" + m);
        unknown(w.ask("20003", toRole("20005", "USAGE")), "facts-incomplete", "pg.membership/" + m);
        assertThat(w.ask("20001", SELECT).outcome()).isEqualTo(Outcome.DENIED);
        w.relationships.remove("pg.member " + m + ">20003");
        unknown(w.ask("20001", SELECT), "facts-incomplete", "pg.membership/" + m);
        w.fact("pg.membership " + m, "inherit_option", "false");
        unknown(w.ask("20001", SELECT), "facts-incomplete", "pg.membership/" + m);
        PgWorld x = world();
        String n = x.member("20001", "20004", "s");
        x.relationships.remove("pg.granted-role " + n + ">20004");
        x.state("pg.membership " + n, Applicability.CONTEMPORARY);
        unknown(x.ask("20001", SELECT), "facts-incomplete", "pg.membership/" + n);
    }

    @Test
    @DisplayName("An object has one owner: with two, none or one in doubt it could be anybody")
    void owners() {
        PgWorld w = world().relation("30001", "table", "20003", "default");
        PostgresqlRequest q = relation("30001", "SELECT");
        w.link("pg.owned-by", "pg.relation", "5.30001", "pg.role", "20004", PgWorld.IN_SCHEMA);
        unknown(w.ask("20003", q), "ambiguous-owner", "pg.relation/5.30001");
        unknown(w.ask("20001", q), "ambiguous-owner", "pg.relation/5.30001");
        w.state("pg.owned-by 5.30001>20004", Applicability.UNKNOWN);
        assertThat(w.ask("20003", q).outcome()).isEqualTo(Outcome.CONFIRMED);
        unknown(w.ask("20004", q), "premise-unknown", "pg.owned-by/5.30001>20004");
        assertThat(w.ask("20001", q).outcome()).isEqualTo(Outcome.DENIED);
        w.relationships.remove("pg.owned-by 5.30001>20003");
        unknown(w.ask("20001", q), "premise-unknown", "pg.owned-by/5.30001>20004");
        w.relationships.remove("pg.owned-by 5.30001>20004");
        unknown(w.ask("20001", q), "facts-incomplete", "pg.relation/5.30001");
    }

    @Test
    @DisplayName("A default privilege is a promise about later objects, and gives nothing on this one")
    void defaultAcl() {
        PgWorld w = world();
        String id = w.grant(T, 0, "20001", "SELECT");
        w.fact("pg.acl-entry " + id, "object_kind", "default");
        assertThat(w.ask("20001", SELECT).outcome()).isEqualTo(Outcome.DENIED);
    }

    @Test
    @DisplayName("An object is that of its own partition")
    void partitions() {
        PgWorld w = world();
        var o = w.objects.get("pg.relation 5.30000");
        w.put("pg.relation", "5.30000", "schema:app.t", o.applicableVersion().facts());
        unknown(w.ask("20002", SELECT), "object-not-observed", "pg.relation/schema:app.s/5.30000");
    }

    // --- The server -----------------------------------------------------------------------------------------------------

    @Test
    @DisplayName("Predefined roles that no supported version has are out of the domain; ones that fit none are not enough for a DENIED")
    void serverVersion() {
        PgWorld later = world().role("6400", "pg_something_new");
        assertThat(later.ask("20002", SELECT).reasons()).containsExactly(new Reason("out-of-domain", "server-version"));
        PgWorld renamed = world().role("6304", "pg_other");
        assertThat(renamed.ask("10", SELECT).reasons()).containsExactly(new Reason("out-of-domain", "server-version"));
        PgWorld gap = world();
        gap.objects.remove("pg.role 3373");
        unknown(gap.ask("20001", SELECT), "server-version-not-determined", "");
        assertThat(gap.ask("20002", SELECT).outcome()).isEqualTo(Outcome.CONFIRMED);
        PgWorld doubt = world();
        doubt.state("pg.role 6181", Applicability.UNKNOWN);
        unknown(doubt.ask("20001", SELECT), "server-version-not-determined", "");
        assertThat(doubt.ask("20002", SELECT).outcome()).isEqualTo(Outcome.CONFIRMED);
        PgWorld bootstrap = world().role("10", "admin");
        assertThat(bootstrap.ask("20001", SELECT).outcome()).as("the first role has any name").isEqualTo(Outcome.DENIED);
        PgWorld last = world().role("16383", "pg_x");
        assertThat(codes(last.ask("20001", SELECT))).containsExactly("out-of-domain");
        PgWorld first = world().role("16384", "x");
        assertThat(first.ask("20001", SELECT).outcome()).isEqualTo(Outcome.DENIED);
    }

    @Test
    @DisplayName("MAINTAIN needs the version: 16 has none, and one that is not determined might")
    void maintain() {
        PgWorld w = world();
        w.objects.remove("pg.role 6337");
        unknown(w.ask("10", relation(T, "MAINTAIN")), "server-version-not-determined", "");
        w.objects.remove("pg.role 6392");
        unknown(w.ask("10", relation(T, "MAINTAIN")), "no-such-request", "server-version/MAINTAIN");
        assertThat(w.ask("20001", SELECT).outcome()).isEqualTo(Outcome.DENIED);
    }

    @ParameterizedTest
    @ValueSource(strings = {"1259", "16383"})
    @DisplayName("A catalog has rules of its own")
    void catalogs(String oid) {
        PgWorld w = world().relation(oid, "table", "10", "default").relation("16384", "table", "10", "default");
        assertThat(w.ask("10", relation(oid, "SELECT")).reasons()).containsExactly(new Reason("out-of-domain", "system-relation"));
        assertThat(w.ask("10", column(oid, 1, "SELECT")).reasons()).containsExactly(new Reason("out-of-domain", "system-relation"));
        assertThat(w.ask("10", relation("16384", "SELECT")).outcome()).isEqualTo(Outcome.CONFIRMED);
    }

    // --- Bounds and provenance -------------------------------------------------------------------------------------------

    static Stream<Arguments> chains() {
        return Stream.of(Arguments.of(1), Arguments.of(10), Arguments.of(3000));
    }

    /** A chain of n memberships: each step is one membership or one grant looked at. */
    private static PgWorld chain(int n) {
        PgWorld w = PgWorld.cluster();
        IntStream.rangeClosed(0, n).forEach(i -> w.role("" + (20000 + i)));
        IntStream.range(0, n).forEach(i -> w.member("" + (20000 + i), "" + (20001 + i), "i"));
        w.relation("50000", "table", "10", "explicit").grant("50000", 0, "" + (20000 + n), "SELECT");
        return w;
    }

    @ParameterizedTest
    @MethodSource("chains")
    @DisplayName("The bound holds at its exact value, and one below refuses instead of answering UNKNOWN")
    void bound(int n) {
        PostgresqlFacts facts = chain(n).facts();
        var q = relation("50000", "SELECT").askedFor("pg", "20000");
        EvaluationProvenance p = PostgresqlEvaluator.provenance(PgWorld.CONTEXT, "pg");
        // The grant once, and every membership twice: for what is certain, and again for what is only possible.
        int exact = 2 * n + 1;
        assertThat(new PostgresqlEvaluator(exact).evaluate(q, facts, p).outcome()).isEqualTo(Outcome.CONFIRMED);
        assertThatThrownBy(() -> new PostgresqlEvaluator(exact - 1).evaluate(q, facts, p)).isInstanceOf(EvaluationRefusedException.class)
                .hasMessageContaining("postgresql-max-steps");
        assertThat(((Confirmed) new PostgresqlEvaluator().evaluate(q, facts, p)).witness().steps()).hasSize(1 + 4 * n + 4);
    }

    @Test
    @DisplayName("An UNKNOWN names fifty reasons and says when there are more")
    void reasons() {
        for (int n : new int[] {50, 51}) {
            PgWorld w = world();
            for (int i = 0; i < n; i++) {
                w.state("pg.acl-entry " + w.grant("pg.relation", "5." + T, PgWorld.IN_SCHEMA, 0, "" + (21000 + i), "SELECT"), Applicability.UNKNOWN);
                w.role("" + (21000 + i));
                w.member("20001", "" + (21000 + i), "i");
            }
            AccessResult r = w.ask("20001", SELECT);
            assertThat(r.reasons()).filteredOn(x -> x.code().equals("premise-unknown")).hasSize(50);
            assertThat(codes(r).contains("more-reasons")).isEqualTo(n == 51);
        }
    }

    @Test
    @DisplayName("A bound that is not positive, and the provenance of another evaluator, are refused")
    void misuse() {
        assertThatIllegalArgumentException().isThrownBy(() -> new PostgresqlEvaluator(0));
        PostgresqlFacts facts = world().facts();
        var q = SELECT.askedFor("pg", "20001");
        EvaluationProvenance p = PostgresqlEvaluator.provenance(PgWorld.CONTEXT, "pg");
        assertThat(p.domain()).containsKeys("server", "access-hooks");
        for (EvaluationProvenance other : List.of(
                new EvaluationProvenance(p.evaluatedAt(), p.configurationDigest(), p.epochs(), "other", p.evaluatorVersion(), p.domain(), Map.of()),
                new EvaluationProvenance(p.evaluatedAt(), p.configurationDigest(), p.epochs(), p.evaluator(), "0", p.domain(), Map.of()),
                new EvaluationProvenance(p.evaluatedAt(), p.configurationDigest(), p.epochs(), p.evaluator(), p.evaluatorVersion(), Map.of(), Map.of()),
                new EvaluationProvenance(p.evaluatedAt(), p.configurationDigest(), p.epochs(), p.evaluator(), p.evaluatorVersion(), p.domain(), Map.of("a", "b")))) {
            assertThatIllegalArgumentException().isThrownBy(() -> new PostgresqlEvaluator().evaluate(q, facts, other)).withMessageContaining("provenance");
        }
    }
}
