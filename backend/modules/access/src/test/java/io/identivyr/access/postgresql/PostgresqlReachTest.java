package io.identivyr.access.postgresql;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.identivyr.access.AccessResult.Currency;
import io.identivyr.access.EntityRef;
import io.identivyr.access.EvaluationRefusedException;
import io.identivyr.access.Reason;
import io.identivyr.access.Work;
import io.identivyr.access.postgresql.PostgresqlReach.Answer;
import io.identivyr.access.postgresql.PostgresqlReach.Count;
import io.identivyr.access.postgresql.PostgresqlReach.Everywhere;
import io.identivyr.access.postgresql.PostgresqlReach.Held;
import io.identivyr.access.postgresql.PostgresqlReach.Line;
import io.identivyr.access.postgresql.PostgresqlReach.Other;
import io.identivyr.access.postgresql.PostgresqlReach.Rest;
import io.identivyr.observation.projection.Projection.Applicability;
import io.identivyr.observation.projection.Projection.EntryResult;
import java.util.List;
import java.util.Map;
import java.util.stream.IntStream;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/** What the list of a role's privileges looks like: what comes first, what is apart, where it ends and when it refuses. */
class PostgresqlReachTest {

    private static final String ALL = "SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER,MAINTAIN";

    private static EntityRef role(String oid) {
        return new EntityRef(PgWorld.SOURCE, PostgresqlFacts.ROLE, oid);
    }

    private static Answer list(PgWorld w, String role) {
        return PostgresqlReachPropertiesTest.list(w, role, null);
    }

    private static List<String> names(Line l) {
        return l.privileges().stream().map(Held::privilege).toList();
    }

    private static Rest rest(Answer a, String partition) {
        return a.partitions().stream().filter(p -> p.partition().equals(partition)).findFirst().orElseThrow();
    }

    /** Two roles, {@code 20001} in {@code 20002}, and the schema {@code 5.100} that the server gives to its owner alone. */
    private static PgWorld world() {
        PgWorld w = PgWorld.cluster().role("20001").role("20002").role("20003");
        w.object("pg.schema", "5.100", PgWorld.IN_DB, "10", "name", "s", "acl_state", "default");
        w.member("20001", "20002", "i");
        return w;
    }

    @Test
    @DisplayName("What the role owns comes first, then what it inherits or everybody has, each with its way")
    void lines() {
        PgWorld w = world().relation("30001", "table", "10", "explicit").relation("30002", "table", "20001", "default").relation("30003", "table", "10", "empty")
                .relation("30004", "table", "10", "explicit");
        String entry = w.grant("30001", 0, "20002", "SELECT");
        w.grant("30003", 2, "public", "SELECT,UPDATE");
        w.grant("30004", 0, "20003", "SELECT");
        Answer a = list(w, "20001");
        assertThat(a.observed()).isTrue();
        assertThat(a.superuser()).isFalse();
        assertThat(a.everywhere()).isEmpty();
        assertThat(a.lines()).extracting(l -> l.object().nativeId()).containsExactly("5.30002", "5", "5.30001", "5.30003");
        Line owned = a.lines().getFirst();
        assertThat(owned.owner().role()).isEqualTo(role("20001"));
        assertThat(owned.owner().doubt()).isNull();
        assertThat(String.join(",", names(owned)).split(",")).containsExactlyInAnyOrder(ALL.split(","));
        assertThat(owned.privileges()).allSatisfy(h -> assertThat(h.by()).isEqualTo("owner-has-the-default-privileges"));
        Line database = a.lines().get(1);
        assertThat(names(database)).containsExactly("CONNECT", "TEMPORARY");
        assertThat(database.privileges().getFirst().by()).isEqualTo("public-has-the-default-privileges");
        assertThat(database.privileges().getFirst().currency()).isEqualTo(Currency.CONTEMPORARY);
        Held inherited = a.lines().get(2).privileges().getFirst();
        assertThat(inherited.by()).isEqualTo("granted");
        assertThat(inherited.through()).containsExactly(role("20002"));
        assertThat(inherited.grant()).isEqualTo(new EntityRef(PgWorld.SOURCE, PostgresqlFacts.ACL_ENTRY, entry));
        assertThat(inherited.currency()).isEqualTo(Currency.UNCERTAIN);
        Line column = a.lines().get(3);
        assertThat(column.column()).isEqualTo(2);
        assertThat(names(column)).containsExactly("SELECT", "UPDATE");
        assertThat(column.privileges().getFirst().by()).isEqualTo("granted-to-public");
        assertThat(rest(a, PgWorld.IN_SCHEMA)).isEqualTo(new Rest(PgWorld.IN_SCHEMA, "pg.relation", 4, 3, 0, 0, List.of()));
        assertThat(rest(a, PgWorld.IN_DB)).isEqualTo(new Rest(PgWorld.IN_DB, "pg.schema", 1, 0, 0, 0, List.of()));
    }

    @Test
    @DisplayName("An owner that took its privileges away is still said to be the owner")
    void ownerWithoutPrivileges() {
        Line l = list(world().relation("30001", "table", "20002", "empty"), "20001").lines().getFirst();
        assertThat(l.owner().role()).isEqualTo(role("20002"));
        assertThat(l.privileges()).isEmpty();
    }

    @Test
    @DisplayName("A column is on no line of its own where the relation gives the same")
    void columnUnderRelation() {
        PgWorld w = world().relation("30001", "table", "10", "explicit");
        w.grant("30001", 0, "20002", "SELECT");
        w.grant("30001", 1, "20001", "SELECT,UPDATE");
        List<Line> lines = list(w, "20001").lines();
        assertThat(lines).filteredOn(l -> l.column() == 1).singleElement().satisfies(l -> assertThat(names(l)).containsExactly("UPDATE"));
    }

    @Test
    @DisplayName("A superuser has everything, said once for each type, and what was not read is still missing")
    void superuser() {
        PgWorld w = world().relation("30001", "table", "10", "empty").relation("30002", "table", "10", "empty");
        Answer a = list(w, "10");
        assertThat(a.superuser()).isTrue();
        assertThat(a.lines()).isEmpty();
        assertThat(a.everywhere()).extracting(Everywhere::rule).containsOnly("superuser");
        assertThat(a.everywhere()).extracting(Everywhere::type).containsExactly("pg.database", "pg.schema", "pg.relation");
        assertThat(a.everywhere().getFirst().objects()).isEqualTo(Map.of(PgWorld.CLUSTER, new Count(1, 1, 0, 0)));
        assertThat(a.everywhere().getLast().objects()).isEqualTo(Map.of(PgWorld.IN_SCHEMA, new Count(2, 0, 2, 0)));
        assertThat(PostgresqlReachPropertiesTest.list(w, "10", PgWorld.IN_SCHEMA).complete()).isTrue();
        w.cover(PgWorld.IN_SCHEMA, List.of("pg.relation"), List.of());
        w.coverage.keySet().stream().filter(k -> k.partition().equals(PgWorld.IN_SCHEMA)).toList().forEach(k -> w.cover(k, EntryResult.PARTIAL));
        assertThat(PostgresqlReachPropertiesTest.list(w, "10", PgWorld.IN_SCHEMA).complete()).isFalse();
    }

    @Test
    @DisplayName("A predefined role is said once, and how many objects the role has also without it")
    void readAll() {
        PgWorld w = world().relation("30001", "table", "10", "explicit").relation("30002", "table", "10", "empty");
        w.member("20002", "6181", "i");
        w.grant("30001", 0, "20001", "SELECT,DELETE");
        Answer a = list(w, "20001");
        Everywhere e = a.everywhere().stream().filter(x -> x.type().equals("pg.relation")).findFirst().orElseThrow();
        assertThat(e.rule()).isEqualTo("pg-read-all-data");
        assertThat(e.privilege()).isEqualTo("SELECT");
        assertThat(e.through()).containsExactly(role("20002"), role("6181"));
        assertThat(e.objects()).isEqualTo(Map.of(PgWorld.IN_SCHEMA, new Count(2, 0, 2, 1)));
        assertThat(a.lines()).filteredOn(l -> l.object().nativeId().equals("5.30001")).singleElement().satisfies(l -> assertThat(names(l)).containsExactly("DELETE"));
    }

    @Test
    @DisplayName("What only SET ROLE gives is apart, and nothing of it is on a line")
    void otherRoles() {
        PgWorld w = world().relation("30001", "table", "20003", "default");
        w.member("20001", "20003", "s");
        w.member("20001", "10", "s");
        Answer a = list(w, "20001");
        assertThat(a.lines()).extracting(l -> l.object().nativeId()).containsExactly("5");
        assertThat(a.otherRoles()).containsExactlyInAnyOrder(new Other(role("20003"), false, null), new Other(role("10"), true, null));
    }

    @Test
    @DisplayName("A role whose privileges are inherited or that can only be granted is no switch, and a doubt about a switch or an owner is said")
    void doubtsOfRoles() {
        PgWorld w = world().role("20005").role("20006").role("20007").relation("30001", "table", "20007", "default");
        w.member("20001", "20005", "is");
        w.member("20001", "20006", "a");
        String unsure = w.member("20001", "20007", "is");
        w.state("pg.membership " + unsure, Applicability.UNKNOWN);
        Answer a = list(w, "20001");
        assertThat(a.otherRoles()).singleElement().satisfies(o -> {
            assertThat(o.role()).isEqualTo(role("20007"));
            assertThat(o.doubt()).isNotNull();
        });
        assertThat(a.lines()).filteredOn(l -> l.object().nativeId().equals("5.30001")).singleElement().satisfies(l -> {
            assertThat(l.owner().role()).isEqualTo(role("20007"));
            assertThat(l.owner().doubt()).isNotNull();
        });
    }

    @Test
    @DisplayName("Within a schema only its relations are listed, and the schema and the database that contain it")
    void within() {
        PgWorld w = world().relation("30001", "table", "20001", "default");
        w.object("pg.schema", "5.101", PgWorld.IN_DB, "20001", "name", "t", "acl_state", "default");
        w.object("pg.relation", "5.30002", "schema:app.t", "20001", "kind", "table", "acl_state", "default");
        w.object("pg.database", "6", PgWorld.CLUSTER, "20001", "name", "other", "acl_state", "default");
        assertThat(list(w, "20001").lines()).extracting(l -> l.object().nativeId()).containsExactly("6", "5.101", "5.30001", "5.30002", "5");
        Answer schema = PostgresqlReachPropertiesTest.list(w, "20001", PgWorld.IN_SCHEMA);
        assertThat(schema.lines()).extracting(l -> l.object().nativeId()).containsExactly("5.30001", "5");
        assertThat(schema.partitions()).extracting(Rest::partition).containsExactly(PgWorld.CLUSTER, PgWorld.IN_DB, PgWorld.IN_SCHEMA);
        assertThat(rest(schema, PgWorld.IN_DB).objects()).isEqualTo(1);
        assertThat(PostgresqlReachPropertiesTest.list(w, "20001", PgWorld.IN_DB).lines()).extracting(l -> l.object().nativeId())
                .containsExactly("5.101", "5.30001", "5.30002", "5");
        Answer nowhere = PostgresqlReachPropertiesTest.list(w, "20001", "schema:app.none");
        assertThat(nowhere.complete()).isFalse();
        assertThat(nowhere.why()).contains(new Reason("boundary-not-observed", "schema:app.none"));
    }

    @Test
    @DisplayName("Without a boundary the list is never called complete, because other databases may not be configured")
    void neverCompleteWithoutBoundary() {
        Answer a = list(world(), "20001");
        assertThat(a.complete()).isFalse();
        assertThat(a.why()).containsExactly(Reason.of("only-configured-databases-and-schemas"));
        assertThat(PostgresqlReachPropertiesTest.list(world(), "20001", PgWorld.IN_SCHEMA).complete()).isTrue();
    }

    @Test
    @DisplayName("A role that nobody observed, one in doubt and an unknown server give no line and a reason in every partition")
    void nothingKnown() {
        PgWorld w = world().relation("30001", "table", "10", "explicit");
        w.grant("30001", 0, "public", "SELECT");
        Reason unseen = new Reason("subject-not-observed", "pg.role/29999");
        for (Rest p : list(w, "29999").partitions()) {
            assertThat(p.why()).contains(new PostgresqlReach.Doubt(unseen, java.util.Set.of()));
        }
        assertThat(list(w, "29999").observed()).isFalse();
        w.state("pg.role 20001", Applicability.UNKNOWN);
        assertThat(list(w, "20001").lines()).isEmpty();
        assertThat(list(w, "20001").why()).contains(new Reason("premise-unknown", "pg.role/20001"));
        w.role("6999", "pg_something_new");
        PostgresqlFacts facts = w.facts();
        if (!ServerVersion.supports(facts.predefined())) {
            assertThat(list(w, "10").why()).contains(new Reason("out-of-domain", "server-version"));
            assertThat(list(w, "10").everywhere()).isEmpty();
        }
    }

    @Test
    @DisplayName("A grant on something nobody observed leaves that partition open")
    void grantOnNothing() {
        PgWorld w = world();
        w.grant("39999", 0, "20001", "SELECT");
        assertThat(rest(list(w, "20001"), PgWorld.IN_SCHEMA).why()).extracting(PostgresqlReach.Doubt::reason)
                .containsExactly(new Reason("object-not-observed", "pg.relation/5.39999"));
    }

    @Test
    @DisplayName("One line too many is a refusal and not a shorter list; as many as allowed are all there")
    void limits() {
        PgWorld w = world();
        IntStream.range(0, 10).forEach(i -> w.relation("" + (31000 + i), "table", "20001", "default"));
        assertThat(of(new PostgresqlReach(11, 1_000), w, Work.unlimited()).lines()).hasSize(11);
        assertThatThrownBy(() -> of(new PostgresqlReach(10, 1_000), w, Work.unlimited())).isInstanceOf(EvaluationRefusedException.class).hasMessageContaining("reach-max-lines");
        int values = of(new PostgresqlReach(11, 1_000), w, Work.unlimited()).lines().stream().mapToInt(Line::values).sum();
        assertThat(of(new PostgresqlReach(11, values), w, Work.unlimited()).lines()).hasSize(11);
        assertThatThrownBy(() -> of(new PostgresqlReach(11, values - 1), w, Work.unlimited())).isInstanceOf(EvaluationRefusedException.class)
                .hasMessageContaining("reach-max-values");
    }

    @Test
    @DisplayName("When the work ends, the objects that were not looked at are counted and nothing is said of them")
    void workEnds() {
        PgWorld w = world();
        IntStream.range(0, 50).forEach(i -> w.relation("" + (31000 + i), "table", "20001", "default"));
        Answer a = of(new PostgresqlReach(), w, Work.atMost(1_500));
        Rest r = rest(a, PgWorld.IN_SCHEMA);
        assertThat(r.notEvaluated()).isPositive();
        assertThat(r.listed() + r.notEvaluated()).isEqualTo(50);
        assertThat(r.why()).extracting(PostgresqlReach.Doubt::reason).containsExactly(Reason.of("work-limit-reached"));
        assertThat(a.why()).contains(Reason.of("work-limit-reached"));
    }

    @Test
    @DisplayName("PUBLIC, a role of another source and a partition that is no boundary are not asked about")
    void refused() {
        PgWorld w = world();
        assertThat(PostgresqlReach.supports(role("20001"))).isTrue();
        assertThat(PostgresqlReach.isBoundary(PgWorld.IN_SCHEMA)).isTrue();
        assertThat(PostgresqlReach.isBoundary(PgWorld.CLUSTER)).isFalse();
        assertThatThrownBy(() -> PostgresqlReachPropertiesTest.list(w, "20001", PgWorld.CLUSTER)).isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> new PostgresqlReach().of(new EntityRef("other", PostgresqlFacts.ROLE, "20001"), null, w.objects.values(), w.relationships.values(), w.facts(),
                PgWorld.CONTEXT, Work.unlimited())).isInstanceOf(IllegalArgumentException.class);
    }

    private static Answer within(PgWorld w, String role) {
        return PostgresqlReachPropertiesTest.list(w, role, PgWorld.IN_SCHEMA);
    }

    @Test
    @DisplayName("Within a boundary, a doubt about one partition or about a predefined role is enough for the list not to be complete")
    void doubtsOfABoundary() {
        PgWorld w = world().relation("30001", "table", "10", "explicit");
        w.grant("30001", 0, "20003", "SELECT");
        assertThat(within(w, "20001").complete()).isTrue();
        PgWorld grant = w.copy();
        grant.relationships.keySet().stream().filter(k -> k.startsWith("pg.acl-grantee") && k.endsWith(">20003")).toList().forEach(grant.relationships::remove);
        assertThat(within(grant, "20001").why()).extracting(Reason::code).containsExactly("facts-incomplete");
        assertThat(within(grant, "20001").complete()).isFalse();
        String membership = w.member("20001", "6181", "i");
        w.state("pg.membership " + membership, Applicability.UNKNOWN);
        Answer a = within(w, "20001");
        assertThat(a.everywhere()).allSatisfy(e -> assertThat(e.doubt()).isNotNull());
        assertThat(a.why()).extracting(Reason::code).containsExactly("premise-unknown");
        assertThat(a.complete()).isFalse();
    }

    @Test
    @DisplayName("pg_write_all_data changes the data and uses the schemas, and does not read them")
    void writeAll() {
        PgWorld w = world().relation("30001", "table", "10", "empty");
        w.member("20001", "6182", "i");
        assertThat(list(w, "20001").everywhere()).allSatisfy(e -> assertThat(e.rule()).isEqualTo("pg-write-all-data"));
        assertThat(list(w, "20001").everywhere()).extracting(e -> e.type() + " " + e.privilege())
                .containsExactlyInAnyOrder("pg.schema USAGE", "pg.relation INSERT", "pg.relation UPDATE", "pg.relation DELETE");
    }

    @Test
    @DisplayName("As held also without the predefined role counts only what is certain, and for the whole object")
    void otherwise() {
        PgWorld w = world().relation("30001", "table", "10", "explicit").relation("30002", "table", "10", "explicit").relation("30003", "table", "10", "explicit")
                .relation("30004", "table", "10", "explicit").relation("30005", "table", "20001", "default");
        w.member("20001", "6181", "i");
        w.state("pg.membership " + w.member("20001", "20003", "i"), Applicability.UNKNOWN);
        w.grant("30001", 0, "20001", "SELECT");
        w.state("pg.acl-entry " + w.grant("30002", 0, "20001", "SELECT"), Applicability.UNKNOWN);
        w.grant("30003", 0, "20003", "SELECT");
        w.grant("30004", 0, "20003", "DELETE");
        w.grant("30004", 1, "20001", "SELECT");
        Everywhere e = list(w, "20001").everywhere().stream().filter(x -> x.type().equals("pg.relation") && x.doubt() == null).findFirst().orElseThrow();
        assertThat(e.objects()).isEqualTo(Map.of(PgWorld.IN_SCHEMA, new Count(5, 0, 5, 2)));
    }

    @Test
    @DisplayName("Of an object in doubt nothing is said, not even to a superuser; a catalog is not listed; a container without a name is")
    void objects() {
        PgWorld w = world().relation("30001", "table", "10", "empty").relation("30002", "table", "10", "empty").relation("1259", "table", "20001", "default");
        w.state("pg.relation 5.30002", Applicability.UNKNOWN);
        Answer a = within(w, "10");
        assertThat(rest(a, PgWorld.IN_SCHEMA).objects()).isEqualTo(2);
        assertThat(rest(a, PgWorld.IN_SCHEMA).unreadable()).isEqualTo(1);
        assertThat(a.everywhere().getLast().objects()).isEqualTo(Map.of(PgWorld.IN_SCHEMA, new Count(1, 0, 1, 0)));
        assertThat(a.complete()).isFalse();
        w.fact("pg.schema 5.100", "name", null);
        assertThat(rest(within(w, "10"), PgWorld.IN_DB).objects()).isEqualTo(1);
    }

    @Test
    @DisplayName("A role that nobody knows whether it is a superuser, and work that ends before the first object, are said")
    void saidOfTheWhole() {
        PgWorld w = world().relation("30001", "table", "10", "empty");
        w.fact("pg.role 20001", "superuser", null);
        assertThat(rest(within(w, "20001"), PgWorld.IN_SCHEMA).why()).extracting(PostgresqlReach.Doubt::reason).contains(new Reason("facts-not-readable", "pg.role/20001"));
        PgWorld bare = world();
        bare.objects.keySet().removeIf(k -> k.startsWith("pg.database") || k.startsWith("pg.schema"));
        assertThat(of(new PostgresqlReach(), bare, Work.atMost(1)).why()).contains(Reason.of("work-limit-reached"));
    }

    @Test
    @DisplayName("Within a database a schema that was read and has nothing in it is named too")
    void emptySchema() {
        assertThat(PostgresqlReachPropertiesTest.list(world(), "20001", PgWorld.IN_DB).partitions()).extracting(Rest::partition)
                .containsExactly(PgWorld.CLUSTER, PgWorld.IN_DB, PgWorld.IN_SCHEMA);
    }

    @Test
    @DisplayName("An owner by the default privileges is not certain where a grant contradicts that they are the default")
    void contradictoryDefault() {
        PgWorld w = world().relation("30001", "table", "20001", "default");
        w.member("20001", "6181", "i");
        assertThat(readRelations(w)).isEqualTo(Map.of(PgWorld.IN_SCHEMA, new Count(1, 0, 1, 1)));
        w.grant("30001", 0, "20003", "DELETE");
        assertThat(readRelations(w)).isEqualTo(Map.of(PgWorld.IN_SCHEMA, new Count(1, 0, 1, 0)));
    }

    private static Map<String, Count> readRelations(PgWorld w) {
        return list(w, "20001").everywhere().stream().filter(e -> e.type().equals("pg.relation")).findFirst().orElseThrow().objects();
    }

    @Test
    @DisplayName("Where the role may be a member of any, a grant that contradicts the state of the object is said to do so")
    void contradictoryGrant() {
        PgWorld w = world().relation("30001", "table", "10", "empty");
        w.grant("30001", 0, "20003", "DELETE");
        String any = w.member("20001", "20002", "i");
        w.relationships.keySet().removeIf(k -> k.startsWith("pg.granted-role " + any + ">"));
        assertThat(rest(list(w, "20001"), PgWorld.IN_SCHEMA).why()).contains(
                new PostgresqlReach.Doubt(new Reason("contradictory-facts", "pg.relation/5.30001"), java.util.Set.of("DELETE")));
        assertThat(w.ask("20001", PostgresqlReachPropertiesTest.questions(w.objects.get("pg.relation 5.30001")).stream()
                .filter(q -> q.privilege().equals("DELETE")).findFirst().orElseThrow()).reasons()).contains(new Reason("contradictory-facts", "pg.relation/5.30001"));
    }

    @Test
    @DisplayName("Of another role in doubt it is not said whether it is a superuser")
    void otherRoleInDoubt() {
        PgWorld w = world();
        w.member("20001", "20003", "s");
        w.state("pg.role 20003", Applicability.UNKNOWN);
        assertThat(list(w, "20001").otherRoles()).singleElement().satisfies(o -> {
            assertThat(o.role()).isEqualTo(role("20003"));
            assertThat(o.superuser()).isNull();
        });
    }

    private static Answer of(PostgresqlReach reach, PgWorld w, Work work) {
        return reach.of(role("20001"), null, w.objects.values(), w.relationships.values(), w.facts(), PgWorld.CONTEXT, work);
    }
}
