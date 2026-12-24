package io.identivyr.access.postgresql;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatIllegalArgumentException;

import io.identivyr.access.AccessQuery;
import io.identivyr.access.AccessQuery.Action;
import io.identivyr.access.AccessQuery.Resource;
import io.identivyr.access.AccessQuery.Subject;
import io.identivyr.access.AccessResult;
import io.identivyr.access.AccessResult.Outcome;
import io.identivyr.access.EntityRef;
import io.identivyr.access.Reason;
import io.identivyr.access.postgresql.PostgresqlRequest.Target;
import io.identivyr.observation.projection.Projection.IdentityConfidence;
import io.identivyr.observation.projection.Projection.SourceState;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import java.util.TreeSet;
import java.util.stream.Collectors;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;

/** The requests that exist (ADR-049 §2): the others are refused, or never answered as if a statement could make them. */
class PostgresqlRequestTest {

    private static final List<String> KINDS = List.of("table", "partitioned-table", "view", "materialized-view", "foreign-table", "sequence");
    private static final List<String> PRIVILEGES = List.of("SELECT", "INSERT", "UPDATE", "DELETE", "TRUNCATE", "REFERENCES", "TRIGGER", "MAINTAIN", "USAGE");

    @ParameterizedTest
    @ValueSource(ints = {16, 17, 18, 19})
    @DisplayName("A privilege of a relation exists exactly where a statement of that server needed it")
    void asTried(int version) {
        // Written by infra/postgresql-lab/privileges: each statement refused without the grant, and done with it.
        Set<String> tried = GoldenCases.rows("requests.tsv").stream().filter(f -> f[0].equals("" + version) && f[5].equals("true"))
                .map(f -> f[1] + " " + f[2]).collect(Collectors.toCollection(TreeSet::new));
        Set<String> answered = new TreeSet<>();
        for (String kind : KINDS) {
            PgWorld w = PgWorld.cluster().role("20001").relation("30000", kind, "10", "default");
            if (version < 18) {
                w.objects.remove("pg.role 6392");
            }
            if (version < 17) {
                w.objects.remove("pg.role 6337");
            }
            for (String p : PRIVILEGES) {
                add(answered, w.ask("20001", PgWorld.relation("30000", p)), kind + " " + p, kind + "/" + p);
                if (Target.COLUMN.privileges.contains(p)) {
                    add(answered, w.ask("20001", PgWorld.column("30000", 1, p)), kind + " " + p + "(column)", kind + "/" + p);
                }
            }
        }
        // The columns of a sequence can be granted, and the connector does not read that: never decided, and not "no request" either.
        assertThat(tried).contains("sequence SELECT(column)");
        tried.remove("sequence SELECT(column)");
        assertThat(answered).isEqualTo(tried);
    }

    private static void add(Set<String> answered, AccessResult r, String name, String detail) {
        if (r.outcome() != Outcome.UNKNOWN) {
            answered.add(name);
        } else {
            assertThat(r.reasons()).hasSize(1).first().isIn(new Reason("no-such-request", detail), new Reason("no-such-request", "server-version/MAINTAIN"),
                    new Reason("columns-not-observed", "pg.relation/5.30000"));
        }
    }

    @Test
    @DisplayName("A request that nobody can make is UNKNOWN even for a superuser")
    void notEvenForASuperuser() {
        PgWorld w = PgWorld.cluster().relation("30000", "view", "10", "default");
        assertThat(w.ask("10", PgWorld.relation("30000", "REFERENCES")).reasons()).containsExactly(new Reason("no-such-request", "view/REFERENCES"));
        assertThat(w.ask("10", PgWorld.relation("30000", "SELECT")).outcome()).isEqualTo(Outcome.CONFIRMED);
    }

    @ParameterizedTest
    @CsvSource({
            "pg.role,     20001,                    select", "pg.role,     20001,                    SELECT",  "pg.role,     20001,           ADMIN",
            "pg.role,     6171,                     MEMBER", "pg.role,     r1,                       MEMBER",  "pg.role,     020001,          MEMBER",
            "pg.database, 5,                        TEMP",   "pg.database, 5,                        USAGE",   "pg.database, app,             CONNECT",
            "pg.schema,   5.2200,                   USAGE",  "pg.schema,   schema:app.s/5.2200,      USAGE",   "pg.schema,   database:app/5.2200/1, USAGE",
            "pg.schema,   database:app/5.2200,      SELECT", "pg.relation, database:app/5.30000,     SELECT",  "pg.relation, schema:app.s/5.30000/1, SELECT",
            "pg.relation, schema:App.s/5.30000,     SELECT", "pg.relation, schema:app.s/30000,       SELECT",  "pg.relation, schema:app.s/5.30000, ALL",
            "pg.relation, schema:app.s/5.30000,     'SELECT WITH GRANT OPTION'",                     "pg.relation, cluster/5.30000, SELECT",
            "pg.column,   schema:app.s/5.30000,     SELECT", "pg.column,   schema:app.s/5.30000/0,   SELECT",  "pg.column,   schema:app.s/5.30000/1601, SELECT",
            "pg.column,   schema:app.s/5.30000/-1,  SELECT", "pg.column,   schema:app.s/5.30000/1,   DELETE",  "pg.function, schema:app.s/5.30000, EXECUTE"})
    @DisplayName("What the query alone shows to be no request is refused")
    void refused(String type, String id, String privilege) {
        assertThatIllegalArgumentException().isThrownBy(() -> PostgresqlRequest.of(query("pg.role", "20001", "pg", type, id, privilege)));
    }

    @Test
    @DisplayName("PUBLIC, a name, another type and another source are no subject")
    void subjects() {
        for (String[] s : new String[][] {{"pg.role", "public"}, {"pg.role", "0"}, {"pg.role", "alice"}, {"pg.database", "5"}}) {
            assertThatIllegalArgumentException().isThrownBy(() -> PostgresqlRequest.of(query(s[0], s[1], "pg", "pg.database", "5", "CONNECT")));
        }
        assertThatIllegalArgumentException().isThrownBy(() -> PostgresqlRequest.of(query("pg.role", "20001", "other", "pg.database", "5", "CONNECT")));
        AccessQuery q = query("pg.role", "20001", "pg", "pg.database", "5", "CONNECT");
        assertThatIllegalArgumentException().isThrownBy(() -> new PostgresqlEvaluator().evaluate(q, new PostgresqlFacts(source("other"), List.of(),
                List.of(), List.of()), PostgresqlEvaluator.provenance(PgWorld.CONTEXT, "pg"))).withMessageContaining("another source");
    }

    private static SourceState source(String key) {
        SourceState s = PgWorld.source(IdentityConfidence.CONFIRMED);
        return new SourceState(key, true, null, s.connectorType(), List.of(), null, null, null, null, null, null,
                null, List.of(), 0, false, null, List.of(), s.identityConfidence(), List.of(), null, null, List.of(), "e1");
    }

    @Test
    @DisplayName("A request and its query say the same, up to the last column a table can have")
    void roundTrip() {
        List<PostgresqlRequest> all = new ArrayList<>(List.of(PgWorld.toRole("20002", "SET"), PgWorld.database("TEMPORARY"), PgWorld.schema("2200", "CREATE"),
                PgWorld.relation("30000", "TRUNCATE"), PgWorld.column("30000", 1600, "REFERENCES")));
        for (PostgresqlRequest r : all) {
            assertThat(PostgresqlRequest.of(r.askedFor("pg", "20001"))).isEqualTo(r);
        }
    }

    @Test
    @DisplayName("The query says which partition it is about: an object of another one is not observed there")
    void partition() {
        PgWorld w = PgWorld.cluster().role("20001").relation("30000", "table", "10", "default");
        PostgresqlRequest elsewhere = new PostgresqlRequest(Target.RELATION, "schema:app.t", "5", "5.30000", 0, "SELECT");
        assertThat(w.ask("20001", elsewhere).reasons()).contains(new Reason("object-not-observed", "pg.relation/schema:app.t/5.30000"));
    }

    private static AccessQuery query(String subjectType, String subject, String source, String type, String id, String privilege) {
        return new AccessQuery(new Subject(new EntityRef("pg", subjectType, subject)), new Action(privilege), new Resource(new EntityRef(source, type, id)));
    }
}
