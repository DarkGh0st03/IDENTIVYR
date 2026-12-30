package io.identivyr.access.postgresql;

import static org.assertj.core.api.Assertions.assertThat;

import io.identivyr.access.Work;
import io.identivyr.access.postgresql.PostgresqlPrivileges.Report;
import io.identivyr.access.postgresql.PostgresqlPrivileges.Row;
import java.util.List;
import org.junit.jupiter.api.Test;

/** Each PostgreSQL criterion with its contrary, the three membership cases apart, and what goes to {@code missing}. */
class PostgresqlPrivilegesTest {

    private static final String READ_ALL = "6181"; // pg_read_all_data, a powerful predefined role
    private static final String MONITOR = "3373"; // pg_monitor, excluded as not giving data
    // User roles live at or above FIRST_USER_OID (16384); below it is the predefined range.
    private static final String A = "16401";
    private static final String B = "16402";
    private static final String C = "16403";

    private static Report run(PgWorld w) {
        return new PostgresqlPrivileges().of(w.facts(), Work.atMost(5_000_000));
    }

    private static List<String> criteria(Report r, String oid) {
        return r.rows().stream().filter(row -> row.subject().nativeId().equals(oid)).map(Row::criterion).sorted().toList();
    }

    private static List<String> missing(Report r, String oid) {
        return r.missing().stream().filter(m -> m.subject() != null && m.subject().nativeId().equals(oid))
                .map(m -> m.criterion()).sorted().toList();
    }

    @Test
    void aSuperuserHasOnlyItsOwnLine() {
        Report r = run(PgWorld.cluster()); // role 10 is the superuser
        assertThat(criteria(r, "10")).containsExactly("pg-superuser");
    }

    @Test
    void aDirectAttributeMakesALineAndItsContraryNone() {
        PgWorld w = PgWorld.cluster().role(A, "yes").role(B, "no");
        w.fact("pg.role " + A, "bypass_rls", "true");
        Report r = run(w);
        assertThat(criteria(r, A)).containsExactly("pg-bypassrls");
        assertThat(criteria(r, B)).isEmpty();
    }

    @Test
    void everyDirectAttributeIsItsOwnCriterion() {
        PgWorld w = PgWorld.cluster().role(A, "powers");
        w.fact("pg.role " + A, "create_role", "true");
        w.fact("pg.role " + A, "create_db", "true");
        w.fact("pg.role " + A, "replication", "true");
        assertThat(criteria(run(w), A)).containsExactlyInAnyOrder("pg-createrole", "pg-createdb", "pg-replication");
    }

    @Test
    void inheritingAPowerfulPredefinedRoleIsPgPredefined() {
        PgWorld w = PgWorld.cluster().role(A, "reader");
        w.member(A, READ_ALL, "i"); // INHERIT: has its privileges without doing anything
        Row row = run(w).rows().stream().filter(x -> x.subject().nativeId().equals(A)).findFirst().orElseThrow();
        assertThat(row.criterion()).isEqualTo("pg-predefined");
        assertThat(row.target()).isEqualTo(READ_ALL);
    }

    @Test
    void settingRoleToAPowerfulRoleIsPgCanSetRole() {
        PgWorld w = PgWorld.cluster().role(A, "switcher");
        w.member(A, "10", "s"); // SET ROLE to the superuser
        assertThat(criteria(run(w), A)).contains("pg-can-set-role");
    }

    @Test
    void holdingAdminOnAPowerfulRoleIsPgCanGrantItself() {
        // ADMIN option on a powerful predefined role: the role can GRANT that role to itself at will (criterion matrix).
        PgWorld w = PgWorld.cluster().role(A, "granter");
        w.member(A, READ_ALL, "a"); // admin_option = true: pg-can-grant-itself; the test fails if that criterion stops firing
        assertThat(criteria(run(w), A)).contains("pg-can-grant-itself");
    }

    @Test
    void anInertMembershipMakesNoLine() {
        PgWorld w = PgWorld.cluster().role(A, "inert");
        w.member(A, READ_ALL, ""); // no INHERIT, no SET, no ADMIN
        assertThat(criteria(run(w), A)).isEmpty();
    }

    @Test
    void attributesDoNotInheritThroughMembership() {
        PgWorld w = PgWorld.cluster().role(A, "heir");
        w.member(A, "10", "i"); // inherits the superuser role 10, but superuser is an attribute
        assertThat(criteria(run(w), A)).isEmpty();
    }

    @Test
    void anUnobservedAttributeGoesToMissingNotALine() {
        PgWorld w = PgWorld.cluster().role(A, "unknown");
        w.fact("pg.role " + A, "superuser", null); // the connector did not read whether it is a superuser
        assertThat(criteria(run(w), A)).isEmpty();
        assertThat(missing(run(w), A)).contains("pg-superuser");
    }

    @Test
    void predefinedRolesAreNotSubjectsOfTheList() {
        Report r = run(PgWorld.cluster());
        assertThat(r.rows()).noneMatch(row -> row.subject().nativeId().equals(READ_ALL) || row.subject().nativeId().equals(MONITOR));
    }

    @Test
    void aMembershipCycleTerminates() {
        PgWorld w = PgWorld.cluster().role(A, "a").role(B, "b");
        w.member(A, B, "is");
        w.member(B, A, "is");
        assertThat(run(w).rows()).isNotNull(); // no infinite loop, no exception
    }
}
