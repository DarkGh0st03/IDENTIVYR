package io.identivyr.access.postgresql;

import static org.assertj.core.api.Assertions.assertThat;
import io.identivyr.access.*;
import io.identivyr.access.postgresql.PostgresqlPrivileges.*;
import io.identivyr.observation.projection.Projection.Applicability;
import java.util.*;
import org.junit.jupiter.api.Test;

class RevPgTest {
    static final String A = "20001", B = "20002";
    static Report run(PgWorld w) { return new PostgresqlPrivileges().of(w.facts(), Work.atMost(50_000_000)); }
    static List<Row> rows(PgWorld w, String o) { return run(w).rows().stream().filter(r -> r.subject().nativeId().equals(o)).toList(); }
    static PgWorld world() {
        PgWorld w = PgWorld.cluster().role(A, "a").role(B, "b");
        for (String o : List.of(A, B, "10")) for (String f : List.of("create_role", "create_db", "replication")) w.fact("pg.role " + o, f, "false");
        return w;
    }
    @Test void uncertainAttribute() {
        PgWorld w = world(); w.fact("pg.role " + A, "bypass_rls", "true"); w.state("pg.role " + A, Applicability.UNCERTAIN);
        System.out.println("REV pg uncertain role " + rows(w, A));
        assertThat(rows(w, A).getFirst().certain()).isFalse();
    }
    @Test void uncertainSetRole() {
        PgWorld w = world(); String m = w.member(A, "10", "s"); w.state("pg.membership " + m, Applicability.UNCERTAIN);
        System.out.println("REV pg uncertain step " + rows(w, A));
        assertThat(rows(w, A).getFirst().certain()).isFalse();
    }
    @Test void setRoleToAnHeir() {
        PgWorld w = world(); w.member(A, B, "s"); w.member(B, "6182", "i");
        System.out.println("REV pg heir A " + rows(w, A).stream().map(Row::criterion).toList() + " B " + rows(w, B).stream().map(Row::criterion).toList() + " missing " + run(w).missing());
        assertThat(rows(w, A)).isNotEmpty();
    }
    @Test void targetAttributeNotRead() {
        PgWorld w = world(); w.member(A, B, "s"); w.fact("pg.role " + B, "superuser", null);
        System.out.println("REV pg target unread missing " + run(w).missing());
        assertThat(run(w).missing()).anyMatch(m -> m.subject().nativeId().equals(A));
    }
    @Test void targetStateUnknown() {
        PgWorld w = world(); w.member(A, B, "s"); w.fact("pg.role " + B, "bypass_rls", "true"); w.state("pg.role " + B, Applicability.UNKNOWN);
        System.out.println("REV pg target unknown rows " + rows(w, A) + " missing " + run(w).missing());
        assertThat(rows(w, A)).isEmpty();
    }
    @Test void roleOnlyReferenced() {
        PgWorld w = world(); w.member("20009", "10", "s");
        System.out.println("REV pg referenced only " + run(w).missing() + " rows " + rows(w, "20009"));
        assertThat(run(w).missing()).anyMatch(m -> m.subject().nativeId().equals("20009"));
    }
    @Test void anyRoleByInheritance() {
        PgWorld w = world(); String m = w.member(A, "6182", "i");
        w.state(w.relationships.keySet().stream().filter(k -> k.startsWith("pg.granted-role " + m)).findFirst().orElseThrow(), Applicability.UNKNOWN);
        System.out.println("REV pg any inherit " + run(w).missing() + " rows " + rows(w, A));
        assertThat(run(w).missing()).anyMatch(x -> x.criterion().equals("pg-predefined"));
    }
    @Test void order() {
        PgWorld w = world(); for (String f : List.of("create_role", "create_db", "replication", "bypass_rls")) w.fact("pg.role " + A, f, "true");
        System.out.println("REV pg order " + rows(w, A).stream().map(Row::criterion).toList());
    }
}
