package io.identivyr.access.postgresql;
import static org.assertj.core.api.Assertions.assertThat;
import io.identivyr.access.Work;
import org.junit.jupiter.api.Test;
/** At every budget: the whole report, or one refusal and no line. */
class RevPgLimitTest {
    @Test void wholeOrRefused() {
        PgWorld w = PgWorld.cluster().role("20001", "a").role("20002", "b");
        w.member("20001", "20002", "s"); w.member("20002", "6182", "i");
        var full = new PostgresqlPrivileges().of(w.facts(), Work.atMost(1_000_000));
        int refused = 0, whole = 0;
        for (int n = 1; n < 300; n++) {
            var r = new PostgresqlPrivileges().of(w.facts(), Work.atMost(n));
            if (r.missing().stream().anyMatch(m -> m.criterion().equals("pg-refused"))) { refused++; assertThat(r.rows()).isEmpty(); assertThat(r.missing()).hasSize(1); }
            else { whole++; assertThat(r).isEqualTo(full); }
        }
        assertThat(refused).isPositive(); assertThat(whole).isPositive();
    }
}
