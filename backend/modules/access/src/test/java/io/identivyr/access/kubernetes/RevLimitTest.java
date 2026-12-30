package io.identivyr.access.kubernetes;
import static org.assertj.core.api.Assertions.assertThat;
import io.identivyr.access.Work;
import org.junit.jupiter.api.Test;
class RevLimitTest {
    @Test void aCutListIsNotARowList() {
        var full = new KubernetesPrivileges().of(RbacWorld.golden().facts(), Work.atMost(1_000_000));
        for (int n = 1; n < 400; n++) {
            var r = new KubernetesPrivileges().of(RbacWorld.golden().facts(), Work.atMost(n));
            if (!r.rows().isEmpty() && r.rows().size() < full.rows().size()) {
                System.out.println("REV2 cut work " + n + " rows " + r.rows().size() + " of " + full.rows().size() + " missing " + r.missing().getLast());
                assertThat(r.rows()).as("partial rows beside the limit").isEmpty();
            }
        }
    }
}
