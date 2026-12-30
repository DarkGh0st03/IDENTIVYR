package io.identivyr.access.kubernetes;
import static org.assertj.core.api.Assertions.assertThat;
import io.identivyr.access.*;
import io.identivyr.access.kubernetes.GoldenCases.*;
import java.util.*;
import org.junit.jupiter.api.Test;
/** Two usable roles of one name: neither is chosen, so there is no line, and the doubt is said. */
class RevAmbiguousTest {
    @Test void neitherRoleIsChosen() {
        Role other = new Role("Role", "app", "other");
        var none = Set.<String>of();
        RbacWorld w = new RbacWorld(new Rbac(List.of(RevK8sTest.R, other), List.of(new Rule(RevK8sTest.R, Set.of("get"), Set.of("core"), Set.of("secrets"), none, none),
                new Rule(other, Set.of("get"), Set.of("core"), Set.of("pods"), none, none)), List.of(RevK8sTest.B)), "app").account("app", "sa");
        assertThat(RevK8sTest.run(w).rows()).hasSize(1);
        w.change(RbacWorld.typed(other), f -> { f.put("name", "reader"); return f; });
        assertThat(RevK8sTest.ask(w, RevK8sTest.SA).outcome()).isEqualTo(AccessResult.Outcome.UNKNOWN);
        assertThat(RevK8sTest.run(w).rows()).isEmpty();
        assertThat(RevK8sTest.run(w).missing()).anyMatch(m -> m.reason().code().equals("ambiguous-name"));
    }
}
