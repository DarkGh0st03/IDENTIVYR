package io.identivyr.access.kubernetes;
import static org.assertj.core.api.Assertions.assertThat;
import io.identivyr.access.*;
import io.identivyr.access.kubernetes.GoldenCases.*;
import io.identivyr.access.kubernetes.KubernetesPrivileges.*;
import io.identivyr.observation.projection.Projection.*;
import java.util.*;
import org.junit.jupiter.api.Test;
/** Clusters read under one claim, groups included: a row is certain exactly when the evaluator is definitive. */
class RevCertainTest {
    @Test void certainIsDefinitiveBothWays() throws Exception {
        var m = PrivilegedReportPropertiesTest.class.getDeclaredMethod("cluster", Random.class);
        m.setAccessible(true);
        Random r = new Random(11);
        int rows = 0, certain = 0, groupRows = 0, lost = 0, wrong = 0, asked = 0;
        for (int i = 0; i < 1500; i++) {
            Rbac t = (Rbac) m.invoke(null, r);
            Rbac truth = new Rbac(t.roles(), t.rules(), t.bindings().stream().map(b -> !b.subject().equals("u1") ? b
                    : new Binding(b.kind(), b.namespace(), b.name(), b.roleKind(), b.role(), "Group", null, "g1")).toList());
            RbacWorld w = new RbacWorld(truth, "a", "b");
            if (i % 2 == 0) w.account("a", "s0").account("b", "s1");
            List.copyOf(w.coverage.keySet()).forEach(k -> w.cover(k, EntryResult.COMPLETE_ELIGIBLE, "one"));
            KubernetesFacts f = w.facts();
            Report rep = new KubernetesPrivileges().of(f, Work.unlimited());
            for (String[] who : new String[][] {{"ServiceAccount", "s0", "system:serviceaccount:a:s0"}, {"ServiceAccount", "s1", "system:serviceaccount:b:s1"}, {"User", "u0", "u0"}, {"Group", "g1", "nobody"}})
                for (String ns : List.of("a", "b")) {
                    boolean def = false;
                    for (String v : List.of("get", "list", "watch"))
                        def |= RbacWorld.ask(f, who[2], Optional.of(who[0].equals("Group") ? Set.of("g1") : Set.of()), KubernetesRequest.resource(v, "", "secrets", null, ns, null)).definitive();
                    var mine = rep.rows().stream().filter(x -> x.subjectKind().equals(who[0]) && x.subjectName().equals(who[1]) && (x.wildcard() || x.criterion().equals("k8s-secret-read")) && (x.scope().equals("cluster") || x.scope().equals("namespace:" + ns))).toList();
                    asked++; rows += mine.size();
                    if (who[0].equals("Group")) { groupRows += mine.size();
                        var a = RbacWorld.ask(f, "nobody", Optional.of(Set.of("g1")), KubernetesRequest.resource("get", "", "secrets", null, ns, null));
                        if (a.outcome() == AccessResult.Outcome.CONFIRMED || a.outcome() == AccessResult.Outcome.POTENTIAL) assertThat(mine).isNotEmpty();
                        continue; }
                    boolean c = mine.stream().anyMatch(Row::certain);
                    if (c) certain++;
                    if (c && !def) wrong++;
                    if (def && !c && mine.isEmpty()) lost++;
                    if (def && !c && !mine.isEmpty()) lost++;
                }
        }
        System.out.println("REV2 certain asked " + asked + " rows " + rows + " certain " + certain + " not definitive " + wrong + " definitive but not certain " + lost + " group rows " + groupRows);
        assertThat(certain).isPositive(); assertThat(wrong).isZero(); assertThat(lost).isZero();
    }
}
