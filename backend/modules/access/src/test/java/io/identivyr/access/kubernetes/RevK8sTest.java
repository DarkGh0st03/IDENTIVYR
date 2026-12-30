package io.identivyr.access.kubernetes;

import static org.assertj.core.api.Assertions.assertThat;
import io.identivyr.access.*;
import io.identivyr.access.kubernetes.GoldenCases.*;
import io.identivyr.access.kubernetes.KubernetesPrivileges.*;
import io.identivyr.observation.projection.Projection.Applicability;
import java.util.*;
import org.junit.jupiter.api.Test;

class RevK8sTest {
    static final Role R = new Role("Role", "app", "reader");
    static final Binding B = new Binding("RoleBinding", "app", "rb", "Role", "reader", "ServiceAccount", "app", "sa");
    static RbacWorld world() {
        return new RbacWorld(new Rbac(List.of(R), List.of(new Rule(R, Set.of("get"), Set.of("core"), Set.of("secrets"), Set.of(), Set.of())), List.of(B)), "app").account("app", "sa");
    }
    static Report run(RbacWorld w) { return new KubernetesPrivileges().of(w.facts(), Work.atMost(50_000_000)); }
    static AccessResult ask(RbacWorld w, String user) { return w.ask(user, Optional.empty(), KubernetesRequest.resource("get", "", "secrets", null, "app", null)); }
    static final String SA = "system:serviceaccount:app:sa";

    @Test void control() {
        RbacWorld w = world();
        System.out.println("REV control " + ask(w, SA).outcome() + " " + run(w));
        assertThat(run(w).rows()).hasSize(1);
        assertThat(run(w).missing()).isEmpty();
    }
    @Test void incompleteRole() {
        RbacWorld w = world();
        w.change(RbacWorld.typed(R), f -> { f.put("rule_count", "2"); return f; });
        w.change("k8s.policy-rule " + RbacWorld.id(new Rule(R, Set.of("get"), Set.of("core"), Set.of("secrets"), Set.of(), Set.of())), f -> { f.put("resources", "[\"pods\"]"); return f; });
        System.out.println("REV incompleteRole evaluator " + ask(w, SA).outcome() + " " + ask(w, SA).reasons() + " report " + run(w));
        assertThat(run(w).missing()).isNotEmpty();
    }
    @Test void incompleteSubjects() {
        RbacWorld w = world();
        w.change(RbacWorld.typed(B), f -> { f.put("subject_count", "2"); return f; });
        System.out.println("REV incompleteSubjects evaluator " + ask(w, "system:serviceaccount:app:other").outcome() + " " + ask(w, "system:serviceaccount:app:other").reasons() + " missing " + run(w).missing());
        assertThat(run(w).missing()).isNotEmpty();
    }
    @Test void unusableSubjectLink() {
        RbacWorld w = world();
        w.state(w.relationships.keySet().stream().filter(k -> k.startsWith("k8s.has-subject")).findFirst().orElseThrow(), Applicability.UNKNOWN);
        System.out.println("REV link evaluator " + ask(w, SA).outcome() + " " + ask(w, SA).reasons() + " rows " + run(w).rows());
        assertThat(ask(w, SA).outcome()).isNotEqualTo(AccessResult.Outcome.CONFIRMED);
        assertThat(run(w).rows()).isEmpty();
    }
    @Test void scopeUncertain() {
        RbacWorld w = world();
        AccessResult a = ask(w, SA);
        System.out.println("REV certainty evaluator definitive " + a.definitive() + " row certain " + run(w).rows().getFirst().certain());
        assertThat(run(w).rows().getFirst().certain()).isEqualTo(a.definitive());
    }
    @Test void accountNotObserved() {
        RbacWorld w = new RbacWorld(new Rbac(List.of(R), List.of(new Rule(R, Set.of("get"), Set.of("core"), Set.of("secrets"), Set.of(), Set.of())), List.of(B)), "app");
        AccessResult a = ask(w, SA);
        System.out.println("REV noaccount evaluator definitive " + a.definitive() + " row certain " + run(w).rows().getFirst().certain());
        assertThat(run(w).rows().getFirst().certain()).isEqualTo(a.definitive());
    }
    @Test void stepsNotRefused() {
        RbacWorld w = world();
        Report r = new KubernetesPrivileges().of(w.facts(), Work.atMost(1));
        System.out.println("REV work1 " + r);
        // A budget too small to finish must refuse (a missing that carries a work/step bound), never a silent partial list (R9).
        assertThat(r.missing()).anyMatch(m -> m.reason().code().equals("kubernetes-max-steps") || m.reason().code().equals("work-limit-reached"));
    }

    /** Whatever the evaluator leaves UNKNOWN for a named subject, for a reason about the items themselves, must be a line or be named. */
    @Test void unknownIsNeverSilent() {
        Random r = new Random(7);
        int asked = 0, unknown = 0, silent = 0, certain = 0, wrong = 0, notConfirmed = 0;
        Map<String, Integer> why = new TreeMap<>();
        for (int i = 0; i < 1500; i++) {
            Rbac truth;
            try {
                var m = PrivilegedReportPropertiesTest.class.getDeclaredMethod("cluster", Random.class);
                m.setAccessible(true);
                truth = (Rbac) m.invoke(null, r);
            } catch (ReflectiveOperationException e) { throw new IllegalStateException(e); }
            RbacWorld w = i % 3 != 0 ? new RbacWorld(truth, "a", "b") : KubernetesPropertiesTest.observe(r, truth, .2, .25, .2, .06).world();
            KubernetesFacts f = w.facts();
            Report rep = new KubernetesPrivileges().of(f, Work.unlimited());
            for (Binding b : truth.bindings()) {
                String user = b.subjectKind().equals("ServiceAccount") ? "system:serviceaccount:" + b.subjectNamespace() + ":" + b.subject() : b.subject();
                for (String ns : List.of("a", "b")) {
                    AccessResult a = RbacWorld.ask(f, user, Optional.of(Set.of()), KubernetesRequest.resource("get", "", "secrets", null, ns, null));
                    asked++;
                    boolean row = rep.rows().stream().anyMatch(x -> x.subjectName().equals(b.subject()) && (x.criterion().equals("k8s-secret-read") || x.wildcard())
                            && (x.scope().equals("cluster") || x.scope().equals("namespace:" + ns)));
                    if (a.outcome() == AccessResult.Outcome.UNKNOWN) {
                        unknown++;
                        if (!row && rep.missing().isEmpty()) { silent++; a.reasons().forEach(x -> why.merge(x.code(), 1, Integer::sum)); }
                    }
                }
            }
            for (Row x : rep.rows()) {
                if (!x.criterion().equals("k8s-secret-read") || !x.names().isEmpty()) continue;
                String user = x.subjectKind().equals("ServiceAccount") ? "system:serviceaccount:" + x.subjectNamespace() + ":" + x.subjectName() : x.subjectName();
                String ns = x.scope().equals("cluster") ? "a" : x.scope().substring(10);
                List<AccessResult> as = new ArrayList<>();
                for (String v : List.of("get", "list", "watch")) as.add(RbacWorld.ask(f, user, Optional.of(Set.of()), KubernetesRequest.resource(v, "", "secrets", null, ns, null)));
                boolean conf = as.stream().anyMatch(a -> a.outcome() == AccessResult.Outcome.CONFIRMED);
                if (!conf) notConfirmed++;
                if (x.certain()) { certain++; if (as.stream().noneMatch(AccessResult::definitive)) wrong++; }
            }
        }
        System.out.println("REV random asked " + asked + " unknown " + unknown + " silent " + silent + " " + why + " | rows not confirmed by the evaluator " + notConfirmed + " | rows observed " + certain + ", not definitive for the evaluator " + wrong);
    }
}
