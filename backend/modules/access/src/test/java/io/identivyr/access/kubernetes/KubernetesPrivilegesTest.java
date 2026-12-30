package io.identivyr.access.kubernetes;

import static org.assertj.core.api.Assertions.assertThat;

import io.identivyr.access.AccessResult;
import io.identivyr.access.Work;
import io.identivyr.access.kubernetes.GoldenCases.Binding;
import io.identivyr.access.kubernetes.GoldenCases.Rbac;
import io.identivyr.access.kubernetes.GoldenCases.Role;
import io.identivyr.access.kubernetes.GoldenCases.Rule;
import io.identivyr.access.kubernetes.KubernetesPrivileges.Report;
import io.identivyr.access.kubernetes.KubernetesPrivileges.Row;
import io.identivyr.observation.projection.Projection.Applicability;
import java.util.List;
import java.util.Set;
import org.junit.jupiter.api.Test;

/** Each Kubernetes criterion through a binding: the wildcard that subsumes, scope (F2), names (F8), and what is missing. */
class KubernetesPrivilegesTest {

    private static final Set<String> NO_NAMES = Set.of();
    private static final Set<String> NO_URLS = Set.of();

    private static Report run(RbacWorld w) {
        return new KubernetesPrivileges().of(w.facts(), Work.atMost(5_000_000));
    }

    private static Role clusterRole(String name) {
        return new Role("ClusterRole", null, name);
    }

    private static Role role(String ns, String name) {
        return new Role("Role", ns, name);
    }

    private static Rule rule(Role r, Set<String> verbs, Set<String> groups, Set<String> resources, Set<String> names) {
        return new Rule(r, verbs, groups, resources, names, NO_URLS);
    }

    private static Binding clusterBinding(String name, Role role, String sa) {
        return new Binding("ClusterRoleBinding", null, name, "ClusterRole", role.name(), "ServiceAccount", "kube-system", sa);
    }

    private static Binding namespaceBinding(String ns, String name, Role role, String sa) {
        return new Binding("RoleBinding", ns, name, role.kind(), role.name(), "ServiceAccount", ns, sa);
    }

    private static List<String> criteriaOf(Report r, String subjectName) {
        return r.rows().stream().filter(x -> x.subjectName().equals(subjectName)).map(Row::criterion).sorted().toList();
    }

    @Test
    void clusterAdminIsOneWildcardLineThatSubsumesTheRest() {
        Role admin = clusterRole("cluster-admin");
        Rbac rbac = new Rbac(List.of(admin),
                List.of(rule(admin, Set.of("*"), Set.of("*"), Set.of("*"), NO_NAMES)),
                List.of(clusterBinding("admins", admin, "root")));
        RbacWorld w = new RbacWorld(rbac);
        Report r = run(w);
        // The wildcard grant answers any request; its certainty must equal the evaluator's definitive() for that grant (R4).
        AccessResult a = w.ask("system:serviceaccount:kube-system:root", java.util.Optional.empty(),
                KubernetesRequest.resource("get", "", "secrets", null, "default", null));
        List<Row> mine = r.rows().stream().filter(x -> x.subjectName().equals("root")).toList();
        assertThat(mine).singleElement().satisfies(row -> {
            assertThat(row.criterion()).isEqualTo("k8s-wildcard");
            assertThat(row.wildcard()).isTrue();
            assertThat(row.certain()).isEqualTo(a.definitive());
            assertThat(row.scope()).isEqualTo("cluster");
        });
    }

    @Test
    void readingSecretsCountsAndReadingConfigmapsDoesNot() {
        Role reader = role("app", "secret-reader");
        Rbac yes = new Rbac(List.of(reader), List.of(rule(reader, Set.of("get", "list"), Set.of("core"), Set.of("secrets"), NO_NAMES)),
                List.of(namespaceBinding("app", "rb", reader, "sa")));
        assertThat(criteriaOf(run(new RbacWorld(yes, "app")), "sa")).containsExactly("k8s-secret-read");

        Role other = role("app", "cm-reader");
        Rbac no = new Rbac(List.of(other), List.of(rule(other, Set.of("get", "list"), Set.of("core"), Set.of("configmaps"), NO_NAMES)),
                List.of(namespaceBinding("app", "rb2", other, "sa")));
        assertThat(criteriaOf(run(new RbacWorld(no, "app")), "sa")).isEmpty();
    }

    @Test
    void aWildcardOnVerbsAloneCountsWithoutBeingTheClusterAdminLine() {
        // A '*' on one field (verbs) must be honoured by the criterion: this is a secret-read line, not the wildcard line that
        // only a '*' on verbs AND groups AND resources earns. The test fails if the single-field '*' stops counting (matrix).
        Role star = role("app", "verb-star");
        Rbac rbac = new Rbac(List.of(star), List.of(rule(star, Set.of("*"), Set.of("core"), Set.of("secrets"), NO_NAMES)),
                List.of(namespaceBinding("app", "rb", star, "sa")));
        Row row = run(new RbacWorld(rbac, "app")).rows().stream().filter(x -> x.subjectName().equals("sa")).findFirst().orElseThrow();
        assertThat(row.criterion()).isEqualTo("k8s-secret-read");
        assertThat(row.wildcard()).isFalse();
    }

    @Test
    void aClusterResourceVerbNeedsAClusterBindingButBindOnClusterrolesIsTheException() {
        Role cr = clusterRole("rbac-power");
        Rule onClusterroles = rule(cr, Set.of("escalate", "bind"), Set.of("rbac.authorization.k8s.io"), Set.of("clusterroles"), NO_NAMES);
        Rbac rbac = new Rbac(List.of(cr), List.of(onClusterroles),
                List.of(clusterBinding("wide", cr, "wide-sa"), namespaceBinding("app", "narrow", cr, "narrow-sa")));
        Report r = run(new RbacWorld(rbac, "app"));
        assertThat(criteriaOf(r, "wide-sa")).containsExactlyInAnyOrder("k8s-escalate", "k8s-bind");
        assertThat(criteriaOf(r, "narrow-sa")).containsExactly("k8s-bind"); // escalate on a cluster resource cannot be done from a namespace
    }

    @Test
    void impersonateLimitedToANameStillMakesALineCarryingTheName() {
        Role cr = clusterRole("impersonator");
        Rbac rbac = new Rbac(List.of(cr), List.of(rule(cr, Set.of("impersonate"), Set.of("core"), Set.of("users"), Set.of("alice"))),
                List.of(clusterBinding("imp", cr, "sa")));
        Row row = run(new RbacWorld(rbac)).rows().stream().filter(x -> x.subjectName().equals("sa")).findFirst().orElseThrow();
        assertThat(row.criterion()).isEqualTo("k8s-impersonate");
        assertThat(row.names()).containsExactly("alice");
    }

    @Test
    void creatingPodsAndMintingTokensAreEachTheirOwnCriterion() {
        Role pods = role("app", "pod-maker");
        Rbac podRbac = new Rbac(List.of(pods), List.of(rule(pods, Set.of("create"), Set.of("core"), Set.of("pods"), NO_NAMES)),
                List.of(namespaceBinding("app", "rb", pods, "sa")));
        assertThat(criteriaOf(run(new RbacWorld(podRbac, "app")), "sa")).containsExactly("k8s-pod-create");

        Role token = role("app", "token-maker");
        Rbac tokenRbac = new Rbac(List.of(token),
                List.of(rule(token, Set.of("create"), Set.of("core"), Set.of("serviceaccounts/token"), NO_NAMES)),
                List.of(namespaceBinding("app", "rb", token, "sa")));
        assertThat(criteriaOf(run(new RbacWorld(tokenRbac, "app")), "sa")).containsExactly("k8s-token-create");
    }

    @Test
    void aBindingToAMissingRoleIsMissingNotALine() {
        Binding orphan = new Binding("ClusterRoleBinding", null, "orphan", "ClusterRole", "ghost", "ServiceAccount", "kube-system", "sa");
        Rbac rbac = new Rbac(List.of(), List.of(), List.of(orphan));
        Report r = run(new RbacWorld(rbac));
        assertThat(r.rows()).isEmpty();
        assertThat(r.missing()).anyMatch(m -> m.criterion().equals("k8s-role"));
    }

    @Test
    void anUncertainPremiseKeepsTheLineButMarksItUncertain() {
        Role admin = clusterRole("cluster-admin");
        Rbac rbac = new Rbac(List.of(admin), List.of(rule(admin, Set.of("*"), Set.of("*"), Set.of("*"), NO_NAMES)),
                List.of(clusterBinding("admins", admin, "root")));
        RbacWorld w = new RbacWorld(rbac);
        w.state(RbacWorld.typed(admin), Applicability.UNCERTAIN); // observed, but qualified
        Row row = run(w).rows().stream().filter(x -> x.subjectName().equals("root")).findFirst().orElseThrow();
        assertThat(row.certain()).isFalse();
    }

    @Test
    void anUnusablePremiseGoesToMissingNotALine() {
        Role admin = clusterRole("cluster-admin");
        Rbac rbac = new Rbac(List.of(admin), List.of(rule(admin, Set.of("*"), Set.of("*"), Set.of("*"), NO_NAMES)),
                List.of(clusterBinding("admins", admin, "root")));
        RbacWorld w = new RbacWorld(rbac);
        w.state(RbacWorld.typed(admin), Applicability.UNKNOWN); // its current state is not known: not usable
        Report r = run(w);
        assertThat(criteriaOf(r, "root")).isEmpty();
        assertThat(r.missing()).anyMatch(m -> m.criterion().equals("k8s-wildcard"));
    }
}
