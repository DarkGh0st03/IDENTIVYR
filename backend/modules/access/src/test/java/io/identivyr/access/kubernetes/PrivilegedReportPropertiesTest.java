package io.identivyr.access.kubernetes;

import static org.assertj.core.api.Assertions.assertThat;

import io.identivyr.access.AccessResult;
import io.identivyr.access.AccessResult.Outcome;
import io.identivyr.access.Work;
import io.identivyr.access.kubernetes.GoldenCases.Binding;
import io.identivyr.access.kubernetes.GoldenCases.Rbac;
import io.identivyr.access.kubernetes.GoldenCases.Role;
import io.identivyr.access.kubernetes.GoldenCases.Rule;
import io.identivyr.access.kubernetes.KubernetesPrivileges.Report;
import io.identivyr.access.kubernetes.KubernetesPrivileges.Row;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Random;
import java.util.Set;
import java.util.TreeMap;
import java.util.stream.Collectors;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/**
 * The privileged Kubernetes list agrees with the authorizer in both directions over generated clusters: every line it
 * writes is an access {@link KubernetesRbacEvaluator} confirms (soundness), and every privileged access the evaluator
 * confirms is either a line or named in {@code missing} (completeness, never silent). The evaluator is the independent
 * oracle: {@link KubernetesPrivileges} shares no matching code with it.
 */
class PrivilegedReportPropertiesTest {

    static final long SEED = Long.getLong("identivyr.access.properties.seed", 20261224L);
    private static final int CLUSTERS = Integer.getInteger("identivyr.access.privileged.clusters", 300);
    private static final String RBAC = "rbac.authorization.k8s.io";

    /** The fixed privileged requests the reader's criteria stand on, mirrored from {@link KubernetesPrivileges}. */
    private record Probe(String criterion, String verb, String group, String resource, String subresource) {
    }

    private static final List<Probe> PROBES = List.of(
            new Probe("k8s-escalate", "escalate", RBAC, "roles", null),
            new Probe("k8s-escalate", "escalate", RBAC, "clusterroles", null),
            new Probe("k8s-bind", "bind", RBAC, "roles", null),
            new Probe("k8s-bind", "bind", RBAC, "clusterroles", null),
            new Probe("k8s-impersonate", "impersonate", "", "serviceaccounts", null),
            new Probe("k8s-impersonate", "impersonate", "", "users", null),
            new Probe("k8s-impersonate", "impersonate", "", "groups", null),
            new Probe("k8s-secret-read", "get", "", "secrets", null),
            new Probe("k8s-secret-read", "list", "", "secrets", null),
            new Probe("k8s-secret-read", "watch", "", "secrets", null),
            new Probe("k8s-token-create", "create", "", "serviceaccounts", "token"),
            new Probe("k8s-pod-create", "create", "", "pods", null));

    private final Map<String, Integer> seen = new TreeMap<>();
    private final List<String> violations = new ArrayList<>();
    private int comparisons;

    @Test
    @DisplayName("The privileged list and the authorizer agree in both directions on every generated cluster")
    void bothDirections() {
        Random r = new Random(SEED);
        for (int i = 0; i < CLUSTERS; i++) {
            boolean clean = i % 3 != 0;
            Rbac truth = cluster(r);
            RbacWorld w = clean ? new RbacWorld(truth, "a", "b") : KubernetesPropertiesTest.observe(r, truth, .2, .25, .2, .06).world();
            KubernetesFacts facts = w.facts();
            Report report = new KubernetesPrivileges().of(facts, Work.unlimited());
            List<String[]> principals = principals(truth);
            forward(facts, report, clean);
            backward(facts, report, principals, clean);
        }
        assertThat(comparisons).as("the differential must make enough comparisons").isGreaterThanOrEqualTo(2000);
        assertThat(violations).as("seed " + SEED + ", " + comparisons + " comparisons").isEmpty();
        assertThat(seen.keySet()).as("each direction must actually fire").contains("forward: uncertain line",
                "backward: confirmed access", "backward: denied access", "wildcard line", "a line for every criterion");
    }

    /**
     * Every line the reader writes is an access the evaluator confirms (on a clean cluster) or does not deny (otherwise),
     * whether certain or not; and a line marked certain is one the evaluator finds DEFINITIVE, never merely confirmed on
     * uncertain evidence (R4: certezza = definitive()).
     */
    private void forward(KubernetesFacts facts, Report report, boolean clean) {
        for (Row row : report.rows()) {
            count("a line for every criterion"); // the criterion is recorded below
            count("line/" + row.criterion());
            if (row.wildcard()) {
                count("wildcard line");
            }
            String name = row.names().isEmpty() ? null : row.names().get(0);
            Verdict best = bestForCriterion(facts, row, name);
            comparisons++;
            if (clean && best != Verdict.GRANTED) {
                violation("forward: a line the authorizer does not confirm", row.criterion(), row.scope(), row.subjectName(), best);
            } else if (!clean && best == Verdict.DENIED) {
                violation("forward: a line the authorizer denies", row.criterion(), row.scope(), row.subjectName());
            }
            if (row.certain()) {
                count("forward: certain line");
                if (!definitiveForCriterion(facts, row, name)) {
                    violation("forward: a certain line the authorizer does not find definitive", row.criterion(), row.scope(),
                            row.subjectName());
                }
            } else {
                count("forward: uncertain line");
            }
        }
    }

    /** Whether the evaluator settles the line's grant definitively (CONFIRMED and contemporary) for one of its probes. */
    private boolean definitiveForCriterion(KubernetesFacts facts, Row row, String name) {
        String user = user(row.subjectKind(), row.subjectNamespace(), row.subjectName());
        List<Probe> probes = row.wildcard() ? PROBES.stream().filter(p -> p.criterion().equals("k8s-secret-read")).toList()
                : PROBES.stream().filter(p -> p.criterion().equals(row.criterion())).toList();
        for (Probe p : probes) {
            KubernetesRequest q = request(p, namespaceFor(p, row.scope()), name);
            if (q == null) {
                continue;
            }
            if (RbacWorld.ask(facts, user, Optional.empty(), q).definitive()) {
                return true;
            }
        }
        return false;
    }

    /** Granted (confirmed, or authorized with only the resource name in question), open (undecided), or denied. */
    private enum Verdict { GRANTED, OPEN, DENIED }

    /** Reasons that mean "authorized, but the named object is a question", not a denial (as in fr-049-reach.md). */
    private static final Set<String> AUTHORIZED = Set.of("name-not-known-when-authorized", "request-name-not-given");

    /** Verbs that reference a named object, so a resourceName is a real part of the request (not list/watch/create). */
    private static final Set<String> NAMED_VERBS = Set.of("get", "impersonate", "bind", "escalate");

    /** The strongest verdict over the probes of a line's criterion (a wildcard line is tested through secret-read). */
    private Verdict bestForCriterion(KubernetesFacts facts, Row row, String name) {
        String user = user(row.subjectKind(), row.subjectNamespace(), row.subjectName());
        List<Probe> probes = row.wildcard() ? PROBES.stream().filter(p -> p.criterion().equals("k8s-secret-read")).toList()
                : PROBES.stream().filter(p -> p.criterion().equals(row.criterion())).toList();
        Verdict best = Verdict.DENIED;
        for (Probe p : probes) {
            KubernetesRequest q = request(p, namespaceFor(p, row.scope()), name);
            if (q == null) {
                continue;
            }
            AccessResult res = RbacWorld.ask(facts, user, Optional.empty(), q);
            if (res.outcome() == Outcome.CONFIRMED
                    || res.outcome() == Outcome.UNKNOWN && res.reasons().stream().anyMatch(x -> AUTHORIZED.contains(x.code()))) {
                return Verdict.GRANTED;
            }
            if (res.outcome() == Outcome.UNKNOWN) {
                best = Verdict.OPEN;
            }
        }
        return best;
    }

    /** Every access the evaluator confirms is a line, a wildcard line, or named in {@code missing}: never silent. */
    private void backward(KubernetesFacts facts, Report report, List<String[]> principals, boolean clean) {
        for (String[] who : principals) {
            String user = user(who[0], who[1], who[2]);
            for (Probe p : PROBES) {
                // The reader poses every criterion without a name, as kubectl auth can-i does; a resource name is a real
                // part of the request only for the verbs that name an object, so only those are probed with one too.
                String[] names = NAMED_VERBS.contains(p.verb()) ? new String[] {null, "n"} : new String[] {null};
                for (String ns : new String[] {"a", "b"}) {
                    for (String name : names) {
                        KubernetesRequest q = request(p, namespaceFor(p, "namespace:" + ns), name);
                        if (q == null) {
                            continue;
                        }
                        comparisons++;
                        Outcome o = RbacWorld.ask(facts, user, Optional.empty(), q).outcome();
                        count("backward: " + o.name().toLowerCase(java.util.Locale.ROOT) + " access");
                        // A confirmed access rests on premises the evaluator found all usable, so the reader emits a line for
                        // that very subject and criterion (certain or not). A blanket entry in 'missing' no longer absolves it.
                        if (o == Outcome.CONFIRMED && !listed(report, who, p.criterion())) {
                            violation("backward: a confirmed access that is not a line about this subject", p.criterion(), ns, user,
                                    clean ? "clean" : "observed");
                        }
                    }
                }
            }
        }
    }

    private boolean listed(Report report, String[] who, String criterion) {
        return report.rows().stream().anyMatch(row -> row.subjectKind().equals(who[0])
                && java.util.Objects.equals(row.subjectNamespace(), "-".equals(who[1]) ? null : who[1]) && row.subjectName().equals(who[2])
                && (row.criterion().equals(criterion) || row.wildcard()));
    }

    private KubernetesRequest request(Probe p, String namespace, String name) {
        try {
            return KubernetesRequest.resource(p.verb(), p.group(), p.resource(), p.subresource(), namespace, name);
        } catch (IllegalArgumentException e) {
            return null; // not a request a binding of this scope could make (F2): no probe here
        }
    }

    /**
     * The namespace a probe is asked in, mirroring {@link KubernetesPrivileges} exactly: a cluster binding asks a
     * namespaced resource in a representative namespace and a cluster resource nowhere; a namespace binding asks either
     * kind in its own namespace (a cluster resource there is valid only for the {@code bind}+{@code clusterroles}
     * exception, and {@link #request} skips the rest).
     */
    private static String namespaceFor(Probe p, String scope) {
        boolean namespaced = ResourceScope.of(p.group(), p.resource()) == ResourceScope.NAMESPACED;
        if (scope.equals("cluster")) {
            return namespaced ? "a" : null;
        }
        return scope.substring("namespace:".length());
    }

    private static String user(String kind, String namespace, String name) {
        return kind.equals("ServiceAccount") ? "system:serviceaccount:" + namespace + ":" + name : name;
    }

    private void count(String what) {
        seen.merge(what, 1, Integer::sum);
    }

    private void violation(String what, Object... about) {
        if (violations.size() < 20) {
            violations.add(what + " " + List.of(about));
        }
    }

    // --- Clusters, with the privileged vocabulary so the criteria actually fire ---------------------------------------

    private static List<String[]> principals(Rbac truth) {
        return truth.bindings().stream().filter(b -> !b.subjectKind().equals("Group"))
                .map(b -> new String[] {b.subjectKind(), b.subjectNamespace() == null ? "-" : b.subjectNamespace(), b.subject()})
                .collect(Collectors.collectingAndThen(Collectors.toMap(a -> a[0] + "/" + a[1] + "/" + a[2], a -> a, (x, y) -> x),
                        m -> new ArrayList<>(m.values())));
    }

    private static Rbac cluster(Random r) {
        List<Role> roles = new ArrayList<>();
        Set<Rule> rules = new LinkedHashSet<>();
        for (String name : List.of("r0", "r1", "r2")) {
            for (String ns : new String[] {null, "a", "b"}) {
                if (r.nextInt(4) > 0) {
                    Role role = new Role(ns == null ? "ClusterRole" : "Role", ns, name);
                    roles.add(role);
                    for (int i = 1 + r.nextInt(2); i > 0; i--) {
                        rules.add(rule(r, role));
                    }
                }
            }
        }
        List<Binding> bindings = new ArrayList<>();
        for (int i = 0; i <= r.nextInt(6); i++) {
            String ns = KubernetesPropertiesTest.pick(r, List.of("", "a", "b"));
            boolean cluster = ns.isEmpty();
            String[] who = KubernetesPropertiesTest.pick(r, List.of(new String[] {"ServiceAccount", "a", "s0"},
                    new String[] {"ServiceAccount", "b", "s1"}, new String[] {"User", null, "u0"}, new String[] {"User", null, "u1"}));
            String roleKind = cluster || r.nextBoolean() ? "ClusterRole" : "Role";
            Binding b = new Binding(cluster ? "ClusterRoleBinding" : "RoleBinding", cluster ? null : ns, "b" + i, roleKind,
                    KubernetesPropertiesTest.pick(r, List.of("r0", "r1", "r2")), who[0], who[1], who[2]);
            if (bindings.stream().noneMatch(x -> x.name().equals(b.name()))) {
                bindings.add(b);
            }
        }
        return new Rbac(roles, List.copyOf(rules), bindings);
    }

    private static Rule rule(Random r, Role role) {
        if (r.nextInt(12) == 0) {
            return new Rule(role, Set.of("*"), Set.of("*"), Set.of("*"), Set.of(), Set.of()); // cluster-admin shape
        }
        return new Rule(role,
                KubernetesPropertiesTest.some(r, "get", "list", "watch", "create", "bind", "escalate", "impersonate", "*"),
                KubernetesPropertiesTest.some(r, "core", RBAC, "*"),
                KubernetesPropertiesTest.some(r, "secrets", "pods", "serviceaccounts", "serviceaccounts/token", "roles", "clusterroles", "users", "groups", "*"),
                r.nextInt(3) == 0 ? KubernetesPropertiesTest.some(r, "n", "m") : Set.of(), Set.of());
    }
}
