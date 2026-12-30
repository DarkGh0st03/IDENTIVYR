package io.identivyr.access.kubernetes;

import io.identivyr.access.EntityRef;
import io.identivyr.access.EvaluationRefusedException;
import io.identivyr.access.Reason;
import io.identivyr.access.Work;
import io.identivyr.access.kubernetes.KubernetesFacts.Binding;
import io.identivyr.access.kubernetes.KubernetesFacts.Evidence;
import io.identivyr.access.kubernetes.KubernetesFacts.Role;
import io.identivyr.access.kubernetes.KubernetesFacts.RuleItem;
import io.identivyr.access.kubernetes.KubernetesFacts.SubjectItem;
import io.identivyr.access.kubernetes.RbacRule.Covers;
import io.identivyr.observation.projection.Projection.Applicability;
import io.identivyr.observation.projection.Projection.LatestObservation;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * The privileged Kubernetes RBAC grants of one cluster (FR-054), for the {@code privileged-report} command. It starts
 * from the bindings, not from every subject, and asks each rule, as written, whether it covers a fixed privileged
 * request with {@link RbacRule#covers}; a {@code *} on verbs or resources therefore counts. Add-only: nothing under this
 * package changes.
 *
 * <p>The scope is the binding's: {@link KubernetesRequest} itself refuses a request that a binding of that scope could
 * not make (a cluster resource in a namespace, except {@code bind} on {@code clusterroles}), so a criterion that does
 * not apply builds no request and makes no line. What a role or a rule leaves unreadable is in {@link Report#missing},
 * not a line: an empty list is never "nothing" by itself.
 */
public final class KubernetesPrivileges {

    public static final String NAME = "kubernetes-privileges";
    /** How many lines one report may have; with one more it is refused, never cut. A laboratory value. */
    public static final int MAX_LINES = 50_000;
    /** How many subjects and rules one run may look at. */
    public static final int MAX_STEPS = 5_000_000;
    private static final String PLACEHOLDER_NAMESPACE = "default";

    /** A fixed privileged request: the criterion it proves, and the request as the API server sees it. */
    private record Canonical(String criterion, String verb, String apiGroup, String resource, String subresource) {
    }

    /** The requests that decide the criteria, {@code k8s-wildcard} apart (that one is read off the rule). */
    private static final List<Canonical> CANONICALS = List.of(
            new Canonical("k8s-escalate", "escalate", "rbac.authorization.k8s.io", "roles", null),
            new Canonical("k8s-escalate", "escalate", "rbac.authorization.k8s.io", "clusterroles", null),
            new Canonical("k8s-bind", "bind", "rbac.authorization.k8s.io", "roles", null),
            new Canonical("k8s-bind", "bind", "rbac.authorization.k8s.io", "clusterroles", null),
            new Canonical("k8s-impersonate", "impersonate", "", "serviceaccounts", null),
            new Canonical("k8s-impersonate", "impersonate", "", "users", null),
            new Canonical("k8s-impersonate", "impersonate", "", "groups", null),
            new Canonical("k8s-secret-read", "get", "", "secrets", null),
            new Canonical("k8s-secret-read", "list", "", "secrets", null),
            new Canonical("k8s-secret-read", "watch", "", "secrets", null),
            new Canonical("k8s-token-create", "create", "", "serviceaccounts", "token"),
            new Canonical("k8s-pod-create", "create", "", "pods", null));

    /**
     * One privileged grant: a subject through a binding and a rule.
     *
     * @param certain whether every premise of the grant was observed; otherwise it rests on something uncertain
     * @param names the resource names the grant is limited to, or empty for all of them
     */
    public record Row(String criterion, String subjectKind, String subjectNamespace, String subjectName, EntityRef subject, String scope,
            String roleName, EntityRef binding, EntityRef role, EntityRef rule, List<String> names, boolean certain, boolean wildcard,
            LatestObservation observation) {
    }

    /** A grant that could be there but could not be read: not a line, and not lost. */
    public record Missing(EntityRef about, String criterion, Reason reason) {
    }

    public record Report(List<Row> rows, List<Missing> missing) {
    }

    public Report of(KubernetesFacts facts, Work work) {
        List<Row> rows = new ArrayList<>();
        List<Missing> missing = new ArrayList<>();
        int[] steps = {0};
        // One bounded step per binding, role, rule and subject the walk looks at: a budget too small to finish the walk is
        // refused, never cut to a partial list that would read as the whole truth (R9).
        Runnable step = () -> {
            work.step();
            if (++steps[0] > MAX_STEPS) {
                throw new EvaluationRefusedException("kubernetes-max-steps");
            }
        };
        try {
            for (String partition : facts.partitionsWithBindings()) {
                for (Binding b : facts.bindings(partition)) {
                    step.run();
                    binding(facts, b, step, rows, missing);
                    if (rows.size() > MAX_LINES) {
                        throw new EvaluationRefusedException("privileges-max-lines");
                    }
                }
            }
        } catch (EvaluationRefusedException | Work.ExhaustedException e) {
            // The budget ran out: a cut list would read as the whole truth, so the report is refused, not kept partial (C1/R9).
            rows.clear();
            missing.clear();
            missing.add(new Missing(new EntityRef(facts.source(), "kubernetes", "cluster"), "k8s-refused", Reason.of(reason(e))));
        }
        return new Report(List.copyOf(rows), List.copyOf(missing));
    }

    private void binding(KubernetesFacts facts, Binding b, Runnable step, List<Row> rows, List<Missing> missing) {
        if (b.role() == null) {
            missing.add(new Missing(ref(facts, b.item()), "k8s-rule", Reason.of("facts-not-readable")));
            return;
        }
        // A binding whose subject list was cut short could name a privileged subject that was not read (R5).
        if (!b.complete()) {
            missing.add(new Missing(ref(facts, b.item()), "k8s-subject", Reason.of("facts-incomplete")));
        }
        List<Role> roles = facts.roles(b.role());
        if (roles.isEmpty()) {
            missing.add(new Missing(ref(facts, b.item()), "k8s-role", Reason.of("role-not-found")));
        }
        facts.namelessRoles(b.role()).forEach(r -> missing.add(new Missing(ref(facts, r.item()), "k8s-role", Reason.of("facts-not-readable"))));
        // One role of unknown state does not contradict the one that is known; two readable ones of the same name are ambiguous.
        long usableRoles = roles.stream().filter(r -> r.item().usable()).count();
        for (Role role : roles) {
            step.run();
            boolean ambiguous = usableRoles > (role.item().usable() ? 1 : 0);
            // A rule of the role that was promised but not read could itself be privileged (R5).
            if (!role.complete()) {
                missing.add(new Missing(ref(facts, role.item()), "k8s-rule", Reason.of("facts-incomplete")));
            }
            for (RuleItem rule : role.rules()) {
                step.run();
                if (rule.rule().isEmpty()) {
                    missing.add(new Missing(ref(facts, rule.item() == null ? role.item() : rule.item()), "k8s-rule", Reason.of("facts-not-readable")));
                    continue;
                }
                rule(facts, b, role, rule, rule.rule().get(), ambiguous, step, rows, missing);
            }
        }
    }

    /** One rule of a role as one binding gives it: the criteria it proves, for each subject of the binding. */
    private void rule(KubernetesFacts facts, Binding b, Role role, RuleItem rule, RbacRule read, boolean ambiguous, Runnable step,
            List<Row> rows, List<Missing> missing) {
        Map<String, List<String>> hits = new LinkedHashMap<>();
        boolean wildcard = grantsEverything(read);
        if (wildcard) {
            hits.put("k8s-wildcard", List.of()); // Contains the others: one line, and the report says so.
        } else {
            for (Canonical c : CANONICALS) {
                KubernetesRequest q = request(b, c);
                if (q == null) {
                    continue; // Not a request a binding of this scope can make: the criterion does not apply here.
                }
                Covers covers = read.covers(q);
                if (covers != Covers.NO) {
                    hits.putIfAbsent(c.criterion(), covers == Covers.YES ? List.of() : List.copyOf(read.names()));
                }
            }
        }
        if (hits.isEmpty()) {
            return;
        }
        for (SubjectItem s : b.subjects()) {
            step.run();
            if (s.name() == null) {
                hits.keySet().forEach(cr -> missing.add(new Missing(ref(facts, b.item()), cr, Reason.of("subject-not-readable"))));
                continue;
            }
            // Exactly the premises the evaluator weighs (R4/R5): the subject, its link to the binding, the binding, the role,
            // the rule link and the rule. The link to the binding carries the has-subject edge the evaluator rests on.
            List<Evidence> premises = RbacWalk.premises(b, s, role, rule);
            EntityRef subject = ref(facts, s.item());
            if (ambiguous) {
                hits.keySet().forEach(cr -> missing.add(new Missing(ref(facts, role.item()), cr, Reason.of("ambiguous-name"))));
                continue;
            }
            Evidence unusable = premises.stream().filter(p -> !p.usable()).findFirst().orElse(null);
            if (unusable != null) {
                // A premise of unknown state: the evaluator could conclude nothing, so neither do we (R5).
                hits.keySet().forEach(cr -> missing.add(new Missing(subject, cr, new Reason("premise-unknown", unusable.type() + "/" + unusable.id()))));
                continue;
            }
            boolean contemporary = premises.stream().allMatch(e -> e.applicability() == Applicability.CONTEMPORARY)
                    && facts.oneScope(premises) && !serviceAccountNotObserved(facts, s);
            hits.forEach((criterion, names) -> {
                // A row's certainty equals the evaluator's definitive() for the same grant: a full cover whose every premise is
                // contemporary, read under one consistency claim, with the service account observed. A grant limited to named
                // resources (a partial cover) is never definitive, so it is never certain.
                boolean certain = names.isEmpty() && contemporary;
                rows.add(new Row(criterion, s.kind(), s.namespace(), s.name(), subject, b.partition(), b.role().name(),
                        ref(facts, b.item()), ref(facts, role.item()), ref(facts, rule.item()), names, certain, wildcard,
                        rule.item().observation()));
            });
        }
    }

    /** A service-account subject whose account object was never observed: the grant is to a name that may name nobody. */
    private static boolean serviceAccountNotObserved(KubernetesFacts facts, SubjectItem s) {
        return s.kind().equals("ServiceAccount") && s.namespace() != null
                && !facts.observed(new KubernetesUser.ServiceAccount(s.namespace(), s.name()));
    }

    /** A rule that grants every verb on every resource of every group, for every name: it contains every other criterion. */
    private static boolean grantsEverything(RbacRule r) {
        return r.verbs().contains("*") && r.apiGroups().contains("*") && r.resources().contains("*") && r.names().isEmpty();
    }

    /** The canonical request in the binding's scope, or {@code null} if a binding of that scope could not make it (F2). */
    private static KubernetesRequest request(Binding b, Canonical c) {
        boolean cluster = b.partition().equals(KubernetesFacts.CLUSTER);
        ResourceScope scope = ResourceScope.of(c.apiGroup(), c.resource());
        String namespace = switch (scope) {
            case NAMESPACED -> cluster ? PLACEHOLDER_NAMESPACE : b.partition().substring("namespace:".length());
            case CLUSTER -> cluster ? null : b.partition().substring("namespace:".length());
            default -> null;
        };
        try {
            return KubernetesRequest.resource(c.verb(), c.apiGroup(), c.resource(), c.subresource(), namespace, null);
        } catch (IllegalArgumentException e) {
            return null;
        }
    }

    private static String reason(RuntimeException e) {
        return e instanceof EvaluationRefusedException r ? r.bound() : "work-limit-reached";
    }

    private static EntityRef ref(KubernetesFacts facts, Evidence e) {
        return new EntityRef(facts.source(), e.type(), e.id());
    }
}
