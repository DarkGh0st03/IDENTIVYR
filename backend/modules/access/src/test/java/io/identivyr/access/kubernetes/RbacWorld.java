package io.identivyr.access.kubernetes;

import io.identivyr.access.AccessResult;
import io.identivyr.access.kubernetes.GoldenCases.Binding;
import io.identivyr.access.kubernetes.GoldenCases.Rbac;
import io.identivyr.access.kubernetes.GoldenCases.Role;
import io.identivyr.access.kubernetes.GoldenCases.Rule;
import io.identivyr.observation.projection.Projection.Applicability;
import io.identivyr.observation.projection.Projection.CoverageEntryState;
import io.identivyr.observation.projection.Projection.EndpointState;
import io.identivyr.observation.projection.Projection.EntryResult;
import io.identivyr.observation.projection.Projection.EvaluationContext;
import io.identivyr.observation.projection.Projection.EvidenceScope;
import io.identivyr.observation.projection.Projection.FactVersion;
import io.identivyr.observation.projection.Projection.Finding;
import io.identivyr.observation.projection.Projection.Freshness;
import io.identivyr.observation.projection.Projection.FreshnessState;
import io.identivyr.observation.projection.Projection.IdentityConfidence;
import io.identivyr.observation.projection.Projection.LatestObservation;
import io.identivyr.observation.projection.Projection.ObjectState;
import io.identivyr.observation.projection.Projection.Reason;
import io.identivyr.observation.projection.Projection.RelationshipState;
import io.identivyr.observation.projection.Projection.SourceState;
import io.identivyr.observation.projection.ProjectionEvidence.EntryKey;
import io.identivyr.observation.projection.ProjectionEvidence.Kind;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Collection;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.UUID;
import java.util.function.UnaryOperator;

/**
 * RBAC objects as the projection would give them after a complete discovery by the connector of M1.2, with the same
 * types, ids by parent and fact names. A test then takes knowledge away: an item's state, a fact, an entry.
 */
final class RbacWorld {

    static final String SOURCE = "k8s";
    static final UUID RUN = new UUID(7, 7);
    static final EvaluationContext CONTEXT = new EvaluationContext(Instant.parse("2026-12-22T00:00:00Z"), "cfg", Map.of(SOURCE, "e1"));

    final Map<String, ObjectState> objects = new TreeMap<>();
    final Map<String, RelationshipState> relationships = new TreeMap<>();
    final Map<EntryKey, CoverageEntryState> coverage = new TreeMap<>();

    RbacWorld(Rbac rbac, String... namespaces) {
        entries("cluster", "k8s.cluster-role", "k8s.cluster-role-binding");
        for (String n : namespaces) {
            entries("namespace:" + n, "k8s.role", "k8s.role-binding");
        }
        Map<Role, List<Rule>> rules = new HashMap<>();
        rbac.rules().forEach(r -> rules.computeIfAbsent(r.role(), k -> new ArrayList<>()).add(r));
        for (Role role : rbac.roles()) {
            List<Rule> own = rules.getOrDefault(role, List.of());
            String id = id(role);
            object(role.kind().equals("Role") ? "k8s.role" : "k8s.cluster-role", id, role.namespace(),
                    facts("name", role.name(), "namespace", role.namespace(), "rule_count", String.valueOf(own.size())));
            Map<String, Integer> times = new TreeMap<>();
            own.forEach(r -> times.merge(r.toString(), 1, Integer::sum));
            for (Rule r : own) { // the fixture writes the core API group as "core"; the connector records it as it is, empty
                String rule = id(r);
                Integer n = times.get(r.toString());
                object("k8s.policy-rule", rule, role.namespace(), facts("verbs", json(r.verbs()), "api_groups",
                        json(r.apiGroups().stream().map(g -> g.equals("core") ? "" : g).toList()),
                        "resources", json(r.resources()), "resource_names", json(r.names()), "non_resource_urls", json(r.urls()),
                        "occurrences", n > 1 ? n.toString() : null));
                link("k8s.has-rule", id, rule, role.namespace());
            }
        }
        for (Binding b : rbac.bindings()) {
            String id = id(b);
            String type = b.kind().equals("RoleBinding") ? "k8s.role-binding" : "k8s.cluster-role-binding";
            String subject = id + ":" + b.subjectKind() + "-" + b.subjectNamespace() + "-" + b.subject();
            object("k8s.binding-subject", subject, b.namespace(), facts("kind", b.subjectKind(), "name", b.subject(),
                    "namespace", b.subjectNamespace()));
            link("k8s.has-subject", id, subject, b.namespace());
            long subjects = relationships.values().stream().filter(r -> r.from().nativeId().equals(id)).count();
            object(type, id, b.namespace(), facts("name", b.name(), "namespace", b.namespace(), "role_ref_kind", b.roleKind(),
                    "role_ref_name", b.role(), "subject_count", String.valueOf(subjects)));
        }
    }

    static RbacWorld golden() {
        return new RbacWorld(GoldenCases.rbac(), "idv-m2-a", "idv-m2-b").account("idv-m2-a", "sa-app").account("idv-m2-b", "sa-other");
    }

    static String id(Role role) {
        return "r-" + role.kind() + "-" + role.namespace() + "-" + role.name();
    }

    static String id(Rule rule) {
        // The five lists as JSON, like the connector: as text, no name and the empty name would be one rule.
        return id(rule.role()) + ":" + List.of(json(rule.verbs()), json(rule.apiGroups()), json(rule.resources()), json(rule.names()), json(rule.urls()));
    }

    static String id(Binding b) {
        return "b-" + b.kind() + "-" + b.namespace() + "-" + b.name();
    }

    static String typed(Binding b) {
        return (b.kind().equals("RoleBinding") ? "k8s.role-binding " : "k8s.cluster-role-binding ") + id(b);
    }

    static String typed(Role role) {
        return (role.kind().equals("Role") ? "k8s.role " : "k8s.cluster-role ") + id(role);
    }

    RbacWorld account(String namespace, String name) {
        object("k8s.service-account", "sa-" + namespace + "-" + name, namespace, facts("namespace", namespace, "name", name));
        return this;
    }

    /** What is known of the list of the accounts of these namespaces. */
    RbacWorld accounts(EntryResult result, String... namespaces) {
        for (String n : namespaces) {
            cover(new EntryKey("namespace:" + n, Kind.OBJECT, "k8s.service-account"), result);
        }
        return this;
    }

    private void entries(String partition, String role, String binding) {
        for (String t : List.of(role, binding, "k8s.policy-rule", "k8s.binding-subject")) {
            cover(new EntryKey(partition, Kind.OBJECT, t), EntryResult.COMPLETE_ELIGIBLE);
        }
        for (String t : List.of("k8s.has-rule", "k8s.has-subject")) {
            cover(new EntryKey(partition, Kind.RELATIONSHIP, t), EntryResult.COMPLETE_ELIGIBLE);
        }
    }

    void cover(EntryKey entry, EntryResult result) {
        cover(entry, result, partitionOf(entry) + entry.type());
    }

    void cover(EntryKey entry, EntryResult result, String scope) {
        coverage.put(entry, new CoverageEntryState(entry, true, true, result, null, null, null, null, null,
                new Freshness(FreshnessState.FRESH, null, null, null, Duration.ofHours(1)), List.of(), new EvidenceScope(RUN, scope)));
    }

    private static String partitionOf(EntryKey e) {
        return e.partition() + "/";
    }

    private static Map<String, String> facts(String... pairs) {
        Map<String, String> out = new TreeMap<>();
        for (int i = 0; i < pairs.length; i += 2) {
            if (pairs[i + 1] != null && !pairs[i + 1].equals("[]")) {
                out.put(pairs[i], pairs[i + 1]);
            }
        }
        return out;
    }

    private static String json(Collection<String> values) {
        return "[" + String.join(",", new TreeSet<>(values).stream().map(v -> '"' + v + '"').toList()) + "]";
    }

    private void object(String type, String id, String namespace, Map<String, String> facts) {
        put(new ObjectState(SOURCE, type, id, partition(namespace), Applicability.CONTEMPORARY, List.of(), "PRESENT",
                new FactVersion(1, RUN, new UUID(1, id.hashCode()), Instant.EPOCH, facts),
                new LatestObservation(RUN, new UUID(1, id.hashCode()), Instant.EPOCH, Instant.EPOCH, List.of()), RUN, Instant.EPOCH, null, null,
                IdentityConfidence.CONFIRMED));
    }

    private void put(ObjectState o) {
        objects.put(o.type() + " " + o.nativeId(), o);
    }

    private void link(String type, String from, String to, String namespace) {
        relationships.put(type + " " + to, new RelationshipState(SOURCE, type, new EndpointState("parent", from, true, null, null, RUN),
                new EndpointState("part", to, true, null, null, RUN), partition(namespace), Applicability.CONTEMPORARY, List.of(), "PRESENT",
                new LatestObservation(RUN, new UUID(2, to.hashCode()), Instant.EPOCH, Instant.EPOCH, List.of()), RUN, Instant.EPOCH, null, null,
                null, IdentityConfidence.CONFIRMED));
    }

    private static String partition(String namespace) {
        return namespace == null ? "cluster" : "namespace:" + namespace;
    }

    /** Gives an object, or a relationship by its type and the id of its part, another state. */
    void state(String key, Applicability a) {
        List<Finding> why = a == Applicability.CONTEMPORARY ? List.of() : List.of(Finding.of(Reason.EVIDENCE_STALE));
        objects.computeIfPresent(key, (k, o) -> new ObjectState(o.source(), o.type(), o.nativeId(), o.partition(), a, why, o.presence(),
                o.applicableVersion(), o.latestObservation(), o.firstRunId(), o.firstObservedAtClaim(), null, null, o.identityConfidence()));
        relationships.computeIfPresent(key, (k, r) -> new RelationshipState(r.source(), r.type(), r.from(), r.to(), r.partition(), a, why,
                r.presence(), r.latestObservation(), r.firstRunId(), r.firstObservedAtClaim(), null, null, null, r.identityConfidence()));
    }

    void change(String key, UnaryOperator<Map<String, String>> facts) {
        ObjectState o = objects.get(key);
        put(new ObjectState(o.source(), o.type(), o.nativeId(), o.partition(), o.applicability(), o.findings(), o.presence(),
                new FactVersion(1, RUN, RUN, Instant.EPOCH, facts.apply(new TreeMap<>(o.applicableVersion().facts()))), o.latestObservation(),
                o.firstRunId(), o.firstObservedAtClaim(), null, null, o.identityConfidence()));
    }

    static SourceState source(IdentityConfidence identity) {
        return new SourceState(SOURCE, true, null, "kubernetes", List.of(), null, null, null, null, null, null, null, List.of(), 0, false, null,
                List.of(), identity, List.of(), null, null, List.of(), "e1");
    }

    KubernetesFacts facts() {
        return new KubernetesFacts(source(IdentityConfidence.CONFIRMED), objects.values(), relationships.values(), coverage.values());
    }

    AccessResult ask(String user, Optional<Set<String>> groups, KubernetesRequest q) {
        return ask(facts(), user, groups, q);
    }

    static AccessResult ask(KubernetesFacts facts, String user, Optional<Set<String>> groups, KubernetesRequest q) {
        return new KubernetesRbacEvaluator().evaluate(q.askedFor(SOURCE, user), facts,
                KubernetesRbacEvaluator.provenance(CONTEXT, SOURCE, groups));
    }
}
