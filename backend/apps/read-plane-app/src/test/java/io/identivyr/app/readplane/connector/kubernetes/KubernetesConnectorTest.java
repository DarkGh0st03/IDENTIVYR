package io.identivyr.app.readplane.connector.kubernetes;

import static io.identivyr.app.readplane.connector.kubernetes.FakeCluster.RBAC;
import static io.identivyr.app.readplane.connector.kubernetes.FakeCluster.binding;
import static io.identivyr.app.readplane.connector.kubernetes.FakeCluster.role;
import static io.identivyr.app.readplane.connector.kubernetes.FakeCluster.rule;
import static io.identivyr.app.readplane.connector.kubernetes.FakeCluster.serviceAccount;
import static io.identivyr.app.readplane.connector.kubernetes.FakeCluster.subject;
import static io.identivyr.app.readplane.connector.kubernetes.KubernetesConnector.BINDING_SUBJECT;
import static io.identivyr.app.readplane.connector.kubernetes.KubernetesConnector.BINDS_ROLE;
import static io.identivyr.app.readplane.connector.kubernetes.KubernetesConnector.CLUSTER_ROLE;
import static io.identivyr.app.readplane.connector.kubernetes.KubernetesConnector.CLUSTER_ROLE_BINDING;
import static io.identivyr.app.readplane.connector.kubernetes.KubernetesConnector.HAS_RULE;
import static io.identivyr.app.readplane.connector.kubernetes.KubernetesConnector.HAS_SUBJECT;
import static io.identivyr.app.readplane.connector.kubernetes.KubernetesConnector.IN_NAMESPACE;
import static io.identivyr.app.readplane.connector.kubernetes.KubernetesConnector.NAMESPACE;
import static io.identivyr.app.readplane.connector.kubernetes.KubernetesConnector.POLICY_RULE;
import static io.identivyr.app.readplane.connector.kubernetes.KubernetesConnector.ROLE;
import static io.identivyr.app.readplane.connector.kubernetes.KubernetesConnector.ROLE_BINDING;
import static io.identivyr.app.readplane.connector.kubernetes.KubernetesConnector.SERVICE_ACCOUNT;
import static io.identivyr.app.readplane.connector.kubernetes.KubernetesConnector.SUBJECT_SERVICE_ACCOUNT;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.identivyr.connector.spi.Capability;
import io.identivyr.connector.spi.ConnectorConfiguration;
import io.identivyr.connector.spi.ConnectorConformance;
import io.identivyr.connector.spi.ConnectorException;
import io.identivyr.connector.spi.Delivery;
import io.identivyr.connector.spi.DiscoveryRequest;
import io.identivyr.connector.spi.DiscoveryResult;
import io.identivyr.connector.spi.DiscoveryRunner;
import io.identivyr.connector.spi.HealthStatus;
import io.identivyr.connector.spi.ObservationSink;
import io.identivyr.observation.ConnectorInstanceId;
import io.identivyr.observation.ConsistencyClass;
import io.identivyr.observation.Coverage;
import io.identivyr.observation.CoverageStatus;
import io.identivyr.observation.ErrorClass;
import io.identivyr.observation.ObjectObservation;
import io.identivyr.observation.ObservationBatch;
import io.identivyr.observation.ObservedType;
import io.identivyr.observation.Partition;
import io.identivyr.observation.Problem;
import io.identivyr.observation.RelationshipObservation;
import io.identivyr.observation.RunCompletion;
import io.identivyr.observation.RunId;
import io.identivyr.observation.RunOutcome;
import io.identivyr.observation.RunStart;
import io.identivyr.observation.SourceSystemKey;
import io.identivyr.observation.Uncertainty;
import java.net.ConnectException;
import java.net.http.HttpTimeoutException;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.stream.Collectors;
import java.util.stream.IntStream;
import javax.net.ssl.SSLHandshakeException;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/**
 * The Kubernetes connector against an in-memory API server: mapping, pagination, consistency,
 * failure classification, boundary and secret handling (M1.2). The same connector runs against a
 * real Kind cluster in the lab (infra/kubernetes-lab). Requirement and test identifiers:
 * docs/08-engineering/m1.2-traceability.md
 */
class KubernetesConnectorTest {

    static final ConnectorInstanceId INSTANCE = new ConnectorInstanceId("k8s-lab-1");
    static final SourceSystemKey SOURCE = new SourceSystemKey("k8s-lab");
    static final String KUBE_SYSTEM = "0f6a1c2e-0000-4000-8000-00000000c1a5";
    static final Partition A = Partition.namespace("team-a");
    static final Partition B = Partition.namespace("team-b");

    FakeCluster cluster;

    @BeforeEach
    void fixture() {
        cluster = new FakeCluster(KUBE_SYSTEM);
        cluster.addNamespace("team-a", "ns-a");
        cluster.addNamespace("team-b", "ns-b");
        cluster.addNamespace("outside", "ns-out");
        String a = "/api/v1/namespaces/team-a";
        cluster.add(a + "/serviceaccounts", serviceAccount("team-a", "builder", "sa-a1", List.of("builder-dockercfg"),
                List.of("registry-pull"), false));
        cluster.add(a + "/serviceaccounts", serviceAccount("team-a", "default", "sa-a0", List.of(), List.of(), null));
        cluster.add("/api/v1/namespaces/team-b/serviceaccounts",
                serviceAccount("team-b", "deployer", "sa-b1", List.of(), List.of(), null));
        cluster.add("/api/v1/namespaces/outside/serviceaccounts",
                serviceAccount("outside", "robot", "sa-out", List.of(), List.of(), null));
        Map<String, Object> read = rule(List.of(""), List.of("pods/log", "configmaps"), List.of("list", "get"), null, null);
        cluster.add(RBAC + "/namespaces/team-a/roles", role("team-a", "reader", "ro-a1", List.of(read,
                rule(List.of(""), List.of("configmaps"), List.of("get"), List.of("app-config"), null), read)));
        cluster.add(RBAC + "/namespaces/team-a/rolebindings", binding("team-a", "reader-binding", "rb-a1", "Role", "reader",
                List.of(subject("ServiceAccount", "builder", null), subject("User", "alice@example.test", null),
                        subject("Group", "devs", null))));
        cluster.add(RBAC + "/namespaces/team-a/rolebindings", binding("team-a", "dangling", "rb-a2", "Role", "missing-role",
                List.of(subject("ServiceAccount", "default", "team-a"))));
        cluster.add(RBAC + "/namespaces/team-a/rolebindings", binding("team-a", "view-binding", "rb-a3", "ClusterRole", "view",
                List.of(subject("ServiceAccount", "deployer", "team-b"))));
        cluster.add(RBAC + "/namespaces/outside/roles", role("outside", "hidden", "ro-out",
                List.of(rule(List.of("*"), List.of("*"), List.of("*"), null, null))));
        Map<String, Object> view = role(null, "view", "cr-1",
                List.of(rule(List.of(""), List.of("pods"), List.of("get", "list", "watch"), null, null)));
        view.put("aggregationRule", Map.of("clusterRoleSelectors",
                List.of(Map.of("matchLabels", Map.of("rbac.authorization.k8s.io/aggregate-to-view", "true")))));
        @SuppressWarnings("unchecked")
        Map<String, Object> viewMeta = (Map<String, Object>) view.get("metadata");
        viewMeta.put("labels", Map.of("rbac.authorization.k8s.io/aggregate-to-edit", "true", "team", "platform"));
        cluster.add(RBAC + "/clusterroles", view);
        cluster.add(RBAC + "/clusterroles", role(null, "metrics", "cr-2",
                List.of(rule(null, null, List.of("get"), null, List.of("/metrics")))));
        cluster.add(RBAC + "/clusterrolebindings", binding(null, "metrics-binding", "crb-1", "ClusterRole", "metrics",
                List.of(subject("ServiceAccount", "builder", "team-a"), subject("ServiceAccount", "robot", "outside"),
                        subject("Group", "system:authenticated", null))));
    }

    ConnectorConfiguration config(Map<String, String> extra) {
        Map<String, String> settings = new HashMap<>(Map.of("namespaces", "team-a,team-b", "page-size", "2"));
        settings.putAll(extra);
        return new ConnectorConfiguration(INSTANCE, SOURCE, settings);
    }

    KubernetesConnector connector(Map<String, String> extra, Clock clock) throws ConnectorException {
        return new KubernetesConnector(config(extra), clock, () -> cluster, Duration.ZERO);
    }

    KubernetesConnector connector() throws ConnectorException {
        return connector(Map.of(), Clock.systemUTC());
    }

    record Recorded(DiscoveryResult result, List<ObjectObservation> objects, List<RelationshipObservation> relationships) {

        Coverage coverage(Partition p, ObservedType t) {
            return result.coverage().stream().filter(c -> c.partition().equals(p) && c.type().equals(t)).findFirst().orElseThrow();
        }

        List<ObjectObservation> objects(Partition p, ObservedType t) {
            return objects.stream().filter(o -> o.partition().equals(p) && o.object().type().equals(t)).toList();
        }

        List<RelationshipObservation> relationships(Partition p, ObservedType t) {
            return relationships.stream().filter(r -> r.partition().equals(p) && r.type().equals(t)).toList();
        }

        ObjectObservation object(String nativeId) {
            return objects.stream().filter(o -> o.object().nativeId().value().equals(nativeId)).findFirst().orElseThrow();
        }

        Set<String> codes() {
            return result.problems().stream().map(Problem::code).collect(Collectors.toSet());
        }
    }

    Recorded discover(KubernetesConnector connector) throws ConnectorException {
        List<ObjectObservation> objects = new ArrayList<>();
        List<RelationshipObservation> relationships = new ArrayList<>();
        DiscoveryResult result = connector.discoverFull(new DiscoveryRequest(RunId.random(), Instant.now().plusSeconds(60)),
                new ObservationSink() {
                    @Override
                    public void object(ObjectObservation o) {
                        objects.add(o);
                    }

                    @Override
                    public void relationship(RelationshipObservation r) {
                        relationships.add(r);
                    }
                });
        return new Recorded(result, objects, relationships);
    }

    static Set<String> ids(List<? extends Object> observations) {
        return observations.stream().map(o -> o instanceof ObjectObservation ob ? ob.object().nativeId().value()
                : ((RelationshipObservation) o).from().nativeId().value() + "->" + ((RelationshipObservation) o).to().nativeId().value())
                .collect(Collectors.toSet());
    }

    // --- Contract and mapping -------------------------------------------------------------------

    @Test
    @DisplayName("SPI conformance: the Kubernetes connector passes the connector contract checks")
    void conformsToTheConnectorContract() throws Exception {
        assertThat(ConnectorConformance.check(connector(), config(Map.of()))).isEmpty();
        assertThat(connector().health().status()).isEqualTo(HealthStatus.UP);
    }

    @Test
    @DisplayName("Boundary: the cluster partition and one partition per configured namespace, canonical")
    void boundaryIsExplicit() throws Exception {
        var boundary = connector().boundary();
        assertThat(boundary.partitionNames()).containsExactly(Partition.CLUSTER, A, B);
        assertThat(boundary.covers(A, ROLE)).isTrue();
        assertThat(boundary.covers(Partition.CLUSTER, ROLE)).isFalse();
        assertThat(boundary.covers(Partition.namespace("outside"), ROLE)).isFalse();
        assertThat(new KubernetesConnector(new ConnectorConfiguration(INSTANCE, SOURCE, Map.of("namespaces", " team-b ,team-a")),
                Clock.systemUTC(), () -> cluster).boundary()).isEqualTo(boundary);
        for (String bad : List.of("", "team-a,team-a", "Team-A", "a/b", "team-a,", "x".repeat(64))) {
            assertThatThrownBy(() -> new KubernetesConnector(new ConnectorConfiguration(INSTANCE, SOURCE, Map.of("namespaces", bad)),
                    Clock.systemUTC(), () -> cluster)).isInstanceOf(ConnectorException.class);
        }
        String many = IntStream.range(0, 41).mapToObj(i -> "ns-" + i).collect(Collectors.joining(","));
        assertThatThrownBy(() -> new KubernetesConnector(new ConnectorConfiguration(INSTANCE, SOURCE, Map.of("namespaces", many)),
                Clock.systemUTC(), () -> cluster)).isInstanceOf(ConnectorException.class);
    }

    @Test
    @DisplayName("Capabilities: full discovery and pagination; point-in-time per list only; incremental unsupported")
    void declaresCapabilitiesHonestly() throws Exception {
        var caps = connector().capabilities();
        assertThat(caps.usable(Capability.FULL_DISCOVERY)).isTrue();
        assertThat(caps.usable(Capability.PAGINATION)).isTrue();
        assertThat(caps.usable(Capability.POINT_IN_TIME_READ)).isTrue();
        assertThat(caps.of(Capability.POINT_IN_TIME_READ)).isInstanceOf(io.identivyr.connector.spi.Support.Partial.class);
        assertThat(caps.usable(Capability.INCREMENTAL_DISCOVERY)).isFalse();
        assertThat(caps.usable(Capability.CHANGE_BRACKETING)).isFalse();
        assertThat(caps.usable(Capability.DELETION_DETECTION)).isFalse();
        assertThatThrownBy(() -> connector().discoverIncremental(new DiscoveryRequest(RunId.random(), Instant.now().plusSeconds(5)),
                new io.identivyr.observation.Cursor("x"), null))
                .isInstanceOfSatisfying(ConnectorException.class, e -> assertThat(e.errorClass()).isEqualTo(ErrorClass.UNSUPPORTED));
    }

    @Test
    @DisplayName("Discovery: namespaces, service accounts, roles, rules, bindings and subjects keyed by UID, faithfully")
    void discoversRbacFaithfully() throws Exception {
        Recorded r = discover(connector());
        assertThat(r.result().sourceIdentity()).contains(KUBE_SYSTEM);
        assertThat(r.result().problems()).isEmpty();
        assertThat(r.result().coverage()).allMatch(c -> c.status() == CoverageStatus.COMPLETE);

        assertThat(ids(r.objects(A, NAMESPACE))).containsExactly("ns-a");
        assertThat(ids(r.objects(A, SERVICE_ACCOUNT))).containsExactlyInAnyOrder("sa-a1", "sa-a0");
        assertThat(ids(r.objects(B, SERVICE_ACCOUNT))).containsExactly("sa-b1");
        assertThat(ids(r.objects(A, ROLE))).containsExactly("ro-a1");
        assertThat(ids(r.objects(A, ROLE_BINDING))).containsExactlyInAnyOrder("rb-a1", "rb-a2", "rb-a3");
        assertThat(ids(r.objects(Partition.CLUSTER, CLUSTER_ROLE))).containsExactlyInAnyOrder("cr-1", "cr-2");
        assertThat(ids(r.objects(Partition.CLUSTER, CLUSTER_ROLE_BINDING))).containsExactly("crb-1");

        ObjectObservation builder = r.object("sa-a1");
        assertThat(builder.facts().values()).containsEntry("name", "builder").containsEntry("namespace", "team-a")
                .containsEntry("automount", "false").containsEntry("referenced_objects", "[\"builder-dockercfg\"]")
                .containsEntry("image_pull_refs", "[\"registry-pull\"]").containsEntry("created", "2026-12-01T10:00:00Z");
        assertThat(builder.locator().value()).isEqualTo("k8s:namespaces/team-a/serviceaccounts@rv=1000#sa-a1");

        // Rules: sets, duplicates counted, wildcards and non-resource URLs kept.
        List<ObjectObservation> rules = r.objects(A, POLICY_RULE);
        assertThat(rules).hasSize(2);
        String readDigest = KubernetesConnector.ruleDigest(List.of(""), List.of("configmaps", "pods/log"), List.of("get", "list"),
                List.of(), List.of());
        ObjectObservation readRule = r.object("ro-a1:" + readDigest);
        assertThat(readRule.facts().values()).containsEntry("api_groups", "[\"\"]")
                .containsEntry("resources", "[\"configmaps\",\"pods/log\"]").containsEntry("verbs", "[\"get\",\"list\"]")
                .containsEntry("occurrences", "2").doesNotContainKeys("resource_names", "non_resource_urls");
        assertThat(rules).anySatisfy(o -> assertThat(o.facts().values()).containsEntry("resource_names", "[\"app-config\"]"));
        assertThat(r.object("ro-a1").facts().values()).containsEntry("rule_count", "3");
        assertThat(r.objects(Partition.CLUSTER, POLICY_RULE)).anySatisfy(o -> assertThat(o.facts().values())
                .containsEntry("non_resource_urls", "[\"/metrics\"]").containsEntry("verbs", "[\"get\"]"));

        // Aggregation kept; other labels, annotations and managed fields are not.
        assertThat(r.object("cr-1").facts().values()).containsEntry("aggregated", "true")
                .containsEntry("aggregation_selectors", "[\"{\\\"matchLabels\\\":{\\\"rbac.authorization.k8s.io/aggregate-to-view\\\":\\\"true\\\"}}\"]")
                .containsEntry("aggregate_to", "[\"edit=true\"]");
        assertThat(r.objects()).allSatisfy(o -> assertThat(String.join(" ", o.facts().values().values()))
                .doesNotContain("last-applied", "kubectl", "platform"));

        // Subjects are references in the binding, not inventory objects.
        assertThat(r.objects(A, BINDING_SUBJECT)).hasSize(5);
        assertThat(r.objects(Partition.CLUSTER, BINDING_SUBJECT)).hasSize(3);
        String alice = "rb-a1:" + KubernetesConnector.subjectDigest("User", "rbac.authorization.k8s.io", "", "alice@example.test");
        assertThat(r.object(alice).facts().values()).containsEntry("kind", "User").containsEntry("name", "alice@example.test")
                .containsEntry("api_group", "rbac.authorization.k8s.io").doesNotContainKey("namespace");
        assertThat(r.objects()).noneMatch(o -> o.object().type().value().matches("k8s\\.(user|group)"));
        assertThat(r.object("rb-a1").facts().values()).containsEntry("role_ref_kind", "Role").containsEntry("role_ref_name", "reader")
                .containsEntry("subject_count", "3");

        // Relationships.
        assertThat(ids(r.relationships(A, IN_NAMESPACE))).containsExactlyInAnyOrder("sa-a1->ns-a", "sa-a0->ns-a", "ro-a1->ns-a",
                "rb-a1->ns-a", "rb-a2->ns-a", "rb-a3->ns-a");
        assertThat(ids(r.relationships(B, IN_NAMESPACE))).containsExactly("sa-b1->ns-b");
        assertThat(r.relationships(A, HAS_RULE)).hasSize(2);
        assertThat(r.relationships(A, HAS_SUBJECT)).hasSize(5);
        assertThat(ids(r.relationships(A, BINDS_ROLE))).containsExactlyInAnyOrder("rb-a1->ro-a1", "rb-a3->cr-1");
        assertThat(ids(r.relationships(Partition.CLUSTER, BINDS_ROLE))).containsExactly("crb-1->cr-2");
        assertThat(r.relationships(A, SUBJECT_SERVICE_ACCOUNT)).extracting(x -> x.to().nativeId().value())
                .containsExactlyInAnyOrder("sa-a1", "sa-a0", "sa-b1");
        // A subject naming a service account outside the boundary stays a reference.
        assertThat(r.relationships(Partition.CLUSTER, SUBJECT_SERVICE_ACCOUNT)).extracting(x -> x.to().nativeId().value())
                .containsExactly("sa-a1");
        assertThat(r.objects()).noneMatch(o -> o.object().nativeId().value().contains("out"));
    }

    @Test
    @DisplayName("Consistency per entry: one list is point-in-time; joins of two reads are fuzzy and say so")
    void consistencyIsPerEntry() throws Exception {
        Recorded r = discover(connector());
        for (ObservedType t : List.of(NAMESPACE, SERVICE_ACCOUNT, ROLE, ROLE_BINDING, POLICY_RULE, BINDING_SUBJECT, HAS_RULE, HAS_SUBJECT)) {
            assertThat(r.coverage(A, t).consistency()).as(t.value()).isEqualTo(ConsistencyClass.POINT_IN_TIME);
        }
        for (ObservedType t : List.of(IN_NAMESPACE, BINDS_ROLE, SUBJECT_SERVICE_ACCOUNT)) {
            assertThat(r.coverage(A, t).consistency()).as(t.value()).isEqualTo(ConsistencyClass.FUZZY);
            assertThat(r.relationships(A, t)).allMatch(x -> x.uncertainties().contains(Uncertainty.CONCURRENT_CHANGE_POSSIBLE));
        }
        assertThat(r.objects()).allMatch(o -> o.uncertainties().isEmpty());
        assertThat(r.relationships(A, HAS_RULE)).allMatch(x -> x.uncertainties().isEmpty());
    }

    @Test
    @DisplayName("Read-only and bounded: only GET of the configured namespaces and RBAC lists; never secrets or other namespaces")
    void readsOnlyWithinTheBoundary() throws Exception {
        discover(connector());
        assertThat(cluster.requests).allSatisfy(p -> {
            assertThat(p).doesNotContain("secrets", "outside", "pods", "configmaps");
            assertThat(p).matches("/api/v1/namespaces/(kube-system|team-a|team-b)(/serviceaccounts\\?.*)?"
                    + "|/apis/rbac\\.authorization\\.k8s\\.io/v1/(namespaces/team-[ab]/)?(roles|rolebindings|clusterroles|clusterrolebindings)\\?.*");
        });
        assertThat(cluster.requests).doesNotContain("/api/v1/namespaces?limit=2");
        assertThat(cluster.requests.stream().filter(p -> p.startsWith("/api/v1/namespaces/kube-system"))).hasSize(2);
    }

    // --- Pagination and consistency failures ------------------------------------------------------

    @Test
    @DisplayName("Pagination: limit and continue over several pages give the same result as one page")
    void paginates() throws Exception {
        Recorded paged = discover(connector(Map.of("page-size", "1"), Clock.systemUTC()));
        assertThat(cluster.requests).anyMatch(p -> p.contains("continue=c1"));
        cluster.requests.clear();
        Recorded whole = discover(connector(Map.of("page-size", "500"), Clock.systemUTC()));
        assertThat(cluster.requests).noneMatch(p -> p.contains("continue="));
        assertThat(ids(paged.objects())).isEqualTo(ids(whole.objects()));
        assertThat(paged.result().coverage()).isEqualTo(whole.result().coverage());
    }

    @Test
    @DisplayName("410 Gone: an expired continue token restarts the list, never continues inconsistently")
    void expiredContinueRestartsTheList() throws Exception {
        cluster.expireContinues.set(1);
        Recorded r = discover(connector(Map.of("page-size", "1"), Clock.systemUTC()));
        assertThat(r.result().coverage()).allMatch(c -> c.status() == CoverageStatus.COMPLETE);
        assertThat(r.codes()).contains("kubernetes.list-restarted");
        assertThat(ids(r.objects(A, SERVICE_ACCOUNT))).containsExactlyInAnyOrder("sa-a1", "sa-a0");
    }

    @Test
    @DisplayName("410 Gone repeatedly: the list fails after bounded restarts; its entries are failed, not empty")
    void repeatedlyExpiredListFails() throws Exception {
        cluster.expireContinues.set(1000);
        Recorded r = discover(connector(Map.of("page-size", "1"), Clock.systemUTC()));
        assertThat(r.coverage(A, SERVICE_ACCOUNT).status()).isEqualTo(CoverageStatus.FAILED);
        assertThat(r.coverage(A, SERVICE_ACCOUNT).consistency()).isEqualTo(ConsistencyClass.FUZZY);
        assertThat(r.objects(A, SERVICE_ACCOUNT)).isEmpty();
        assertThat(r.codes()).contains("kubernetes.list-expired");
        // team-b has one item per list: a single page, never continued, so complete.
        assertThat(r.coverage(B, SERVICE_ACCOUNT).status()).isEqualTo(CoverageStatus.COMPLETE);
    }

    @Test
    @DisplayName("Pages at different resource versions: the list's entries are fuzzy, with concurrent change marked")
    void inconsistentPagesAreFuzzy() throws Exception {
        cluster.inconsistentPages = true;
        Recorded r = discover(connector(Map.of("page-size", "1"), Clock.systemUTC()));
        assertThat(r.coverage(A, SERVICE_ACCOUNT).consistency()).isEqualTo(ConsistencyClass.FUZZY);
        assertThat(r.objects(A, SERVICE_ACCOUNT)).allMatch(o -> o.uncertainties().contains(Uncertainty.CONCURRENT_CHANGE_POSSIBLE));
        assertThat(r.coverage(B, SERVICE_ACCOUNT).consistency()).isEqualTo(ConsistencyClass.POINT_IN_TIME);
        assertThat(r.codes()).contains("kubernetes.inconsistent-pages");
        assertThat(ConnectorConformance.check(connector(Map.of("page-size", "1"), Clock.systemUTC()), config(Map.of()))).isEmpty();
    }

    // --- Failure classification ---------------------------------------------------------------------

    @Test
    @DisplayName("403 on a list: a target-side denial (AUTHORIZATION); its entries fail and dependent joins are partial")
    void forbiddenListIsClassified() throws Exception {
        cluster.status.put(RBAC + "/namespaces/team-a/roles", 403);
        Recorded r = discover(connector());
        assertThat(r.result().problems()).contains(Problem.general(ErrorClass.AUTHORIZATION, "kubernetes.forbidden"));
        for (ObservedType t : List.of(ROLE, POLICY_RULE, HAS_RULE)) {
            assertThat(r.coverage(A, t).status()).isEqualTo(CoverageStatus.FAILED);
        }
        assertThat(r.coverage(A, BINDS_ROLE).status()).isEqualTo(CoverageStatus.PARTIAL);
        assertThat(r.coverage(A, IN_NAMESPACE).status()).isEqualTo(CoverageStatus.PARTIAL);
        assertThat(r.coverage(A, SERVICE_ACCOUNT).status()).isEqualTo(CoverageStatus.COMPLETE);
        assertThat(ids(r.relationships(A, BINDS_ROLE))).containsExactly("rb-a3->cr-1");
    }

    @Test
    @DisplayName("Missing namespace: its partition fails (CONFIGURATION), never reported as complete and empty")
    void missingNamespaceFailsItsPartition() throws Exception {
        cluster.objects.remove("/api/v1/namespaces/team-b");
        Recorded r = discover(connector());
        assertThat(r.result().coverage().stream().filter(c -> c.partition().equals(B)))
                .hasSize(KubernetesConnector.NAMESPACE_TYPES.size()).allMatch(c -> c.status() == CoverageStatus.FAILED);
        assertThat(r.result().problems()).contains(Problem.general(ErrorClass.CONFIGURATION, "kubernetes.namespace-not-found"));
        assertThat(cluster.requests).noneMatch(p -> p.startsWith("/api/v1/namespaces/team-b/"));
        // A service account subject in the failed namespace cannot be resolved: partial, not complete.
        assertThat(r.coverage(A, SUBJECT_SERVICE_ACCOUNT).status()).isEqualTo(CoverageStatus.PARTIAL);
    }

    @Test
    @DisplayName("401 and TLS failures stop discovery; network failures and time-outs are not reported as denials")
    void failuresAreDistinguished() throws Exception {
        cluster.status.put("/api/v1/namespaces/kube-system", 401);
        assertThatThrownBy(() -> discover(connector())).isInstanceOfSatisfying(ConnectorException.class,
                e -> assertThat(e.errorClass()).isEqualTo(ErrorClass.AUTHENTICATION));
        cluster.status.clear();
        cluster.failures.put("/api/v1/namespaces/kube-system", new SSLHandshakeException("bad certificate"));
        assertThatThrownBy(() -> discover(connector())).isInstanceOfSatisfying(ConnectorException.class,
                e -> assertThat(e.code()).isEqualTo("kubernetes.tls"));
        cluster.failures.put("/api/v1/namespaces/kube-system", new ConnectException("refused"));
        assertThatThrownBy(() -> discover(connector())).isInstanceOfSatisfying(ConnectorException.class,
                e -> assertThat(e.errorClass()).isEqualTo(ErrorClass.UNAVAILABLE));
        assertThat(connector().health().status()).isEqualTo(HealthStatus.DOWN);
        cluster.failures.clear();
        cluster.failures.put(RBAC + "/clusterroles", new HttpTimeoutException("slow"));
        Recorded r = discover(connector());
        assertThat(r.result().problems()).contains(Problem.general(ErrorClass.TIMEOUT, "kubernetes.timeout"));
        assertThat(r.coverage(Partition.CLUSTER, CLUSTER_ROLE).status()).isEqualTo(CoverageStatus.FAILED);
        assertThat(cluster.requests.stream().filter(p -> p.startsWith(RBAC + "/clusterroles?"))).hasSize(KubernetesApi.REQUEST_ATTEMPTS);
        cluster.failures.clear();
        cluster.status.put(RBAC + "/clusterrolebindings", 503);
        r = discover(connector());
        assertThat(r.result().problems()).contains(Problem.general(ErrorClass.UNAVAILABLE, "kubernetes.server-error"));
        assertThat(r.result().problems()).noneMatch(p -> p.errorClass() == ErrorClass.AUTHORIZATION);
        cluster.status.put("/api/v1/namespaces/kube-system", 403);
        assertThat(connector().health().status()).isEqualTo(HealthStatus.DEGRADED);
    }

    @Test
    @DisplayName("Cluster identity: a pinned UID that differs refuses to discover; a change during discovery stops the run")
    void clusterIdentityIsChecked() throws Exception {
        assertThatThrownBy(() -> discover(connector(Map.of("cluster-uid", "another-cluster"), Clock.systemUTC())))
                .isInstanceOfSatisfying(ConnectorException.class, e -> assertThat(e.code()).isEqualTo("kubernetes.cluster-mismatch"));
        assertThat(discover(connector(Map.of("cluster-uid", KUBE_SYSTEM), Clock.systemUTC())).result().sourceIdentity())
                .contains(KUBE_SYSTEM);
        cluster.kubeSystemReads = 0;
        cluster.kubeSystemAfter = "another-cluster";
        assertThatThrownBy(() -> discover(connector()))
                .isInstanceOfSatisfying(ConnectorException.class, e -> assertThat(e.code()).isEqualTo("kubernetes.cluster-changed"));
    }

    @Test
    @DisplayName("Deadline: reads past the deadline fail the run (TIMEOUT); emission cut short leaves its entries partial")
    void deadlineIsRespected() throws Exception {
        Instant start = Instant.parse("2026-12-08T10:00:00Z");
        Instant[] now = {start};
        Clock clock = new Clock() {
            @Override
            public java.time.ZoneId getZone() {
                return ZoneOffset.UTC;
            }

            @Override
            public Clock withZone(java.time.ZoneId zone) {
                return this;
            }

            @Override
            public Instant instant() {
                return now[0];
            }
        };
        KubernetesConnector c = connector(Map.of(), clock);
        // Already past: nothing is read, and the cluster identity cannot be checked, so the run fails.
        assertThatThrownBy(() -> c.discoverFull(new DiscoveryRequest(RunId.random(), start), sink(() -> { })))
                .isInstanceOfSatisfying(ConnectorException.class, e -> assertThat(e.errorClass()).isEqualTo(ErrorClass.TIMEOUT));
        // Reached during emission: the rest is not sent and the entries not fully sent are partial.
        List<ObjectObservation> sent = new ArrayList<>();
        DiscoveryResult result = c.discoverFull(new DiscoveryRequest(RunId.random(), start.plusSeconds(60)),
                sink(() -> now[0] = start.plusSeconds(61), sent));
        assertThat(sent).hasSize(1);
        assertThat(result.problems()).contains(Problem.general(ErrorClass.TIMEOUT, "discovery.deadline-reached"));
        assertThat(result.coverage()).anyMatch(cov -> cov.status() == CoverageStatus.PARTIAL);
        assertThat(result.coverage()).noneMatch(cov -> cov.status() == CoverageStatus.COMPLETE && cov.observed() > 0
                && !(cov.observed() == 1 && sent.getFirst().partition().equals(cov.partition())
                        && sent.getFirst().object().type().equals(cov.type())));
    }

    static ObservationSink sink(Runnable afterFirst) {
        return sink(afterFirst, new ArrayList<>());
    }

    static ObservationSink sink(Runnable afterFirst, List<ObjectObservation> sent) {
        return new ObservationSink() {
            @Override
            public void object(ObjectObservation o) {
                sent.add(o);
                afterFirst.run();
            }

            @Override
            public void relationship(RelationshipObservation r) {
                afterFirst.run();
            }
        };
    }

    // --- Invalid data, recreation, secrets ------------------------------------------------------------

    @Test
    @DisplayName("Invalid items are rejected whole and counted; duplicated UIDs are all rejected; the entry is partial")
    void invalidItemsAreRejected() throws Exception {
        Map<String, Object> noUid = serviceAccount("team-a", "broken", "x", List.of(), List.of(), null);
        ((Map<String, Object>) noUid.get("metadata")).remove("uid");
        cluster.add("/api/v1/namespaces/team-a/serviceaccounts", noUid);
        cluster.add("/api/v1/namespaces/team-a/serviceaccounts", serviceAccount("team-b", "misplaced", "sa-x", List.of(), List.of(), null));
        cluster.add("/api/v1/namespaces/team-b/serviceaccounts", serviceAccount("team-b", "twin", "sa-b1", List.of(), List.of(), null));
        cluster.add(RBAC + "/namespaces/team-a/roles", role("team-a", "no-verbs", "ro-bad",
                List.of(rule(List.of(""), List.of("pods"), List.of(), null, null))));
        Map<String, Object> badRef = binding("team-a", "bad-ref", "rb-bad", "Role", "reader", List.of());
        badRef.put("roleRef", Map.of("apiGroup", "example.com", "kind", "Role", "name", "reader"));
        cluster.add(RBAC + "/namespaces/team-a/rolebindings", badRef);
        Recorded r = discover(connector());
        assertThat(r.coverage(A, SERVICE_ACCOUNT)).extracting(Coverage::status, Coverage::observed, Coverage::rejected)
                .containsExactly(CoverageStatus.PARTIAL, 2L, 2L);
        assertThat(r.coverage(B, SERVICE_ACCOUNT)).extracting(Coverage::status, Coverage::observed, Coverage::rejected)
                .containsExactly(CoverageStatus.PARTIAL, 0L, 2L);
        assertThat(r.coverage(A, ROLE).rejected()).isEqualTo(1);
        assertThat(r.coverage(A, POLICY_RULE).status()).isEqualTo(CoverageStatus.PARTIAL);
        assertThat(r.coverage(A, ROLE_BINDING).rejected()).isEqualTo(1);
        assertThat(r.coverage(A, IN_NAMESPACE).status()).isEqualTo(CoverageStatus.PARTIAL);
        assertThat(r.codes()).contains("kubernetes.invalid-item", "kubernetes.duplicate-uid", "kubernetes.invalid-rule",
                "kubernetes.invalid-role-ref");
        assertThat(r.result().problems()).filteredOn(p -> p.code().equals("kubernetes.duplicate-uid"))
                .allSatisfy(p -> assertThat(p.locator().orElseThrow().value()).endsWith("#sa-b1"));
    }

    @Test
    @DisplayName("Same-name recreation: a deleted and recreated object is a different object (another UID)")
    void recreationIsANewObject() throws Exception {
        Recorded before = discover(connector());
        cluster.lists.get("/api/v1/namespaces/team-a/serviceaccounts").removeIf(o -> ((Map<?, ?>) o.get("metadata")).get("uid").equals("sa-a1"));
        cluster.add("/api/v1/namespaces/team-a/serviceaccounts", serviceAccount("team-a", "builder", "sa-a1-new", List.of(), List.of(), null));
        Recorded after = discover(connector());
        assertThat(ids(before.objects(A, SERVICE_ACCOUNT))).contains("sa-a1").doesNotContain("sa-a1-new");
        assertThat(ids(after.objects(A, SERVICE_ACCOUNT))).contains("sa-a1-new").doesNotContain("sa-a1");
        assertThat(after.relationships(A, SUBJECT_SERVICE_ACCOUNT)).extracting(x -> x.to().nativeId().value()).contains("sa-a1-new");
        // Rules and subjects are keyed by the owner's UID, so they follow the owner's identity too.
        assertThat(before.objects(A, POLICY_RULE)).allMatch(o -> o.object().nativeId().value().startsWith("ro-a1:"));
    }

    @Test
    @DisplayName("Secret material: no secret-named attribute; a value that looks like a secret rejects its item")
    void secretMaterialIsNeverObserved() throws Exception {
        assertThat(connector().attributes().values().stream().flatMap(Set::stream))
                .noneMatch(io.identivyr.observation.SecretValuePolicy::isSecretName);
        cluster.add(RBAC + "/namespaces/team-b/roles", role("team-b", "leaky", "ro-leak",
                List.of(rule(List.of(""), List.of("configmaps"), List.of("get"), List.of("-----BEGIN PRIVATE KEY-----"), null))));
        Recorded r = discover(connector());
        assertThat(r.objects()).noneMatch(o -> o.object().nativeId().value().startsWith("ro-leak"));
        assertThat(r.codes()).contains("kubernetes.invalid-value");
        assertThat(r.coverage(B, ROLE).status()).isEqualTo(CoverageStatus.PARTIAL);
    }

    @Test
    @DisplayName("Long lists: split over name, name_2, ...; beyond the limit the item is rejected, never truncated")
    void longListsAreChunked() throws Exception {
        List<String> names = IntStream.range(0, 150).mapToObj(i -> "config-" + i).toList();
        List<String> tooMany = IntStream.range(0, 600).mapToObj(i -> "config-" + i).toList();
        cluster.add(RBAC + "/namespaces/team-b/roles", role("team-b", "long", "ro-long",
                List.of(rule(List.of(""), List.of("configmaps"), List.of("get"), names, null))));
        cluster.add(RBAC + "/namespaces/team-b/roles", role("team-b", "too-long", "ro-too-long",
                List.of(rule(List.of(""), List.of("configmaps"), List.of("get"), tooMany, null))));
        Recorded r = discover(connector());
        ObjectObservation rule = r.objects(B, POLICY_RULE).getFirst();
        Map<String, String> f = rule.facts().values();
        assertThat(f).containsKeys("resource_names", "resource_names_2");
        String joined = f.get("resource_names") + f.get("resource_names_2") + f.getOrDefault("resource_names_3", "");
        assertThat(joined).isEqualTo(KubernetesConnector.json(new java.util.TreeSet<>(names)));
        assertThat(r.codes()).contains("kubernetes.value-too-long");
        assertThat(r.objects()).noneMatch(o -> o.object().nativeId().value().startsWith("ro-too-long"));
    }

    // --- Through the runner -------------------------------------------------------------------------

    @Test
    @DisplayName("Through the runner: the run requests the declared boundary and claims only usable capabilities")
    void runsThroughTheDiscoveryRunner() throws Exception {
        List<RunStart> starts = new ArrayList<>();
        List<ObservationBatch> batches = new ArrayList<>();
        List<RunCompletion> completions = new ArrayList<>();
        Delivery delivery = new Delivery() {
            @Override
            public void start(RunStart start) {
                starts.add(start);
            }

            @Override
            public void batch(ObservationBatch batch) {
                batches.add(batch);
            }

            @Override
            public void complete(RunCompletion completion) {
                completions.add(completion);
            }
        };
        KubernetesConnector c = connector();
        RunCompletion completion = new DiscoveryRunner(Clock.systemUTC(), 7, Duration.ofMinutes(1)).runFull(c, INSTANCE, SOURCE, delivery);
        assertThat(starts.getFirst().boundary()).isEqualTo(c.boundary());
        assertThat(starts.getFirst().capabilities()).containsExactlyInAnyOrder("FULL_DISCOVERY", "PAGINATION", "POINT_IN_TIME_READ");
        assertThat(completion.outcome()).isEqualTo(RunOutcome.COMPLETE);
        assertThat(completion.sourceIdentity()).contains(KUBE_SYSTEM);
        // The run as a whole joins reads, so it is fuzzy; its single-list entries keep their own class.
        assertThat(completion.consistency()).isEqualTo(ConsistencyClass.FUZZY);
        Map<ConsistencyClass, Long> classes = new LinkedHashMap<>();
        completion.coverage().forEach(cov -> classes.merge(cov.consistency(), 1L, Long::sum));
        assertThat(classes).containsKeys(ConsistencyClass.POINT_IN_TIME, ConsistencyClass.FUZZY);
        assertThat(batches).allMatch(b -> b.objects().size() + b.relationships().size() <= 7);
    }
}
