package io.identivyr.app.readplane.connector.kubernetes;

import static io.identivyr.app.readplane.connector.kubernetes.FakeCluster.RBAC;
import static io.identivyr.app.readplane.connector.kubernetes.FakeCluster.binding;
import static io.identivyr.app.readplane.connector.kubernetes.FakeCluster.role;
import static io.identivyr.app.readplane.connector.kubernetes.FakeCluster.rule;
import static io.identivyr.app.readplane.connector.kubernetes.FakeCluster.serviceAccount;
import static io.identivyr.app.readplane.connector.kubernetes.FakeCluster.subject;

import io.identivyr.connector.spi.ConnectorConfiguration;
import io.identivyr.connector.spi.ConnectorException;
import io.identivyr.connector.spi.DiscoveryRequest;
import io.identivyr.connector.spi.DiscoveryResult;
import io.identivyr.connector.spi.ObservationSink;
import io.identivyr.observation.ConnectorInstanceId;
import io.identivyr.observation.Coverage;
import io.identivyr.observation.ObjectObservation;
import io.identivyr.observation.ObservedType;
import io.identivyr.observation.Partition;
import io.identivyr.observation.Problem;
import io.identivyr.observation.RelationshipObservation;
import io.identivyr.observation.RunId;
import io.identivyr.observation.SourceSystemKey;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.stream.Collectors;
import org.junit.jupiter.api.BeforeEach;

/** An in-memory cluster with two configured namespaces and one outside, and a connector that reads it. */
abstract class KubernetesFixture {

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
}
