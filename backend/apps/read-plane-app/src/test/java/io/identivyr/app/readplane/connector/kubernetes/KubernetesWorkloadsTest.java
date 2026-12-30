package io.identivyr.app.readplane.connector.kubernetes;

import static io.identivyr.app.readplane.connector.kubernetes.KubernetesConnector.CITES;
import static io.identivyr.app.readplane.connector.kubernetes.KubernetesConnector.RUNS_AS;
import static io.identivyr.app.readplane.connector.kubernetes.KubernetesConnector.SERVICE_ACCOUNT;
import static io.identivyr.app.readplane.connector.kubernetes.KubernetesConnector.WORKLOAD;
import static io.identivyr.app.readplane.connector.kubernetes.KubernetesConnector.WORKLOAD_REFERENCE;
import static io.identivyr.app.readplane.connector.kubernetes.KubernetesConnector.WORKLOAD_TYPES;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.identivyr.connector.spi.ConnectorConformance;
import io.identivyr.connector.spi.ConnectorException;
import io.identivyr.connector.spi.DiscoveryRequest;
import io.identivyr.connector.spi.DiscoveryResult;
import io.identivyr.connector.spi.ObservationSink;
import io.identivyr.observation.ConsistencyClass;
import io.identivyr.observation.Coverage;
import io.identivyr.observation.CoverageBoundary;
import io.identivyr.observation.CoverageStatus;
import io.identivyr.observation.ObjectObservation;
import io.identivyr.observation.RelationshipObservation;
import io.identivyr.observation.RunId;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.Arrays;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.stream.Stream;
import java.util.stream.Collectors;
import java.util.stream.IntStream;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/** Workloads: who they run as, what they cite, and that nothing else of them is kept. */
class KubernetesWorkloadsTest extends KubernetesFixture {

    static final String CORE = "/api/v1/namespaces/team-a/";
    static final String APPS = "/apis/apps/v1/namespaces/team-a/";
    static final String BATCH = "/apis/batch/v1/namespaces/team-a/";
    static final String PLANTED = "Planted-Value-7f3a";

    /** The clock moves only when a test says so. */
    static final class Moving extends Clock {
        Instant now = Instant.now();

        @Override
        public Instant instant() {
            return now;
        }

        @Override
        public ZoneId getZone() {
            return ZoneOffset.UTC;
        }

        @Override
        public Clock withZone(ZoneId zone) {
            return this;
        }
    }

    Recorded read() throws ConnectorException {
        return discover(connector(Map.of("workloads", "true"), Clock.systemUTC()));
    }

    static Map<String, Object> map(Object... pairs) {
        Map<String, Object> m = new LinkedHashMap<>();
        for (int i = 0; i < pairs.length; i += 2) {
            m.put((String) pairs[i], pairs[i + 1]);
        }
        return m;
    }

    static Map<String, Object> podSpec(String account, Object... more) {
        Map<String, Object> spec = map("containers", List.of(Map.of("name", "app")));
        if (account != null) {
            spec.put("serviceAccountName", account);
        }
        spec.putAll(map(more));
        return spec;
    }

    static Map<String, Object> item(String name, String uid, Map<String, Object> spec) {
        return map("metadata", FakeCluster.meta("team-a", name, uid), "spec", spec);
    }

    static Map<String, Object> templated(String name, String uid, Map<String, Object> pod, Object... more) {
        Map<String, Object> spec = map("template", Map.of("spec", pod));
        spec.putAll(map(more));
        return item(name, uid, spec);
    }

    @SuppressWarnings("unchecked")
    static Map<String, Object> owned(Map<String, Object> item, String apiVersion, String kind, String uid) {
        ((Map<String, Object>) item.get("metadata")).put("ownerReferences",
                List.of(map("apiVersion", apiVersion, "kind", kind, "name", "x", "uid", uid, "controller", true)));
        return item;
    }

    static Map<String, Object> env(String secret) {
        return Map.of("name", "app", "env", List.of(Map.of("name", "V", "valueFrom",
                Map.of("secretKeyRef", Map.of("name", secret, "key", "k")))));
    }

    static Set<String> cited(Recorded r, String workload) {
        return r.objects(A, WORKLOAD_REFERENCE).stream().filter(o -> o.object().nativeId().value().startsWith(workload + ":"))
                .map(o -> o.facts().values().get("kind") + "/" + o.facts().values().get("name") + " "
                        + o.facts().values().get("ways") + (o.facts().values().containsKey("optional") ? " optional" : ""))
                .collect(Collectors.toSet());
    }

    static Map<String, String> facts(Recorded r, String uid) {
        return r.object(uid).facts().values();
    }

    void deployment(String account, Map<String, Object> container) {
        cluster.add(APPS + "deployments", templated("web", "d-1", podSpec(account, "containers", List.of(container)), "replicas", 2));
        cluster.add(APPS + "replicasets", owned(templated("web-1", "rs-1", podSpec(account, "containers", List.of(container)),
                "replicas", 2), "apps/v1", "Deployment", "d-1"));
        cluster.add(CORE + "pods", owned(item("web-1-a", "p-1", podSpec(account, "containers", List.of(container))),
                "apps/v1", "ReplicaSet", "rs-1"));
    }

    // --- Setting and boundary -----------------------------------------------------------------------

    @Test
    @DisplayName("Off unless asked: no request, no entry; any other value stops the start")
    void offUnlessAsked() throws Exception {
        deployment("builder", env("db"));
        Recorded without = discover(connector());
        assertThat(cluster.requests).noneMatch(p -> p.matches(".*/(pods|replicasets|jobs|deployments|statefulsets|daemonsets|cronjobs).*"));
        assertThat(without.result().coverage()).noneMatch(c -> WORKLOAD_TYPES.contains(c.type()));
        assertThat(connector(Map.of("workloads", "false"), Clock.systemUTC()).boundary()).isEqualTo(connector().boundary());
        for (String bad : List.of("", "yes", "TRUE", "1")) {
            assertThatThrownBy(() -> connector(Map.of("workloads", bad), Clock.systemUTC())).as(bad)
                    .isInstanceOf(ConnectorException.class);
        }
        Recorded with = read();
        assertThat(with.objects(A, WORKLOAD)).hasSize(1);
        assertThat(with.result().coverage().stream().filter(c -> !WORKLOAD_TYPES.contains(c.type())).toList())
                .isEqualTo(without.result().coverage());
    }

    @Test
    @DisplayName("SPI conformance with workloads; forty namespaces fit in the boundary")
    void conformsWithWorkloads() throws Exception {
        deployment("builder", env("db"));
        Map<String, String> on = Map.of("workloads", "true");
        assertThat(ConnectorConformance.check(connector(on, Clock.systemUTC()), config(on))).isEmpty();
        String forty = IntStream.range(0, 40).mapToObj(i -> "ns-" + i).collect(Collectors.joining(","));
        var boundary = connector(Map.of("workloads", "true", "namespaces", forty), Clock.systemUTC()).boundary();
        assertThat(boundary.entries()).hasSizeBetween(513, CoverageBoundary.MAX_ENTRIES);
    }

    // --- What is kept ---------------------------------------------------------------------------------

    @Test
    @DisplayName("Every way to cite an object is read, with its kind, its name and whether it is optional")
    void readsEveryWay() throws Exception {
        Map<String, Object> main = map("name", "app",
                "env", List.of(map("name", "A", "valueFrom", map("secretKeyRef", map("name", "s-env", "key", "k", "optional", true))),
                        map("name", "B", "valueFrom", map("configMapKeyRef", map("name", "c-env", "key", "k"))),
                        map("name", "C", "valueFrom", map("secretKeyRef", map("name", "", "key", "k"))),
                        map("name", "D", "valueFrom", map("secretKeyRef", map("name", "both", "key", "k", "optional", true)))),
                "envFrom", List.of(map("secretRef", map("name", "s-from")), map("configMapRef", map("name", "c-from")),
                        map("secretRef", map("name", "both"))));
        List<Object> volumes = List.of(
                map("name", "v1", "secret", map("secretName", "s-vol", "optional", true)),
                map("name", "v2", "configMap", map("name", "c-vol")),
                map("name", "v3", "persistentVolumeClaim", map("claimName", "claim")),
                map("name", "v4", "projected", map("sources", List.of(map("secret", map("name", "s-proj")),
                        map("configMap", map("name", "c-proj")), map("serviceAccountToken", map("path", "t"))))),
                map("name", "v5", "csi", map("driver", "d", "nodePublishSecretRef", map("name", "s-csi"))),
                map("name", "v6", "cephfs", map("secretRef", map("name", "s-ceph"))),
                map("name", "v14", "cinder", map("secretRef", map("name", "s-cinder"))),
                map("name", "v7", "rbd", map("secretRef", map("name", "s-rbd"))),
                map("name", "v8", "iscsi", map("secretRef", map("name", "s-iscsi"))),
                map("name", "v9", "flexVolume", map("secretRef", map("name", "s-flex"))),
                map("name", "v10", "scaleIO", map("secretRef", map("name", "s-scale"))),
                map("name", "v11", "storageos", map("secretRef", map("name", "s-os"))),
                map("name", "v12", "azureFile", map("secretName", "s-azure")),
                map("name", "scratch", "ephemeral", map("volumeClaimTemplate", Map.of())),
                map("name", "v13", "hostPath", map("path", "/etc")));
        cluster.add(APPS + "statefulsets", templated("db", "ss-1", podSpec("builder", "containers", List.of(main),
                "initContainers", List.of(env("s-init")), "volumes", volumes, "automountServiceAccountToken", false,
                "imagePullSecrets", List.of(map("name", "s-pull"))),
                "volumeClaimTemplates", List.of(map("metadata", map("name", "data")))));
        cluster.add(CORE + "pods", item("alone", "p-9", podSpec("builder", "ephemeralContainers", List.of(env("s-debug")))));
        Recorded r = read();
        assertThat(cited(r, "ss-1")).containsExactlyInAnyOrder("Secret/s-env [\"env\"] optional", "ConfigMap/c-env [\"env\"]",
                "Secret/both [\"env\",\"env-from\"]", "Secret/s-from [\"env-from\"]", "ConfigMap/c-from [\"env-from\"]",
                "Secret/s-init [\"env\"]", "Secret/s-pull [\"image-pull\"]", "Secret/s-vol [\"volume\"] optional",
                "ConfigMap/c-vol [\"volume\"]", "PersistentVolumeClaim/claim [\"volume\"]", "Secret/s-proj [\"projected-volume\"]",
                "ConfigMap/c-proj [\"projected-volume\"]", "Secret/s-csi [\"volume-credential\"]", "Secret/s-ceph [\"volume-credential\"]",
                "Secret/s-rbd [\"volume-credential\"]", "Secret/s-iscsi [\"volume-credential\"]", "Secret/s-flex [\"volume-credential\"]",
                "Secret/s-scale [\"volume-credential\"]", "Secret/s-cinder [\"volume-credential\"]",
                "Secret/s-os [\"volume-credential\"]", "Secret/s-azure [\"volume-credential\"]",
                "PersistentVolumeClaimTemplate/scratch [\"ephemeral-volume\"]", "PersistentVolumeClaimTemplate/data [\"claim-template\"]");
        assertThat(cited(r, "p-9")).containsExactly("Secret/s-debug [\"env\"]");
        assertThat(facts(r, "ss-1")).containsExactlyInAnyOrderEntriesOf(Map.of("kind", "StatefulSet", "namespace", "team-a",
                "name", "db", "created", "2026-12-01T10:00:00Z", "service_account", "builder", "automount", "false",
                "account_volume", "true", "host_path", "true"));
        assertThat(ids(r.relationships(A, RUNS_AS))).containsExactlyInAnyOrder("ss-1->sa-a1", "p-9->sa-a1");
        assertThat(r.relationships(A, CITES)).hasSize(24);
        assertThat(r.result().problems()).isEmpty();
        for (var t : WORKLOAD_TYPES) {
            assertThat(r.coverage(A, t)).extracting(Coverage::status, Coverage::consistency)
                    .containsExactly(CoverageStatus.COMPLETE, ConsistencyClass.FUZZY);
        }
    }

    @Test
    @DisplayName("No value of a template leaves the reader, in facts, locators or problems, also of rejected items")
    void keepsNoValue() throws Exception {
        String v = PLANTED;
        Map<String, Object> container = map("name", v, "image", v, "command", List.of(v), "args", List.of(v), "workingDir", v,
                "env", List.of(map("name", v, "value", v), map("name", "K", "valueFrom", map("secretKeyRef", map("name", "ok", "key", v)))),
                "envFrom", List.of(map("prefix", v, "configMapRef", map("name", "ok"))),
                "volumeMounts", List.of(map("name", v, "mountPath", v)),
                "livenessProbe", map("httpGet", map("path", v, "httpHeaders", List.of(map("name", v, "value", v)))),
                "lifecycle", map("preStop", map("exec", map("command", List.of(v)))));
        Map<String, Object> pod = podSpec("builder", "containers", List.of(container), "nodeName", v, "hostname", v,
                "nodeSelector", map(v, v), "hostAliases", List.of(map("ip", v)), "volumes", List.of(
                        map("name", v, "hostPath", map("path", v)),
                        map("name", v, "nfs", map("server", v, "path", v)),
                        map("name", v, "secret", map("secretName", v)),
                        map("name", v, "projected", map("sources", List.of(map("serviceAccountToken", map("audience", v)))))));
        Map<String, Object> job = templated("job", "j-1", pod);
        job.put("status", map("conditions", List.of(map("type", v, "message", v))));
        @SuppressWarnings("unchecked")
        Map<String, Object> meta = (Map<String, Object>) owned(job, v, v, "o-1").get("metadata");
        meta.put("labels", map(v, v));
        meta.put("annotations", map(v, v));
        cluster.add(BATCH + "jobs", job);
        cluster.add(CORE + "pods", item(v, "p-1", pod));
        cluster.add(CORE + "pods", item("p", v + " ", pod));
        cluster.add(CORE + "pods", item("p", "p-2", podSpec(v)));
        cluster.add(CORE + "pods", item("p", "p-3", map("containers", v)));
        cluster.add(CORE + "pods", map("metadata", v, "spec", v));
        Recorded r = read();
        assertThat(r.objects(A, WORKLOAD)).hasSize(1);
        assertThat(facts(r, "j-1")).containsEntry("controller_kind", "other").containsEntry("account_volume_audience", "true")
                .containsEntry("citations_incomplete", "true").doesNotContainKey("account_volume");
        assertThat(cited(r, "j-1")).containsExactlyInAnyOrder("Secret/ok [\"env\"]", "ConfigMap/ok [\"env-from\"]");
        assertThat(r.objects().toString() + r.relationships() + r.result()).doesNotContainIgnoringCase(v);
        assertThat(r.coverage(A, WORKLOAD)).extracting(Coverage::status, Coverage::rejected).containsExactly(CoverageStatus.PARTIAL, 5L);
    }

    @Test
    @DisplayName("A wrong or missing name costs the citation, not the workload; an empty one cites nothing")
    void wrongNameKeepsTheWorkload() throws Exception {
        deployment("builder", env("Not_A_Name"));
        Recorded r = read();
        assertThat(facts(r, "d-1")).containsEntry("citations_incomplete", "true").containsEntry("service_account", "builder");
        assertThat(ids(r.relationships(A, RUNS_AS))).containsExactly("d-1->sa-a1");
        assertThat(r.coverage(A, WORKLOAD).status()).isEqualTo(CoverageStatus.COMPLETE);
        assertThat(r.coverage(A, RUNS_AS).status()).isEqualTo(CoverageStatus.COMPLETE);
        assertThat(r.coverage(A, WORKLOAD_REFERENCE).status()).isEqualTo(CoverageStatus.PARTIAL);
        assertThat(r.coverage(A, CITES).status()).isEqualTo(CoverageStatus.PARTIAL);
        assertThat(r.codes()).containsExactly("kubernetes.invalid-reference");
    }

    @Test
    @DisplayName("Two hundred citations are kept; one more keeps none and says so")
    void limitsCitations() throws Exception {
        for (int n : List.of(Workload.MAX_REFERENCES, Workload.MAX_REFERENCES + 1)) {
            fixture();
            cluster.add(APPS + "daemonsets", templated("many", "ds-1", podSpec("builder", "imagePullSecrets",
                    IntStream.range(0, n).mapToObj(i -> map("name", "s-" + i)).toList())));
            Recorded r = read();
            boolean fits = n == Workload.MAX_REFERENCES;
            assertThat(r.objects(A, WORKLOAD)).hasSize(1);
            assertThat(r.objects(A, WORKLOAD_REFERENCE)).hasSize(fits ? n : 0);
            assertThat(r.codes()).isEqualTo(fits ? Set.of() : Set.of("kubernetes.too-many-references"));
            assertThat(r.coverage(A, CITES).status()).isEqualTo(fits ? CoverageStatus.COMPLETE : CoverageStatus.PARTIAL);
        }
    }

    @Test
    @DisplayName("No account named means the default one; one that does not exist has no relationship")
    void accounts() throws Exception {
        cluster.add(APPS + "deployments", templated("a", "d-1", podSpec(null)));
        cluster.add(APPS + "deployments", templated("b", "d-2", podSpec("", "serviceAccount", "builder")));
        cluster.add(APPS + "deployments", templated("c", "d-3", podSpec("gone")));
        Recorded r = read();
        assertThat(facts(r, "d-1")).containsEntry("service_account", "default").containsEntry("service_account_implicit", "true");
        assertThat(facts(r, "d-2")).containsEntry("service_account", "builder").doesNotContainKey("service_account_implicit");
        assertThat(facts(r, "d-3")).containsEntry("service_account", "gone");
        assertThat(ids(r.relationships(A, RUNS_AS))).containsExactlyInAnyOrder("d-1->sa-a0", "d-2->sa-a1");
        assertThat(r.coverage(A, RUNS_AS).status()).isEqualTo(CoverageStatus.COMPLETE);
    }

    @Test
    @DisplayName("What is asked to run nothing says so")
    void idle() throws Exception {
        Map<String, Object> pod = podSpec("builder");
        cluster.add(APPS + "deployments", templated("a", "d-0", pod, "replicas", 0));
        cluster.add(APPS + "deployments", templated("b", "d-1", pod, "replicas", 1));
        cluster.add(APPS + "deployments", templated("c", "d-2", pod));
        cluster.add(APPS + "statefulsets", templated("a", "ss-0", pod, "replicas", 0));
        cluster.add(APPS + "replicasets", templated("a", "rs-0", pod, "replicas", 0));
        cluster.add(BATCH + "jobs", templated("a", "j-0", pod, "suspend", true));
        cluster.add(BATCH + "cronjobs", item("a", "cj-0", map("suspend", true, "jobTemplate", map("spec", map("template", map("spec", pod))))));
        cluster.add(BATCH + "cronjobs", item("b", "cj-1", map("suspend", false, "jobTemplate", map("spec", map("template", map("spec", pod))))));
        Recorded r = read();
        assertThat(ids(r.objects(A, WORKLOAD).stream().filter(o -> o.facts().values().containsKey("idle")).toList()))
                .containsExactlyInAnyOrder("d-0", "ss-0", "rs-0", "j-0", "cj-0");
        assertThat(r.objects(A, WORKLOAD)).hasSize(8);
    }

    // --- Controllers ------------------------------------------------------------------------------------

    @Test
    @DisplayName("What a workload accounts for is not listed: replica sets, jobs and pods of the same account")
    void leavesOutWhatIsAccountedFor() throws Exception {
        deployment("builder", env("db"));
        Map<String, Object> pod = podSpec("builder");
        cluster.add(BATCH + "cronjobs", item("n", "cj-1", map("jobTemplate", map("spec", map("template", map("spec", pod))))));
        cluster.add(BATCH + "jobs", owned(templated("n-1", "j-1", pod), "batch/v1", "CronJob", "cj-1"));
        cluster.add(CORE + "pods", owned(item("n-1-a", "p-2", pod), "batch/v1", "Job", "j-1"));
        cluster.add(APPS + "daemonsets", templated("ds", "ds-1", pod));
        cluster.add(CORE + "pods", owned(item("ds-a", "p-3", pod), "apps/v1", "DaemonSet", "ds-1"));
        cluster.add(APPS + "statefulsets", templated("ss", "ss-1", pod, "volumeClaimTemplates", List.of(map("metadata", map("name", "data")))));
        cluster.add(CORE + "pods", owned(item("ss-0", "p-4", podSpec("builder", "volumes", List.of(map("name", "data",
                "persistentVolumeClaim", map("claimName", "data-ss-0"))))), "apps/v1", "StatefulSet", "ss-1"));
        Recorded r = read();
        assertThat(ids(r.objects(A, WORKLOAD))).containsExactlyInAnyOrder("d-1", "cj-1", "ds-1", "ss-1");
        assertThat(r.objects(A, WORKLOAD)).noneMatch(o -> o.facts().values().containsKey("pods_differ"));
        assertThat(r.result().problems()).isEmpty();
    }

    @Test
    @DisplayName("What still runs below a workload that asks for nothing is not hidden by it")
    void whatStillRunsIsNotHidden() throws Exception {
        Map<String, Object> pod = podSpec("builder");
        for (String n : List.of("busy", "quiet")) {
            cluster.add(BATCH + "cronjobs", item(n, "cj-" + n, map("suspend", true, "jobTemplate", map("spec", map("template", map("spec", pod))))));
            cluster.add(APPS + "deployments", templated(n, "d-" + n, pod, "replicas", 0));
            cluster.add(APPS + "replicasets", owned(templated(n, "rs-" + n, pod, "replicas", 0), "apps/v1", "Deployment", "d-" + n));
        }
        cluster.add(BATCH + "jobs", owned(templated("started", "j-1", pod), "batch/v1", "CronJob", "cj-busy"));
        cluster.add(BATCH + "jobs", owned(templated("suspended", "j-2", pod, "suspend", true), "batch/v1", "CronJob", "cj-quiet"));
        cluster.add(CORE + "pods", owned(item("ending", "p-1", pod), "apps/v1", "ReplicaSet", "rs-busy"));
        Map<String, Object> ended = owned(item("ended", "p-2", pod), "apps/v1", "ReplicaSet", "rs-quiet");
        ended.put("status", map("phase", "Succeeded"));
        cluster.add(CORE + "pods", ended);
        Map<String, Object> done = templated("done", "j-3", pod);
        done.put("status", map("conditions", List.of(map("type", "Failed", "status", "True"))));
        cluster.add(BATCH + "jobs", done);
        cluster.add(CORE + "pods", owned(item("left", "p-3", pod), "batch/v1", "Job", "j-3"));
        cluster.add(APPS + "statefulsets", templated("draining", "s-1", pod, "replicas", 0));
        cluster.add(CORE + "pods", owned(item("last", "p-4", pod), "apps/v1", "StatefulSet", "s-1"));
        cluster.add(APPS + "replicasets", templated("alone", "rs-alone", pod, "replicas", 0));
        cluster.add(CORE + "pods", owned(item("alone-last", "p-5", pod), "apps/v1", "ReplicaSet", "rs-alone"));
        cluster.add(APPS + "deployments", templated("scaling", "d-scaling", pod, "replicas", 0));
        cluster.add(APPS + "replicasets", owned(templated("scaling", "rs-scaling", pod, "replicas", 2), "apps/v1", "Deployment", "d-scaling"));
        cluster.add(BATCH + "cronjobs", item("over", "cj-over", map("suspend", true, "jobTemplate", map("spec", map("template", map("spec", pod))))));
        Map<String, Object> over = owned(templated("over", "j-4", pod), "batch/v1", "CronJob", "cj-over");
        over.put("status", map("conditions", List.of(map("type", "Complete", "status", "True"))));
        cluster.add(BATCH + "jobs", over);
        cluster.add(APPS + "deployments", templated("usual", "d-usual", pod));
        cluster.add(APPS + "replicasets", owned(templated("usual", "rs-usual", pod), "apps/v1", "Deployment", "d-usual"));
        cluster.add(CORE + "pods", owned(item("usual", "p-6", pod), "apps/v1", "ReplicaSet", "rs-usual"));
        Recorded r = read();
        List<String> busy = List.of("cj-busy", "d-busy", "j-3", "s-1", "rs-alone");
        List<String> quiet = List.of("cj-quiet", "d-quiet", "d-scaling", "cj-over");
        assertThat(ids(r.objects(A, WORKLOAD))).containsExactlyInAnyOrder(Stream.of(busy, quiet, List.of("d-usual")).flatMap(List::stream).toArray(String[]::new));
        for (String id : busy) {
            assertThat(facts(r, id)).as(id).containsEntry("still_running", "true").containsEntry(id.equals("j-3") ? "finished" : "idle", "true");
        }
        for (String id : quiet) {
            assertThat(facts(r, id)).as(id).containsEntry("idle", "true").doesNotContainKey("still_running");
        }
        assertThat(facts(r, "d-usual")).doesNotContainKeys("idle", "still_running");
    }

    @Test
    @DisplayName("Only the pairs that Kubernetes makes hide a pod: a forged controller does not")
    @SuppressWarnings("unchecked")
    void forgedControllersHideNothing() throws Exception {
        Map<String, Object> pod = podSpec("builder");
        cluster.add(APPS + "deployments", templated("d", "d-1", pod));
        cluster.add(APPS + "replicasets", templated("rs", "rs-1", pod));
        cluster.add(APPS + "statefulsets", templated("ss", "ss-1", pod));
        cluster.add(APPS + "daemonsets", templated("ds", "ds-1", pod));
        cluster.add(BATCH + "jobs", templated("j", "j-1", pod));
        cluster.add(BATCH + "cronjobs", item("cj", "cj-1", map("jobTemplate", map("spec", map("template", map("spec", pod))))));
        cluster.add(CORE + "pods", item("p", "p-0", pod));
        List<List<String>> forged = List.of(List.of("apps/v1", "Deployment", "d-1"), List.of("batch/v1", "CronJob", "cj-1"),
                List.of("v1", "Pod", "p-0"), List.of("v1", "ReplicaSet", "rs-1"), List.of("other/v1", "ReplicaSet", "rs-1"),
                List.of("apps/v1", "ReplicaSet", "d-1"), List.of("apps/v1", "ReplicaSet", "nowhere"), List.of("batch/v1", "StatefulSet", "ss-1"));
        for (int i = 0; i < forged.size(); i++) {
            cluster.add(CORE + "pods", owned(item("f" + i, "f-" + i, pod), forged.get(i).get(0), forged.get(i).get(1), forged.get(i).get(2)));
        }
        cluster.add(APPS + "replicasets", owned(templated("f", "g-1", pod), "apps/v1", "StatefulSet", "ss-1"));
        cluster.add(APPS + "replicasets", owned(templated("f", "g-2", pod), "batch/v1", "Job", "j-1"));
        cluster.add(BATCH + "jobs", owned(templated("f", "g-3", pod), "apps/v1", "Deployment", "d-1"));
        // An owner that is not the controller: it only asks to be deleted together with it.
        Map<String, Object> guest = owned(item("guest", "f-guest", pod), "apps/v1", "ReplicaSet", "rs-1");
        ((Map<String, Object>) guest.get("metadata")).put("ownerReferences",
                List.of(map("apiVersion", "apps/v1", "kind", "ReplicaSet", "name", "rs", "uid", "rs-1", "controller", false)));
        cluster.add(CORE + "pods", guest);
        // Not of Kubernetes: it must not look like a revision, of which only the owner is kept.
        cluster.add(APPS + "replicasets", owned(templated("f", "g-4", pod), "other/v1", "Deployment", "d-1"));
        Recorded r = read();
        assertThat(ids(r.objects(A, WORKLOAD))).hasSize(7 + forged.size() + 4 + 1);
        assertThat(facts(r, "f-0")).containsEntry("controller_kind", "Deployment");
        assertThat(facts(r, "f-4")).containsEntry("controller_kind", "other");
        assertThat(facts(r, "g-4")).containsEntry("controller_kind", "other");
    }

    @Test
    @DisplayName("A deployment that changes account: the old one is in use, then only kept by a revision")
    void changeOfAccount() throws Exception {
        deployment("default", env("db"));
        assertThat(ids(read().relationships(A, RUNS_AS))).containsExactly("d-1->sa-a0");

        // During: the old pod still runs.
        cluster.lists.remove(APPS + "deployments");
        cluster.add(APPS + "deployments", templated("web", "d-1", podSpec("builder"), "replicas", 2));
        cluster.add(APPS + "replicasets", owned(templated("web-2", "rs-2", podSpec("builder"), "replicas", 1), "apps/v1", "Deployment", "d-1"));
        cluster.add(CORE + "pods", owned(item("web-2-a", "p-2", podSpec("builder")), "apps/v1", "ReplicaSet", "rs-2"));
        Recorded during = read();
        assertThat(ids(during.relationships(A, RUNS_AS))).containsExactlyInAnyOrder("d-1->sa-a1", "rs-1->sa-a0", "p-1->sa-a0");
        assertThat(facts(during, "rs-1")).doesNotContainKey("idle");
        assertThat(cited(during, "p-1")).containsExactly("Secret/db [\"env\"]");
        // The template of a revision is not read further than its account.
        assertThat(cited(during, "rs-1")).isEmpty();

        // After: only the revision is left.
        cluster.lists.get(CORE + "pods").removeFirst();
        cluster.lists.get(APPS + "replicasets").removeFirst();
        cluster.add(APPS + "replicasets", owned(templated("web-1", "rs-1", podSpec("default"), "replicas", 0), "apps/v1", "Deployment", "d-1"));
        Recorded after = read();
        assertThat(ids(after.objects(A, WORKLOAD))).containsExactlyInAnyOrder("d-1", "rs-1");
        assertThat(facts(after, "rs-1")).containsEntry("idle", "true").containsEntry("controller_kind", "Deployment");
    }

    @Test
    @DisplayName("A pod that cites more than its controller marks it; what Kubernetes adds by itself does not")
    void podsThatDiffer() throws Exception {
        Map<String, Object> added = map("name", "kube-api-access-x7k2p", "projected", map("sources", List.of(
                map("serviceAccountToken", map("path", "token")), map("configMap", map("name", "kube-root-ca.crt")))));
        cluster.add(APPS + "deployments", templated("web", "d-1", podSpec("builder")));
        cluster.add(APPS + "replicasets", owned(templated("web-1", "rs-1", podSpec("builder")), "apps/v1", "Deployment", "d-1"));
        cluster.add(CORE + "pods", owned(item("web-1-a", "p-1", podSpec("builder", "volumes", List.of(added),
                "imagePullSecrets", List.of(map("name", "registry-pull")))), "apps/v1", "ReplicaSet", "rs-1"));
        assertThat(facts(read(), "d-1")).doesNotContainKey("pods_differ");
        List<Map<String, Object>> more = List.of(
                podSpec("builder", "containers", List.of(env("old"))),
                podSpec("builder", "containers", List.of(env("Not_A_Name"))),
                podSpec("builder", "containers", List.of(env("registry-pull"))),
                podSpec("builder", "imagePullSecrets", List.of(map("name", "other"))),
                podSpec("builder", "volumes", List.of(map("name", "ca", "configMap", map("name", "kube-root-ca.crt")))),
                podSpec("builder", "volumes", List.of(map("name", "data", "persistentVolumeClaim", map("claimName", "data-web")))));
        for (Map<String, Object> spec : more) {
            cluster.lists.remove(CORE + "pods");
            cluster.add(CORE + "pods", owned(item("web-1-a", "p-1", spec), "apps/v1", "ReplicaSet", "rs-1"));
            Recorded r = read();
            assertThat(facts(r, "d-1")).as(spec.toString()).containsEntry("pods_differ", "true");
            assertThat(ids(r.objects(A, WORKLOAD))).containsExactly("d-1");
        }
        // One that ended uses nothing any more.
        cluster.lists.get(CORE + "pods").getFirst().put("status", map("phase", "Failed"));
        assertThat(facts(read(), "d-1")).doesNotContainKey("pods_differ");
    }

    @Test
    @DisplayName("A pod that keeps the token after its template or its account gave it up is said, and only then")
    void podsThatKeepTheToken() throws Exception {
        for (boolean finished : List.of(false, true)) {
            for (Boolean template : Arrays.asList(null, false, true)) {
                for (Boolean account : Arrays.asList(null, false, true)) {
                    for (String audience : Arrays.asList(null, "", "vault")) {
                        cluster.lists.clear();
                        Map<String, Object> sa = map("metadata", FakeCluster.meta("team-a", "builder", "sa-1"));
                        if (account != null) {
                            sa.put("automountServiceAccountToken", account);
                        }
                        cluster.add(CORE + "serviceaccounts", sa);
                        Map<String, Object> spec = podSpec("builder");
                        if (template != null) {
                            spec.put("automountServiceAccountToken", template);
                        }
                        cluster.add(APPS + "deployments", templated("web", "d-1", spec));
                        cluster.add(APPS + "replicasets", owned(templated("web-1", "rs-1", spec), "apps/v1", "Deployment", "d-1"));
                        Map<String, Object> pod = podSpec("builder");
                        if (audience != null) {
                            pod.put("volumes", List.of(map("name", "kube-api-access-x7k2p", "projected", map("sources", List.of(
                                    map("serviceAccountToken", audience.isEmpty() ? map("path", "token") : map("path", "token", "audience", audience)))))));
                        }
                        Map<String, Object> p = owned(item("web-1-a", "p-1", pod), "apps/v1", "ReplicaSet", "rs-1");
                        p.put("status", map("phase", finished ? "Succeeded" : "Running"));
                        cluster.add(CORE + "pods", p);
                        boolean gaveUp = template != null ? !template : Boolean.FALSE.equals(account);
                        assertThat(facts(read(), "d-1").containsKey("pods_account_volume"))
                                .as("%s %s %s %s", finished, template, account, audience).isEqualTo(!finished && gaveUp && "".equals(audience));
                    }
                }
            }
        }
    }

    @Test
    @DisplayName("Where the token of the template cannot be told, the one of its pod is said")
    void podsOfWhatCannotBeTold() throws Exception {
        Map<String, Object> mounts = podSpec("builder", "volumes", List.of(map("name", "t", "projected", map("sources", List.of(
                map("serviceAccountToken", map("path", "token")))))));
        cluster.add(CORE + "serviceaccounts", map("metadata", FakeCluster.meta("team-a", "builder", "sa-1")));
        cluster.add(APPS + "replicasets", owned(templated("kept", "rs-1", podSpec("builder")), "apps/v1", "Deployment", "gone"));
        cluster.add(CORE + "pods", owned(item("a", "p-1", mounts), "apps/v1", "ReplicaSet", "rs-1"));
        cluster.add(APPS + "statefulsets", templated("explicit", "s-1", mounts, "replicas", 1));
        cluster.add(CORE + "pods", owned(item("b", "p-2", mounts), "apps/v1", "StatefulSet", "s-1"));
        cluster.add(APPS + "daemonsets", templated("unknown", "ds-1", podSpec("nobody")));
        Map<String, Object> unknown = new LinkedHashMap<>(mounts);
        unknown.put("serviceAccountName", "nobody");
        cluster.add(CORE + "pods", owned(item("c", "p-3", unknown), "apps/v1", "DaemonSet", "ds-1"));
        Recorded r = read();
        assertThat(facts(r, "rs-1")).containsEntry("pods_account_volume", "true");
        assertThat(facts(r, "ds-1")).containsEntry("pods_account_volume", "true");
        assertThat(facts(r, "s-1")).doesNotContainKey("pods_account_volume");
    }

    @Test
    @DisplayName("Only the bundle that admission adds is left out of its volume, and an item of another namespace is refused")
    void whatOnlyLooksLikeTheServers() throws Exception {
        cluster.add(CORE + "pods", item("named", "p-1", podSpec("builder", "volumes", List.of(map("name", "kube-api-access-mine",
                "projected", map("sources", List.of(map("configMap", map("name", "kube-root-ca.crt")), map("configMap", map("name", "mine")))))))));
        Map<String, Object> elsewhere = map("metadata", FakeCluster.meta("team-b", "x", "p-2"), "spec", podSpec("builder"));
        cluster.add(CORE + "pods", elsewhere);
        Recorded r = read();
        assertThat(cited(r, "p-1")).containsExactly("ConfigMap/mine [\"projected-volume\"]");
        assertThat(ids(r.objects(A, WORKLOAD))).containsExactly("p-1");
        assertThat(r.coverage(A, WORKLOAD)).extracting(Coverage::status, Coverage::rejected).containsExactly(CoverageStatus.PARTIAL, 1L);
    }

    @Test
    @DisplayName("Pods of unread controllers are listed one by one; finished ones of a workload are not")
    void unknownControllersAndFinishedPods() throws Exception {
        cluster.add(CORE + "pods", owned(item("x", "p-1", podSpec("builder")), "argoproj.io/v1alpha1", "Rollout", "r-1"));
        Map<String, Object> done = owned(item("y", "p-2", podSpec("builder")), "argoproj.io/v1alpha1", "Rollout", "r-1");
        done.put("status", map("phase", "Succeeded"));
        cluster.add(CORE + "pods", done);
        Map<String, Object> job = templated("j", "j-1", podSpec("default"));
        job.put("status", map("conditions", List.of(map("type", "Suspended", "status", "True"), map("type", "Complete", "status", "True"))));
        cluster.add(BATCH + "jobs", job);
        Map<String, Object> running = templated("k", "j-2", podSpec("default"));
        running.put("status", map("conditions", List.of(map("type", "Failed", "status", "False"))));
        cluster.add(BATCH + "jobs", running);
        Map<String, Object> ended = owned(item("z", "p-3", podSpec("builder")), "batch/v1", "Job", "j-1");
        ended.put("status", map("phase", "Failed"));
        cluster.add(CORE + "pods", ended);
        Recorded r = read();
        assertThat(ids(r.objects(A, WORKLOAD))).containsExactlyInAnyOrder("p-1", "p-2", "j-1", "j-2");
        assertThat(facts(r, "p-1")).containsEntry("controller_kind", "Rollout").doesNotContainKey("finished");
        assertThat(facts(r, "p-2")).containsEntry("finished", "true");
        assertThat(facts(r, "j-1")).containsEntry("finished", "true");
        assertThat(facts(r, "j-2")).doesNotContainKey("finished");
    }

    // --- Failures ------------------------------------------------------------------------------------------

    @Test
    @DisplayName("Each list denied costs only the workloads of its namespace, never what is read without them")
    void deniedLists() throws Exception {
        deployment("builder", env("db"));
        List<Coverage> before = discover(connector()).result().coverage();
        for (Workload.Kind kind : Workload.Kind.values()) {
            cluster.status.clear();
            cluster.status.put(kind.path("team-a"), 403);
            Recorded r = read();
            assertThat(r.result().coverage().stream().filter(c -> !WORKLOAD_TYPES.contains(c.type())).toList()).isEqualTo(before);
            for (var t : WORKLOAD_TYPES) {
                assertThat(r.coverage(A, t).status()).as(kind + " " + t).isEqualTo(CoverageStatus.PARTIAL);
                assertThat(r.coverage(B, t).status()).isEqualTo(CoverageStatus.COMPLETE);
            }
            // Without its controller's list the pod is neither listed nor forgotten.
            boolean chain = kind == Workload.Kind.DEPLOYMENT || kind == Workload.Kind.REPLICA_SET;
            assertThat(r.codes().contains("kubernetes.controllers-not-read")).as(kind.toString()).isEqualTo(chain);
            assertThat(ids(r.objects(A, WORKLOAD))).isEqualTo(kind == Workload.Kind.DEPLOYMENT ? Set.of() : Set.of("d-1"));
        }
        for (String ns : List.of("team-a", "team-b")) {
            for (Workload.Kind kind : Workload.Kind.values()) {
                cluster.status.put(kind.path(ns), 403);
            }
        }
        Recorded r = read();
        for (var t : WORKLOAD_TYPES) {
            assertThat(r.coverage(A, t).status()).isEqualTo(CoverageStatus.FAILED);
        }
        assertThat(r.result().problems()).singleElement().satisfies(p -> assertThat(p.occurrences()).isEqualTo(14));
    }

    @Test
    @DisplayName("A token refused, or another cluster, while the workloads are read: only they fail")
    void failuresStayWithTheWorkloads() throws Exception {
        deployment("builder", env("db"));
        List<Coverage> before = discover(connector()).result().coverage();
        cluster.status.put(CORE + "pods", 401);
        Recorded refused = read();
        cluster.status.clear();
        cluster.onRead.put(CORE + "pods", () -> cluster.kubeSystemAfter = "another");
        cluster.kubeSystemReads = 0;
        Recorded changed = read();
        assertThat(changed.codes()).containsExactly("kubernetes.cluster-changed");
        for (Recorded r : List.of(refused, changed)) {
            assertThat(r.result().coverage().stream().filter(c -> !WORKLOAD_TYPES.contains(c.type())).toList()).isEqualTo(before);
            assertThat(r.result().coverage().stream().filter(c -> WORKLOAD_TYPES.contains(c.type())).toList())
                    .hasSize(8).allMatch(c -> c.status() == CoverageStatus.FAILED);
            assertThat(r.objects(A, SERVICE_ACCOUNT)).hasSize(2);
        }
    }

    @Test
    @DisplayName("A cluster slow on pods alone uses half of the time that is left: the rest is delivered whole")
    void slowPods() throws Exception {
        deployment("builder", env("db"));
        List<Coverage> before = discover(connector()).result().coverage();
        Moving clock = new Moving();
        cluster.onRead.put(CORE + "pods", () -> clock.now = clock.now.plusSeconds(31));
        List<ObjectObservation> objects = new ArrayList<>();
        DiscoveryResult result = connector(Map.of("workloads", "true"), clock).discoverFull(
                new DiscoveryRequest(RunId.random(), clock.now.plusSeconds(60)), new ObservationSink() {
                    @Override
                    public void object(ObjectObservation o) {
                        objects.add(o);
                    }

                    @Override
                    public void relationship(RelationshipObservation r) {
                    }
                });
        assertThat(result.coverage().stream().filter(c -> !WORKLOAD_TYPES.contains(c.type())).toList()).isEqualTo(before);
        assertThat(result.coverage().stream().filter(c -> WORKLOAD_TYPES.contains(c.type())))
                .noneMatch(c -> c.status() == CoverageStatus.COMPLETE);
        assertThat(objects).anyMatch(o -> o.object().type().equals(SERVICE_ACCOUNT));
        assertThat(Duration.between(objects.getFirst().observedAt(), clock.now)).isEqualTo(Duration.ofSeconds(31));
    }

    @Test
    @DisplayName("Service accounts not read: the workloads stay, without who they are tied to")
    void accountsNotRead() throws Exception {
        deployment("builder", env("db"));
        cluster.status.put(CORE + "serviceaccounts", 403);
        Recorded r = read();
        assertThat(facts(r, "d-1")).containsEntry("service_account", "builder");
        assertThat(r.coverage(A, WORKLOAD).status()).isEqualTo(CoverageStatus.COMPLETE);
        assertThat(r.coverage(A, RUNS_AS).status()).isEqualTo(CoverageStatus.PARTIAL);
    }

    @Test
    @DisplayName("Two items with one UID are both refused, and so is what depends on them")
    void repeatedUid() throws Exception {
        deployment("builder", env("db"));
        cluster.add(BATCH + "jobs", templated("j", "rs-1", podSpec("builder")));
        Recorded r = read();
        assertThat(ids(r.objects(A, WORKLOAD))).containsExactly("d-1");
        assertThat(r.codes()).containsExactlyInAnyOrder("kubernetes.duplicate-uid", "kubernetes.controllers-not-read");
        assertThat(r.coverage(A, WORKLOAD).status()).isEqualTo(CoverageStatus.PARTIAL);
    }
}
