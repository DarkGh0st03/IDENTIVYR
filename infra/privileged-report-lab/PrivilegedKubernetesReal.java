package io.identivyr.access.kubernetes;

import io.identivyr.access.Work;
import io.identivyr.app.core.access.SourceLoader.Loaded;
import io.identivyr.app.core.access.SourceLoader.SourceFacts;
import io.identivyr.app.core.projection.PublishedSource;
import io.identivyr.app.readplane.connector.kubernetes.KubernetesConnector;
import io.identivyr.connector.spi.ConnectorConfiguration;
import io.identivyr.observation.ConnectorInstanceId;
import io.identivyr.observation.SourceSystemKey;
import io.identivyr.connector.spi.DiscoveryRequest;
import io.identivyr.connector.spi.DiscoveryResult;
import io.identivyr.connector.spi.ObservationSink;
import io.identivyr.observation.RunId;
import io.identivyr.observation.ObjectObservation;
import io.identivyr.observation.RelationshipObservation;
import java.nio.file.Path;
import java.time.Clock;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

/**
 * Real-source laboratory for privileged-report on Kubernetes. Driven by privileged-kubernetes-vero.sh: a real
 * kube-apiserver (apiserver-lab.sh) holds the RBAC; this program runs the REAL KubernetesConnector against it as the
 * discovery identity, puts the result through the real store, projection and loader, runs the SAME reader the command
 * uses (KubernetesPrivileges), and prints every row as "criterion<TAB>namespace/name<TAB>scope". The script then checks
 * each against "kubectl auth can-i".
 *
 * args: apiServer caFile tokenFile namespaces(comma)
 */
public final class PrivilegedKubernetesReal {

    public static void main(String[] args) throws Exception {
        String apiServer = args[0], caFile = args[1], tokenFile = args[2], namespaces = args[3];
        ConnectorConfiguration config = new ConnectorConfiguration(new ConnectorInstanceId("k8s-lab"), new SourceSystemKey("k8s"),
                Map.of("api-server", apiServer, "ca-file", caFile, "namespaces", namespaces, "max-items", "200000"));
        KubernetesConnector connector = new KubernetesConnector(config, Clock.systemUTC(), KubernetesConnector.https(config, Path.of(tokenFile)));
        List<ObjectObservation> objects = new ArrayList<>();
        List<RelationshipObservation> relationships = new ArrayList<>();
        DiscoveryResult result = connector.discoverFull(new DiscoveryRequest(RunId.random(), Clock.systemUTC().instant().plusSeconds(600)),
                new ObservationSink() {
                    public void object(ObjectObservation o) { objects.add(o); }
                    public void relationship(RelationshipObservation r) { relationships.add(r); }
                });
        Loaded loaded = new PublishedSource().publish("k8s", "kubernetes", objects, relationships, result);
        SourceFacts s = loaded.sources().get("k8s");
        KubernetesFacts facts = new KubernetesFacts(s.state(), s.objects(), s.relationships(), s.coverage());
        KubernetesPrivileges.Report report = new KubernetesPrivileges().of(facts, Work.atMost(5_000_000));
        for (KubernetesPrivileges.Row r : report.rows()) {
            System.out.println(r.criterion() + "\t" + r.subjectKind() + "\t" + r.subjectNamespace() + "\t" + r.subjectName()
                    + "\t" + r.scope() + "\t" + r.certain());
        }
        System.err.println("rows " + report.rows().size() + ", missing " + report.missing().size()
                + ", objects " + objects.size() + ", relationships " + relationships.size());
    }
}
