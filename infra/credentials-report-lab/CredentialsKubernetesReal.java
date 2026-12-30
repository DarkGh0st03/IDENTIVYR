package io.identivyr.access.kubernetes;

import io.identivyr.app.core.access.SourceLoader.Loaded;
import io.identivyr.app.core.access.SourceLoader.SourceFacts;
import io.identivyr.app.core.projection.PublishedSource;
import io.identivyr.app.readplane.connector.kubernetes.KubernetesConnector;
import io.identivyr.connector.spi.ConnectorConfiguration;
import io.identivyr.connector.spi.DiscoveryRequest;
import io.identivyr.connector.spi.DiscoveryResult;
import io.identivyr.connector.spi.ObservationSink;
import io.identivyr.observation.ConnectorInstanceId;
import io.identivyr.observation.ObjectObservation;
import io.identivyr.observation.RelationshipObservation;
import io.identivyr.observation.RunId;
import io.identivyr.observation.SourceSystemKey;
import java.nio.file.Path;
import java.time.Clock;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

/**
 * Real-source laboratory for credentials-report on Kubernetes. Driven by credentials-kubernetes-vero.sh: a real
 * kube-apiserver (apiserver-lab.sh) holds service accounts that reference Secrets (in {@code secrets} and
 * {@code imagePullSecrets}); this program runs the REAL KubernetesConnector against it as the discovery identity,
 * puts the result through the real store/projection/loader, runs the SAME reader the command uses
 * (CredentialsKubernetes), and prints one line per referenced-secret row. The script compares with the service
 * accounts' own .secrets and .imagePullSecrets, in both directions.
 *
 * args: apiServer caFile tokenFile namespaces(comma)
 */
public final class CredentialsKubernetesReal {

    public static void main(String[] args) throws Exception {
        String apiServer = args[0], caFile = args[1], tokenFile = args[2], namespaces = args[3];
        ConnectorConfiguration config = new ConnectorConfiguration(new ConnectorInstanceId("k8s-lab"), new SourceSystemKey("k8s"),
                Map.of("api-server", apiServer, "ca-file", caFile, "namespaces", namespaces, "max-items", "200000"));
        KubernetesConnector connector = new KubernetesConnector(config, Clock.systemUTC(), KubernetesConnector.https(config, Path.of(tokenFile)));
        List<ObjectObservation> objects = new ArrayList<>();
        List<RelationshipObservation> relationships = new ArrayList<>();
        DiscoveryResult result = connector.discoverFull(
                new DiscoveryRequest(RunId.random(), Clock.systemUTC().instant().plusSeconds(600)),
                new ObservationSink() {
                    public void object(ObjectObservation o) { objects.add(o); }
                    public void relationship(RelationshipObservation r) { relationships.add(r); }
                });
        Loaded loaded = new PublishedSource().publish("k8s", "kubernetes", objects, relationships, result);
        SourceFacts s = loaded.sources().get("k8s");
        CredentialsKubernetes.Report report = new CredentialsKubernetes().of(s.state(), s.objects());
        // TSV: namespace  service_account  secret  field  automount
        for (CredentialsKubernetes.Credential c : report.credentials()) {
            System.out.println(c.namespace() + "\t" + c.subjectName() + "\t" + c.secretName() + "\t" + c.field()
                    + "\t" + c.automount());
        }
        System.err.println("credentials " + report.credentials().size() + ", missing " + report.missing().size()
                + ", objects " + objects.size());
        report.missing().forEach(m -> System.err.println("  missing " + m.reason() + " " + m.detail()));
    }
}
