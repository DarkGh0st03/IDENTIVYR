package io.identivyr.app.core.access;

import io.identivyr.app.core.access.SourceLoader.Bounds;
import io.identivyr.app.core.projection.PublishedRuns;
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
import io.identivyr.observation.projection.CurrentStateProjection;
import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Clock;
import java.time.Duration;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import tools.jackson.databind.json.JsonMapper;

/**
 * The real connector, the real store and projection of the core and the real workloads-report, one time for each line of
 * standard input: {@code <true|false> <output file>}, where the first is the setting {@code workloads}. Laboratory only.
 *
 * <p>args: apiServer caFile tokenFile namespaces(comma)
 */
public final class WorkloadsReal {

    public static void main(String[] args) throws Exception {
        PublishedRuns runs = new PublishedRuns();
        BufferedReader in = new BufferedReader(new InputStreamReader(System.in));
        for (String line = in.readLine(); line != null; line = in.readLine()) {
            String[] asked = line.split(" ", 2);
            ConnectorConfiguration config = new ConnectorConfiguration(new ConnectorInstanceId("k8s-lab"), new SourceSystemKey("k8s"),
                    Map.of("api-server", args[0], "ca-file", args[1], "namespaces", args[3], "workloads", asked[0]));
            KubernetesConnector connector = new KubernetesConnector(config, Clock.systemUTC(), KubernetesConnector.https(config, Path.of(args[2])));
            List<ObjectObservation> objects = new ArrayList<>();
            List<RelationshipObservation> relationships = new ArrayList<>();
            DiscoveryResult result = connector.discoverFull(new DiscoveryRequest(RunId.random(), Clock.systemUTC().instant().plusSeconds(600)),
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
            CurrentStateProjection projection = runs.publish("k8s", connector.boundary(), objects, relationships, result);
            Map<String, Object> out = new LinkedHashMap<>();
            out.put("report", WorkloadsReport.report(projection, new SourceLoader(projection, new Bounds(1, 100_000, 5000, 500, Duration.ofMinutes(1))),
                    WorkloadsReport.Options.of(new String[0]), Optional.empty()));
            out.put("objects", objects.stream().map(o -> Map.of("type", o.object().type().value(), "id", o.object().nativeId().value(),
                    "facts", o.facts().values())).toList());
            out.put("relationships", relationships.stream().map(r -> List.of(r.type().value(), r.from().nativeId().value(), r.to().nativeId().value())).toList());
            out.put("coverage", result.coverage().stream().map(c -> List.of(c.partition().value(), c.type().value(), c.status().name())).toList());
            out.put("problems", result.problems().stream().map(p -> p.code() + " " + p.occurrences()).toList());
            Files.writeString(Path.of(asked[1]), JsonMapper.builder().build().writeValueAsString(out));
            System.out.println("done");
        }
    }
}
