package io.identivyr.app.core.projection;

import io.identivyr.app.core.access.SourceLoader;
import io.identivyr.app.core.access.SourceLoader.Bounds;
import io.identivyr.app.core.access.SourceLoader.Load;
import io.identivyr.app.core.access.SourceLoader.Loaded;
import io.identivyr.app.core.access.SourceLoader.SourceFacts;
import io.identivyr.app.core.persistence.PlatformTestDatabase;
import io.identivyr.connector.spi.DiscoveryResult;
import io.identivyr.observation.ObjectObservation;
import io.identivyr.observation.ObjectType;
import io.identivyr.observation.RelationshipObservation;
import io.identivyr.app.core.observation.ObservationIngestProperties.Grant;
import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;

/**
 * Like {@link PublishedPostgresql}, but for any connector type: puts what a real connector delivered through the real
 * store, projection and loader of the core, and returns the loaded source facts. Used by the real-source laboratory of
 * privileged-report (Kubernetes, Active Directory).
 */
public final class PublishedSource {

    private final PlatformTestDatabase database = PlatformTestDatabase.shared();

    public synchronized Loaded publish(String source, String connectorType, List<ObjectObservation> objects,
            List<RelationshipObservation> relationships, DiscoveryResult result) {
        Map<String, List<List<String>>> types = new TreeMap<>();
        result.coverage().forEach(c -> types.computeIfAbsent(c.partition().value(), k -> List.of(new java.util.ArrayList<>(), new java.util.ArrayList<>()))
                .get(c.type() instanceof ObjectType ? 0 : 1).add(c.type().value()));
        ProjectionLab lab = new ProjectionLab(database).configure(source, source + "-lab", connectorType, result.sourceIdentity().orElseThrow(),
                types.entrySet().stream().map(e -> ProjectionLab.grant(e.getKey(), e.getValue().get(0), e.getValue().get(1))).toArray(Grant[]::new));
        ProjectionLab.Run run = lab.run(source).connectorVersion("0.3.0"); // a version the evaluators accept (not the default 0.1.0, superseded)
        run.objects.addAll(objects);
        run.relationships.addAll(relationships);
        result.coverage().forEach(c -> run.status(c.partition().value(), c.type().value(), c.status())
                .consistency(c.partition().value(), c.type().value(), c.consistency()));
        run.publish();
        lab.advance(Duration.ofMinutes(1));
        Load load = new SourceLoader(lab.projection(), new Bounds(1, 500_000, 5000, 2000, Duration.ofMinutes(1))).load(List.of(source));
        if (!(load instanceof Loaded loaded)) {
            throw new IllegalStateException(load.toString());
        }
        return loaded;
    }
}
