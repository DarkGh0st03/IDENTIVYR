package io.identivyr.app.core.projection;

import io.identivyr.app.core.observation.ObservationIngestProperties.Grant;
import io.identivyr.app.core.persistence.PlatformTestDatabase;
import io.identivyr.connector.spi.DiscoveryResult;
import io.identivyr.observation.CoverageBoundary;
import io.identivyr.observation.ObjectObservation;
import io.identivyr.observation.ObjectType;
import io.identivyr.observation.RelationshipObservation;
import io.identivyr.observation.projection.CurrentStateProjection;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;

/** Publishes the runs of a real connector one after the other in the real store of the core, whose history stays. */
public final class PublishedRuns {

    private final ProjectionLab lab = new ProjectionLab(PlatformTestDatabase.shared());

    public CurrentStateProjection publish(String source, CoverageBoundary boundary, List<ObjectObservation> objects,
            List<RelationshipObservation> relationships, DiscoveryResult result) {
        Map<String, List<List<String>>> types = new TreeMap<>();
        boundary.entries().forEach(e -> types.computeIfAbsent(e.partition().value(), k -> List.of(new ArrayList<>(), new ArrayList<>()))
                .get(e.type() instanceof ObjectType ? 0 : 1).add(e.type().value()));
        lab.configure(source, source + "-lab", "kubernetes", result.sourceIdentity().orElseThrow(), types.entrySet().stream()
                .map(e -> ProjectionLab.grant(e.getKey(), e.getValue().get(0), e.getValue().get(1))).toArray(Grant[]::new));
        ProjectionLab.Run run = lab.run(source).connectorVersion("0.3.0");
        run.objects.addAll(objects);
        run.relationships.addAll(relationships);
        result.coverage().forEach(c -> run.status(c.partition().value(), c.type().value(), c.status())
                .consistency(c.partition().value(), c.type().value(), c.consistency()));
        run.publish();
        lab.advance(Duration.ofMinutes(1));
        return lab.projection();
    }
}
