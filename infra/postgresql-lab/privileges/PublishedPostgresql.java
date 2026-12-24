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
import io.identivyr.observation.projection.Projection.CoverageEntryState;
import io.identivyr.observation.projection.Projection.EvaluationContext;
import io.identivyr.observation.projection.Projection.ObjectState;
import io.identivyr.observation.projection.Projection.RelationshipState;
import io.identivyr.observation.projection.Projection.SourceState;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import io.identivyr.app.core.observation.ObservationIngestProperties.Grant;

/** Puts what a connector delivered through the real store, projection and loader of the core, for {@code PostgresqlDifferential}. */
public final class PublishedPostgresql {

    public static final Instant NOW = ProjectionLab.T0;

    public record Facts(EvaluationContext context, SourceState state, List<ObjectState> objects, List<RelationshipState> relationships,
            List<CoverageEntryState> coverage, Loaded loaded) {
    }

    private final PlatformTestDatabase database = PlatformTestDatabase.shared();

    /** One at a time: the lab completes the oldest run that was received, whoever delivered it. */
    public synchronized Facts publish(String source, List<ObjectObservation> objects, List<RelationshipObservation> relationships, DiscoveryResult result) {
        Map<String, List<List<String>>> types = new TreeMap<>();
        result.coverage().forEach(c -> types.computeIfAbsent(c.partition().value(), k -> List.of(new java.util.ArrayList<>(), new java.util.ArrayList<>()))
                .get(c.type() instanceof ObjectType ? 0 : 1).add(c.type().value()));
        ProjectionLab lab = new ProjectionLab(database).configure(source, "pg-diff", "postgresql", result.sourceIdentity().orElseThrow(),
                types.entrySet().stream().map(e -> ProjectionLab.grant(e.getKey(), e.getValue().get(0), e.getValue().get(1))).toArray(Grant[]::new));
        ProjectionLab.Run run = lab.run(source);
        run.objects.addAll(objects);
        run.relationships.addAll(relationships);
        result.coverage().forEach(c -> run.status(c.partition().value(), c.type().value(), c.status())
                .consistency(c.partition().value(), c.type().value(), c.consistency()));
        run.publish();
        lab.advance(Duration.ofMinutes(1));
        Load load = new SourceLoader(lab.projection(), new Bounds(1, 100_000, 1000, 500, Duration.ofMinutes(1))).load(List.of(source));
        if (!(load instanceof Loaded loaded)) {
            throw new IllegalStateException(load.toString());
        }
        SourceFacts f = loaded.sources().get(source);
        return new Facts(loaded.context(), f.state(), f.objects(), f.relationships(), f.coverage(), loaded);
    }
}
