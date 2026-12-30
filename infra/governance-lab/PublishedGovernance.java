package io.identivyr.app.core.projection;

import io.identivyr.app.core.observation.ObservationIngestProperties.Grant;
import io.identivyr.app.core.persistence.PlatformTestDatabase;
import io.identivyr.app.core.projection.GovernanceEvaluatorIT.Enterprise;
import io.identivyr.app.core.projection.ProjectionLab.Run;
import io.identivyr.connector.spi.DiscoveryResult;
import io.identivyr.governance.Evaluation;
import io.identivyr.observation.ObjectObservation;
import io.identivyr.observation.ObjectType;
import io.identivyr.observation.RelationshipObservation;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;

/** Puts what a real connector delivered through the real store and projection of the core, and evaluates the governance rules on it. */
public final class PublishedGovernance {

    private final Enterprise enterprise = new Enterprise(PlatformTestDatabase.shared()).discover();
    private final String source;

    public PublishedGovernance(String prefix) {
        this.source = ProjectionLab.key(prefix);
    }

    public String source() {
        return source;
    }

    public void publish(String connectorType, List<ObjectObservation> objects, List<RelationshipObservation> relationships, DiscoveryResult result) {
        Map<String, List<List<String>>> types = new TreeMap<>();
        result.coverage().forEach(c -> types.computeIfAbsent(c.partition().value(), k -> List.of(new ArrayList<>(), new ArrayList<>()))
                .get(c.type() instanceof ObjectType ? 0 : 1).add(c.type().value()));
        enterprise.lab.configure(source, "lab", connectorType, result.sourceIdentity().orElseThrow(),
                types.entrySet().stream().map(e -> ProjectionLab.grant(e.getKey(), e.getValue().get(0), e.getValue().get(1))).toArray(Grant[]::new));
        Run run = enterprise.lab.run(source).connectorVersion("0.3.0"); // one that the membership evaluator accepts
        run.objects.addAll(objects);
        run.relationships.addAll(relationships);
        result.coverage().forEach(c -> run.status(c.partition().value(), c.type().value(), c.status())
                .consistency(c.partition().value(), c.type().value(), c.consistency()));
        String status = run.publish();
        if (!status.equals("PUBLISHED")) {
            throw new IllegalStateException("the run is " + status);
        }
        enterprise.lab.advance(Duration.ofMinutes(1));
    }

    /** With one PostgreSQL server, and the entry that lists it in full. */
    public Evaluation server(Object entry) {
        enterprise.databaseServers = List.of(Map.of("source", source, "personalRoles", List.of()));
        enterprise.desiredDatabaseServers = List.of(entry);
        return enterprise.evaluate();
    }

    /** With one more directory, and one privileged group of it. */
    public Evaluation directory(Map<String, Object> group) {
        enterprise.privileged.clear();
        enterprise.privileged.add(group);
        return enterprise.evaluate(enterprise.declarations(enterprise.hr, List.of(enterprise.ad, source), List.of(enterprise.k8s)), GovernanceEvaluatorIT.BOUNDS);
    }

    public java.time.Instant now() {
        return enterprise.lab.now;
    }
}
