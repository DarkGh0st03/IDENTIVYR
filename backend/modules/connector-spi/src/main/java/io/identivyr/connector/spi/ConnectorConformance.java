package io.identivyr.connector.spi;

import io.identivyr.observation.ConsistencyClass;
import io.identivyr.observation.Coverage;
import io.identivyr.observation.CoverageBoundary;
import io.identivyr.observation.Cursor;
import io.identivyr.observation.ErrorClass;
import io.identivyr.observation.ObjectObservation;
import io.identivyr.observation.ObjectType;
import io.identivyr.observation.ObservedType;
import io.identivyr.observation.RelationshipObservation;
import io.identivyr.observation.RunId;
import io.identivyr.observation.SecretValuePolicy;
import io.identivyr.observation.Uncertainty;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Checks a connector instance against the SPI contract (see {@link Connector}) by running it: every
 * connector's tests call {@link #check} against a real source. Returns the violations found; an
 * empty list means the connector conforms for that source.
 */
public final class ConnectorConformance {

    private ConnectorConformance() {
    }

    public static List<String> check(Connector connector, ConnectorConfiguration configuration) {
        List<String> violations = new ArrayList<>();
        declarations(connector, violations);
        try {
            connector.health();
        } catch (RuntimeException e) {
            violations.add("health() threw instead of reporting");
        }
        incremental(connector, violations);
        full(connector, configuration, violations);
        return violations;
    }

    private static void declarations(Connector connector, List<String> violations) {
        List<ObservedType> scope;
        try {
            scope = connector.boundary().types();
        } catch (RuntimeException e) {
            violations.add("the boundary is invalid");
            return;
        }
        Set<ObjectType> objectTypes = new HashSet<>();
        scope.forEach(t -> {
            if (t instanceof ObjectType o) {
                objectTypes.add(o);
            }
        });
        if (!connector.attributes().keySet().equals(objectTypes)) {
            violations.add("attribute declarations do not match the object types in scope");
        }
        connector.attributes().forEach((type, names) -> names.forEach(name -> {
            if (SecretValuePolicy.isSecretName(name)) {
                violations.add("attribute " + name + " of " + type + " denotes a secret");
            }
        }));
    }

    private static void incremental(Connector connector, List<String> violations) {
        if (connector.capabilities().usable(Capability.INCREMENTAL_DISCOVERY)) {
            return;
        }
        Recorder recorder = new Recorder();
        try {
            connector.discoverIncremental(new DiscoveryRequest(RunId.random(), Instant.now().plusSeconds(60)),
                    new Cursor("conformance-check"), recorder);
            violations.add("incremental discovery is declared unsupported but returned a result");
        } catch (ConnectorException e) {
            if (e.errorClass() != ErrorClass.UNSUPPORTED) {
                violations.add("unsupported incremental discovery failed with " + e.errorClass() + " instead of UNSUPPORTED");
            }
        }
        if (recorder.total() > 0) {
            violations.add("unsupported incremental discovery emitted observations");
        }
    }

    private static void full(Connector connector, ConnectorConfiguration configuration, List<String> violations) {
        Recorder recorder = new Recorder();
        DiscoveryResult result;
        try {
            result = connector.discoverFull(new DiscoveryRequest(RunId.random(), Instant.now().plusSeconds(300)), recorder);
        } catch (ConnectorException e) {
            violations.add("full discovery failed: " + e.code());
            return;
        }
        CoverageBoundary boundary = connector.boundary();
        if (!boundary.source().equals(configuration.source())) {
            violations.add("the boundary names another source system");
        }
        Map<CoverageBoundary.Entry, ConsistencyClass> consistency = new HashMap<>();
        result.coverage().forEach(c -> consistency.put(c.entry(), c.consistency()));
        for (ObjectObservation o : recorder.objects) {
            if (!o.object().source().equals(configuration.source())) {
                violations.add("an object of another source system was emitted");
            }
            if (!boundary.covers(o.partition(), o.object().type())) {
                violations.add("an object outside the boundary was emitted");
            }
            Set<String> allowed = connector.attributes().getOrDefault(o.object().type(), Set.of());
            if (!allowed.containsAll(o.facts().values().keySet())) {
                violations.add("an undeclared attribute was emitted for " + o.object().type());
            }
            if (consistency.get(new CoverageBoundary.Entry(o.partition(), o.object().type())) == ConsistencyClass.FUZZY
                    && !o.uncertainties().contains(Uncertainty.CONCURRENT_CHANGE_POSSIBLE)) {
                violations.add("a fuzzy entry emitted an object without CONCURRENT_CHANGE_POSSIBLE");
            }
        }
        for (RelationshipObservation r : recorder.relationships) {
            if (!r.from().source().equals(configuration.source())) {
                violations.add("a relationship of another source system was emitted");
            }
            if (!boundary.covers(r.partition(), r.type())) {
                violations.add("a relationship outside the boundary was emitted");
            }
            if (consistency.get(new CoverageBoundary.Entry(r.partition(), r.type())) == ConsistencyClass.FUZZY
                    && !r.uncertainties().contains(Uncertainty.CONCURRENT_CHANGE_POSSIBLE)) {
                violations.add("a fuzzy entry emitted a relationship without CONCURRENT_CHANGE_POSSIBLE");
            }
        }
        List<CoverageBoundary.Entry> reported = result.coverage().stream().map(Coverage::entry).toList();
        if (reported.size() != boundary.entries().size() || !reported.containsAll(boundary.entries())) {
            violations.add("coverage does not report exactly the declared boundary");
        }
        for (Coverage c : result.coverage()) {
            if (c.observed() != recorder.count(c.entry())) {
                violations.add("coverage of " + c.partition() + " " + c.type().value() + " counts " + c.observed()
                        + " but " + recorder.count(c.entry()) + " were emitted");
            }
            if (c.consistency() == ConsistencyClass.POINT_IN_TIME
                    && !connector.capabilities().usable(Capability.POINT_IN_TIME_READ)) {
                violations.add("point-in-time consistency was claimed without the capability");
            }
            if (c.consistency() == ConsistencyClass.BRACKETED
                    && !connector.capabilities().usable(Capability.CHANGE_BRACKETING)) {
                violations.add("bracketed consistency was claimed without the capability");
            }
        }
        if (result.nextCursor().isPresent() && !connector.capabilities().usable(Capability.INCREMENTAL_DISCOVERY)) {
            violations.add("a cursor was issued without incremental discovery support");
        }
    }

    /** Records emissions without delivering them. */
    private static final class Recorder implements ObservationSink {
        final List<ObjectObservation> objects = new ArrayList<>();
        final List<RelationshipObservation> relationships = new ArrayList<>();
        final Map<CoverageBoundary.Entry, Long> counts = new HashMap<>();

        @Override
        public void object(ObjectObservation observation) {
            objects.add(observation);
            counts.merge(new CoverageBoundary.Entry(observation.partition(), observation.object().type()), 1L, Long::sum);
        }

        @Override
        public void relationship(RelationshipObservation observation) {
            relationships.add(observation);
            counts.merge(new CoverageBoundary.Entry(observation.partition(), observation.type()), 1L, Long::sum);
        }

        long count(CoverageBoundary.Entry entry) {
            return counts.getOrDefault(entry, 0L);
        }

        int total() {
            return objects.size() + relationships.size();
        }
    }
}
