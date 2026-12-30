package io.identivyr.app.core.projection;

import io.identivyr.app.core.observation.ObservationIngestProperties.Grant;
import io.identivyr.app.core.persistence.PlatformTestDatabase;
import io.identivyr.app.core.projection.NeighbourSession.Count;
import io.identivyr.app.core.projection.NeighbourSession.Filter;
import io.identivyr.app.core.projection.NeighbourSession.Neighbour;
import io.identivyr.app.core.projection.NeighbourSession.NeighbourKey;
import io.identivyr.app.readplane.connector.activedirectory.ActiveDirectoryConnector;
import io.identivyr.app.readplane.connector.activedirectory.JndiDirectory;
import io.identivyr.app.readplane.connector.kubernetes.KubernetesConnector;
import io.identivyr.app.readplane.connector.postgresql.PostgresqlConnector;
import io.identivyr.connector.spi.ConnectorConfiguration;
import io.identivyr.connector.spi.DiscoveryRequest;
import io.identivyr.connector.spi.DiscoveryResult;
import io.identivyr.connector.spi.ObservationSink;
import io.identivyr.observation.ConnectorInstanceId;
import io.identivyr.observation.ObjectObservation;
import io.identivyr.observation.ObjectType;
import io.identivyr.observation.RelationshipObservation;
import io.identivyr.observation.RunId;
import io.identivyr.observation.SourceObjectRef;
import io.identivyr.observation.SourceSystemKey;
import io.identivyr.observation.projection.CurrentStateProjection.ObjectKey;
import java.nio.file.Path;
import java.sql.DriverManager;
import java.time.Clock;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;

/**
 * The neighbours of every object of a real source (UIR-005). It runs the real connector as the discovery identity, puts
 * what it delivered through the real store and projection, asks the lookup of the graph view about every object, in pages
 * of seven, and prints one line for each neighbour: "type, id, OUT or IN, relationship type, other type, other id".
 * compare.py compares the lines with what the source itself says. The program never looks at the source's answer.
 *
 * kubernetes API_SERVER CA_FILE TOKEN_FILE NAMESPACES | postgresql ADDRESS USER DATABASES SCHEMAS
 *   | directory HOST USER CA_FILE BASE_DN DOMAIN_SID PASSWORD_FILE
 */
public final class NeighboursReal {

    private static final int PAGE = 7;

    private interface Discovery {
        DiscoveryResult into(DiscoveryRequest request, ObservationSink sink) throws Exception;
    }

    public static void main(String[] args) throws Exception {
        String source = args[0];
        List<ObjectObservation> objects = new ArrayList<>();
        List<RelationshipObservation> relationships = new ArrayList<>();
        DiscoveryResult result = discovery(args).into(new DiscoveryRequest(RunId.random(), Clock.systemUTC().instant().plusSeconds(600)),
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
        result.problems().forEach(p -> System.err.println("problem " + p));
        ProjectionLab lab = published(source, objects, relationships, result);
        lab.projection().readNeighbours(lab.now, session -> print(session, source, objects, relationships));
        System.err.println("objects " + objects.size() + ", relationships " + relationships.size());
    }

    private static Discovery discovery(String[] a) throws Exception {
        return switch (a[0]) {
            case "kubernetes" -> {
                ConnectorConfiguration c = configuration(a[0], Map.of("api-server", a[1], "ca-file", a[2], "namespaces", a[4], "max-items", "200000"));
                yield new KubernetesConnector(c, Clock.systemUTC(), KubernetesConnector.https(c, Path.of(a[3])))::discoverFull;
            }
            case "postgresql" -> new PostgresqlConnector(configuration(a[0], Map.of("databases", a[3], "schemas", a[4])), Clock.systemUTC(),
                    database -> DriverManager.getConnection("jdbc:postgresql://" + a[1] + "/" + database + "?sslmode=disable&user=" + a[2]))::discoverFull;
            case "directory" -> {
                ConnectorConfiguration c = configuration(a[0], Map.of("host", a[1], "user", a[2], "ca-file", a[3], "base-dns", a[4], "domain-sid", a[5],
                        "max-objects", "200000"));
                yield new ActiveDirectoryConnector(c, Clock.systemUTC(), JndiDirectory.factory(c, Path.of(a[6])))::discoverFull;
            }
            default -> throw new IllegalArgumentException(a[0]);
        };
    }

    private static ConnectorConfiguration configuration(String source, Map<String, String> settings) {
        return new ConnectorConfiguration(new ConnectorInstanceId(source + "-lab"), new SourceSystemKey(source), settings);
    }

    private static ProjectionLab published(String source, List<ObjectObservation> objects, List<RelationshipObservation> relationships,
            DiscoveryResult result) {
        Map<String, List<List<String>>> types = new TreeMap<>();
        result.coverage().forEach(c -> types.computeIfAbsent(c.partition().value(), k -> List.of(new ArrayList<>(), new ArrayList<>()))
                .get(c.type() instanceof ObjectType ? 0 : 1).add(c.type().value()));
        ProjectionLab lab = new ProjectionLab(PlatformTestDatabase.shared()).configure(source, source + "-lab", source,
                result.sourceIdentity().orElseThrow(), types.entrySet().stream()
                        .map(e -> ProjectionLab.grant(e.getKey(), e.getValue().get(0), e.getValue().get(1))).toArray(Grant[]::new));
        ProjectionLab.Run run = lab.run(source);
        run.objects.addAll(objects);
        run.relationships.addAll(relationships);
        result.coverage().forEach(c -> run.status(c.partition().value(), c.type().value(), c.status())
                .consistency(c.partition().value(), c.type().value(), c.consistency()));
        if (!run.publish().equals("PUBLISHED")) {
            throw new IllegalStateException("not published");
        }
        lab.advance(Duration.ofMinutes(1));
        return lab;
    }

    private static boolean print(NeighbourSession session, String source, List<ObjectObservation> objects, List<RelationshipObservation> relationships) {
        // Also the ends that are only named, such as a group outside the subtree that is read.
        Set<ObjectKey> named = new TreeSet<>(Comparator.comparing(ObjectKey::type).thenComparing(ObjectKey::nativeId));
        objects.forEach(o -> named.add(key(o.object())));
        relationships.forEach(r -> named.addAll(List.of(key(r.from()), key(r.to()))));
        long unpublished = named.stream().filter(o -> session.object(source, o).isEmpty()).count();
        for (ObjectKey object : named) {
            Optional<NeighbourKey> after = Optional.empty();
            long printed = 0;
            List<Neighbour> page;
            do {
                page = session.neighbours(source, object, Filter.ALL, after, PAGE);
                for (Neighbour n : page) {
                    System.out.println(String.join("\t", object.type(), object.nativeId(), n.direction().name(), n.relationship().type(),
                            n.other().type(), n.other().nativeId()));
                    after = Optional.of(n.key());
                    printed++;
                }
                if (printed > 2L * relationships.size()) {
                    throw new IllegalStateException(object + ": the pages never end");
                }
            } while (page.size() == PAGE);
            long counted = session.neighbourCounts(source, object).stream().mapToLong(Count::total).sum();
            if (counted != printed) {
                throw new IllegalStateException(object + ": " + counted + " counted, " + printed + " shown");
            }
        }
        System.err.println("asked about " + named.size() + " objects, " + unpublished + " of them only named");
        return true;
    }

    private static ObjectKey key(SourceObjectRef object) {
        return new ObjectKey(object.type().value(), object.nativeId().value());
    }
}
