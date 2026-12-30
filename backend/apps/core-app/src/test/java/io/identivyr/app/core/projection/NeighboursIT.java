package io.identivyr.app.core.projection;

import static io.identivyr.app.core.projection.ProjectionLab.grant;
import static org.assertj.core.api.Assertions.assertThat;

import io.identivyr.app.core.persistence.PlatformTestDatabase;
import io.identivyr.app.core.projection.NeighbourSession.Count;
import io.identivyr.app.core.projection.NeighbourSession.Direction;
import io.identivyr.app.core.projection.NeighbourSession.Filter;
import io.identivyr.app.core.projection.NeighbourSession.Neighbour;
import io.identivyr.app.core.projection.NeighbourSession.NeighbourKey;
import io.identivyr.observation.ConsistencyClass;
import io.identivyr.observation.CoverageStatus;
import io.identivyr.observation.projection.CurrentStateProjection.ObjectKey;
import io.identivyr.observation.projection.Projection.ObjectState;
import io.identivyr.observation.projection.Projection.RelationshipState;
import java.time.Duration;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Random;
import java.util.Set;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

/**
 * The neighbours of an object against the relationships of its source, which another query reads (UIR-005). What is
 * expected is found here by going through all the relationships, never by the lookup that is tested.
 */
class NeighboursIT {

    static final PlatformTestDatabase DB = PlatformTestDatabase.shared();
    static final List<String> OBJECTS = List.of("k8s.role", "k8s.group");
    static final List<String> LINKS = List.of("k8s.binds-role", "k8s.has-subject", "k8s.in-namespace");
    static final List<String> PARTITIONS = List.of("namespace:a", "namespace:b");

    @ParameterizedTest(name = "seed {0}")
    @ValueSource(longs = {1, 2, 3, 4, 5, 6, 7, 8})
    @DisplayName("Every object has exactly the relationships that name it, from both ends, whatever the page and the filter")
    void bothDirections(long seed) {
        Random random = new Random(seed);
        ProjectionLab lab = new ProjectionLab(DB);
        // Two sources with the same names of objects: one must never show the relationships of the other.
        List<String> sources = List.of(ProjectionLab.key("graph"), ProjectionLab.key("graph"));
        for (String s : sources) {
            lab.configure(s, s + "-1", "kubernetes", "uid-" + s, PARTITIONS.stream().map(p -> grant(p, OBJECTS, LINKS))
                    .toArray(io.identivyr.app.core.observation.ObservationIngestProperties.Grant[]::new));
        }
        for (int runs = 0; runs < 3; runs++) {
            for (String s : sources) {
                publish(lab, s, random);
                lab.advance(Duration.ofMinutes(5));
            }
        }
        // One session for all the questions: each session begins by reading the whole evidence of its sources.
        lab.projection().readNeighbours(lab.now, session -> check(lab, session, sources));
        // Again without indexes: with them the rows come in the right order by chance, and a missing ORDER BY is not seen.
        indexes("off");
        try {
            lab.projection().readNeighbours(lab.now, session -> check(lab, session, sources));
        } finally {
            indexes("on");
        }
    }

    /** For every new connection to the database that the tests of this JVM share. */
    private static void indexes(String value) {
        for (String scan : List.of("enable_indexscan", "enable_indexonlyscan", "enable_bitmapscan")) {
            DB.superuser(value.equals("on") ? "ALTER SYSTEM RESET " + scan : "ALTER SYSTEM SET " + scan + " = " + value);
        }
        DB.superuser("SELECT pg_reload_conf()");
        // The server reads the settings a moment later.
        for (int i = 0; !DB.superuser("SHOW enable_indexscan").strip().equals(value); i++) {
            assertThat(i).as("the server takes the settings").isLessThan(100);
        }
    }

    private static boolean check(ProjectionLab lab, NeighbourSession session, List<String> sources) {
        int unpublished = 0;
        int gone = 0;
        for (String source : sources) {
            List<RelationshipState> all = lab.relationships(source);
            Map<ObjectKey, ObjectState> published = new HashMap<>();
            lab.objects(source).forEach(o -> published.put(new ObjectKey(o.type(), o.nativeId()), o));
            Set<ObjectKey> named = new LinkedHashSet<>(published.keySet());
            all.forEach(r -> named.addAll(List.of(from(r), to(r))));
            assertThat(all).hasSizeGreaterThan(20).hasSizeLessThan(1000);

            Map<RelationshipState, Integer> seen = new HashMap<>();
            for (ObjectKey object : named) {
                List<Neighbour> expected = new ArrayList<>();
                for (Direction d : Direction.values()) {
                    all.stream().filter(r -> direction(r, object).filter(d::equals).isPresent()).map(r -> new Neighbour(d, r))
                            .sorted((a, b) -> compare(a.key(), b.key())).forEach(expected::add);
                }
                assertThat(object(session, source, object)).isEqualTo(Optional.ofNullable(published.get(object)));
                assertThat(counts(session, source, object)).as("counts of %s", object).isEqualTo(counts(expected));
                for (int limit : new int[] {1, 2, 7, 500}) {
                    assertThat(pages(session, source, object, Filter.ALL, limit)).as("%s by %d", object, limit).isEqualTo(expected);
                }
                for (Direction d : Direction.values()) {
                    for (String type : LINKS) {
                        assertThat(pages(session, source, object, new Filter(Optional.of(d), Optional.of(type)), 3))
                                .isEqualTo(expected.stream().filter(n -> n.direction() == d && n.relationship().type().equals(type)).toList());
                    }
                    assertThat(pages(session, source, object, new Filter(Optional.of(d), Optional.empty()), 3))
                            .isEqualTo(expected.stream().filter(n -> n.direction() == d).toList());
                }
                assertThat(pages(session, source, object, new Filter(Optional.empty(), Optional.of(LINKS.getFirst())), 3))
                        .isEqualTo(expected.stream().filter(n -> n.relationship().type().equals(LINKS.getFirst())).toList());
                expected.forEach(n -> seen.merge(n.relationship(), 1, Integer::sum));
                unpublished += published.containsKey(object) ? 0 : 1;
            }
            all.forEach(r -> assertThat(seen.get(r)).as("each relationship is met from both of its ends").isEqualTo(2));
            gone += (int) all.stream().filter(r -> !r.presence().equals("OBSERVED")).count();
        }
        assertThat(List.of(unpublished, gone)).as("the case has ends never published, and relationships gone")
                .allMatch(n -> n > 0);
        assertThat(counts(session, sources.getFirst(), new ObjectKey("k8s.role", "nobody"))).isEmpty();
        assertThat(pages(session, "no-such-source", new ObjectKey("k8s.role", "0"), Filter.ALL, 5)).isEmpty();
        assertThat(object(session, "no-such-source", new ObjectKey("k8s.role", "0"))).isEmpty();
        return true;
    }

    private static void publish(ProjectionLab lab, String source, Random random) {
        ProjectionLab.Run run = lab.run(source);
        for (String type : OBJECTS) {
            for (int i = 0; i < 8; i++) {
                if (random.nextInt(5) > 0) { // the others can be named and never published
                    run.object(PARTITIONS.get(i % 2), type, Integer.toString(i));
                }
            }
        }
        Set<String> once = new LinkedHashSet<>();
        for (int i = 0; i < 60; i++) {
            String link = LINKS.get(random.nextInt(LINKS.size()));
            String fromType = OBJECTS.get(random.nextInt(2));
            String fromId = Integer.toString(random.nextInt(9));
            String toType = OBJECTS.get(random.nextInt(2));
            String toId = Integer.toString(random.nextInt(9));
            boolean itself = toType.equals(fromType) && toId.equals(fromId); // the model refuses it
            if (!itself && once.add(link + fromType + fromId + toType + toId)) {
                run.relationship(PARTITIONS.get(random.nextInt(2)), link, fromType, fromId, toType, toId);
            }
        }
        if (random.nextInt(3) == 0) {
            run.status("namespace:a", LINKS.get(random.nextInt(3)), CoverageStatus.PARTIAL);
        }
        if (random.nextInt(3) == 0) {
            run.consistency("namespace:b", LINKS.get(random.nextInt(3)), ConsistencyClass.FUZZY);
        }
        assertThat(run.publish()).isEqualTo("PUBLISHED");
    }

    private static List<Neighbour> pages(NeighbourSession session, String source, ObjectKey object, Filter filter, int limit) {
        List<Neighbour> out = new ArrayList<>();
        Optional<NeighbourKey> after = Optional.empty();
        while (true) {
            Optional<NeighbourKey> from = after;
            List<Neighbour> page = session.neighbours(source, object, filter, from, limit);
            assertThat(page).hasSizeLessThanOrEqualTo(limit);
            out.addAll(page);
            assertThat(out).as("pages that never end").hasSizeLessThan(2000); // no source here has 1,000 relationships
            if (page.size() < limit) {
                return out;
            }
            after = Optional.of(page.getLast().key());
        }
    }

    private static List<Count> counts(List<Neighbour> neighbours) {
        Map<List<Object>, long[]> out = new LinkedHashMap<>();
        for (Neighbour n : neighbours) {
            long[] c = out.computeIfAbsent(List.of(n.direction(), n.relationship().type()), k -> new long[2]);
            c[0]++;
            c[1] += n.relationship().presence().equals("OBSERVED") ? 0 : 1;
        }
        List<Count> list = new ArrayList<>();
        out.forEach((k, c) -> list.add(new Count((Direction) k.get(0), (String) k.get(1), c[0], c[1])));
        return list;
    }

    private static Optional<ObjectState> object(NeighbourSession session, String source, ObjectKey object) {
        return session.object(source, object);
    }

    private static List<Count> counts(NeighbourSession session, String source, ObjectKey object) {
        return session.neighbourCounts(source, object);
    }

    private static Optional<Direction> direction(RelationshipState r, ObjectKey object) {
        return from(r).equals(object) ? Optional.of(Direction.OUT) : to(r).equals(object) ? Optional.of(Direction.IN) : Optional.empty();
    }

    private static ObjectKey from(RelationshipState r) {
        return new ObjectKey(r.from().type(), r.from().nativeId());
    }

    private static ObjectKey to(RelationshipState r) {
        return new ObjectKey(r.to().type(), r.to().nativeId());
    }

    /** The names here are of digits, small letters and points: every order of text agrees on them within one position. */
    private static int compare(NeighbourKey a, NeighbourKey b) {
        int type = a.relationshipType().compareTo(b.relationshipType());
        int other = a.otherType().compareTo(b.otherType());
        return type != 0 ? type : other != 0 ? other : a.otherNativeId().compareTo(b.otherNativeId());
    }
}
