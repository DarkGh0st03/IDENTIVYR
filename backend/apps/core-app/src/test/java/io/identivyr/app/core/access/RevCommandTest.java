package io.identivyr.app.core.access;

import static org.assertj.core.api.Assertions.assertThat;
import io.identivyr.app.core.access.SourceLoader.Bounds;
import io.identivyr.app.core.access.DeclarationsFile;
import io.identivyr.governance.Declarations;
import io.identivyr.observation.projection.*;
import io.identivyr.observation.projection.Projection.*;
import io.identivyr.observation.projection.ProjectionEvidence.*;
import io.identivyr.observation.projection.CurrentStateProjection.ProjectionSession;
import java.lang.reflect.*;
import java.nio.file.*;
import java.time.*;
import java.util.*;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class RevCommandTest {
    @TempDir Path dir;
    static final UUID RUN = new UUID(1, 1);
    final Map<String, SourceState> sources = new TreeMap<>();
    final Map<String, List<ObjectState>> objects = new TreeMap<>();
    final Map<String, List<RelationshipState>> rels = new TreeMap<>();
    final Map<String, List<CoverageEntryState>> cover = new TreeMap<>();

    void source(String key, String type, EntryResult result, List<EntryKey> boundary) {
        sources.put(key, new SourceState(key, true, null, type, boundary, null, null, null, null, null, null, null, List.of(), 0, false, null, List.of(),
                IdentityConfidence.CONFIRMED, List.of(), null, null, List.of(), "e1"));
        objects.put(key, new ArrayList<>()); rels.put(key, new ArrayList<>());
        cover.put(key, new ArrayList<>(boundary.stream().map(b -> new CoverageEntryState(b, true, true, result, null, null, null, null, null,
                new Freshness(FreshnessState.STALE, null, null, null, Duration.ofHours(1)), List.of(), new EvidenceScope(RUN, "x"))).toList()));
    }
    void object(String s, String type, String id, String partition, String... f) {
        Map<String, String> facts = new TreeMap<>(); for (int i = 0; i < f.length; i += 2) facts.put(f[i], f[i + 1]);
        objects.get(s).add(new ObjectState(s, type, id, partition, Applicability.CONTEMPORARY, List.of(), "PRESENT", new FactVersion(1, RUN, RUN, Instant.EPOCH, facts),
                new LatestObservation(RUN, RUN, Instant.EPOCH, Instant.EPOCH, List.of()), RUN, Instant.EPOCH, null, null, IdentityConfidence.CONFIRMED));
        objects.get(s).sort(Comparator.comparing(ObjectState::type).thenComparing(ObjectState::nativeId));
    }
    private static String position(RelationshipState r) {
        return String.join("\0", r.type(), r.from().type(), r.from().nativeId(), r.to().type(), r.to().nativeId());
    }
    CurrentStateProjection projection() {
        ProjectionSession session = (ProjectionSession) Proxy.newProxyInstance(getClass().getClassLoader(), new Class<?>[] {ProjectionSession.class}, (p, m, a) -> switch (m.getName()) {
            case "context" -> new EvaluationContext(Instant.EPOCH, "cfg", Map.of("k8s","e1","pg","e1","ad","e1","ad1","e1","ad2","e1"));
            case "sources" -> List.copyOf(sources.values());
            case "source" -> Optional.ofNullable(sources.get(a[0]));
            case "coverage" -> cover.get(a[0]);
            case "objects" -> objects.get(a[0]).stream().filter(o -> ((Optional<?>) a[1]).map(k -> (CurrentStateProjection.ObjectKey) k)
                    .filter(k -> (o.type() + "\0" + o.nativeId()).compareTo(k.type() + "\0" + k.nativeId()) <= 0).isEmpty()).limit((int) a[2]).toList();
            case "relationships" -> rels.get(a[0]).stream().sorted(Comparator.comparing(RevCommandTest::position)).filter(r -> ((Optional<?>) a[1])
                    .map(k -> (CurrentStateProjection.RelationshipKey) k).filter(k -> position(r).compareTo(String.join("\0", k.type(), k.fromType(), k.fromNativeId(), k.toType(), k.toNativeId())) <= 0)
                    .isEmpty()).limit((int) a[2]).toList();
            default -> throw new AssertionError(m.getName());
        });
        return new CurrentStateProjection() {
            @Override public <T> T read(Reader<T> r) { return r.read(session); }
        };
    }
    Map<String, Object> run(Optional<Declarations> d, String... args) {
        CurrentStateProjection p = projection();
        return PrivilegedReport.report(p, new SourceLoader(p, new Bounds(10, 100000, 1000, 500, Duration.ofMinutes(1))), PrivilegedReport.Options.of(args), d);
    }
    Declarations declarations(String dirs, String groups) throws Exception {
        Path f = dir.resolve("d" + System.nanoTime() + ".json");
        Files.writeString(f, "{\"schema\": \"identivyr.governance-declarations/v1\", \"id\": \"x\", \"version\": 1, \"people\": \"hr\", \"directories\": " + dirs
                + ", \"clusters\": [], \"nonHumanOwners\": [], \"roleBindings\": [], \"privilegedGroups\": " + groups + ", \"exceptions\": []}");
        return DeclarationsFile.read(f);
    }
    static final List<EntryKey> K8S = List.of(new EntryKey("cluster", Kind.OBJECT, "k8s.cluster-role-binding"), new EntryKey("cluster", Kind.OBJECT, "k8s.cluster-role"));
    static String text(Map<String, Object> r) throws Exception { Method m = PrivilegedReport.class.getDeclaredMethod("text", Map.class); m.setAccessible(true); return (String) m.invoke(null, r); }

    @Test void aSourceNeverRead() throws Exception {
        source("k8s", "kubernetes", EntryResult.values()[EntryResult.values().length - 1], K8S);
        cover.get("k8s").clear();
        Map<String, Object> r = run(Optional.empty());
        System.out.println("REVC neverread " + r + "\nREVC text=[" + text(r) + "]");
        assertThat((List<?>) r.get("missing")).isNotEmpty();
    }
    @Test void aSourceNotReadCompletelyAndStale() throws Exception {
        for (EntryResult e : EntryResult.values()) {
            source("k8s", "kubernetes", e, K8S); source("pg", "postgresql", e, List.of(new EntryKey("cluster", Kind.OBJECT, "pg.role")));
            Map<String, Object> r = run(Optional.empty());
            System.out.println("REVC " + e + " sources " + r.get("sources") + " missing " + r.get("missing"));
        }
        assertThat((List<?>) run(Optional.empty()).get("missing")).isNotEmpty();
    }
    @Test void noGroupIsDeclared() throws Exception {
        source("ad", "active-directory", EntryResult.COMPLETE_ELIGIBLE, List.of(new EntryKey("dc=x", Kind.OBJECT, "ad.group")));
        Map<String, Object> r = run(Optional.of(declarations("[\"ad\"]", "[]")));
        System.out.println("REVC nogroup missing " + r.get("missing"));
        assertThat((List<?>) r.get("missing")).isNotEmpty();
    }
    @Test void theGroupOfAnotherDirectory() throws Exception {
        source("ad1", "active-directory", EntryResult.COMPLETE_ELIGIBLE, List.of(new EntryKey("dc=x", Kind.OBJECT, "ad.group")));
        source("ad2", "active-directory", EntryResult.COMPLETE_ELIGIBLE, List.of(new EntryKey("dc=y", Kind.OBJECT, "ad.group")));
        object("ad1", "ad.group", "11111111-1111-4111-8111-111111111111", "dc=x", "sam_account_name", "Admins");
        Map<String, Object> r = run(Optional.of(declarations("[\"ad1\", \"ad2\"]", "[{\"source\": \"ad1\", \"name\": \"Admins\", \"members\": []}]")));
        System.out.println("REVC othersource missing " + r.get("missing"));
        assertThat(r.get("missing").toString()).doesNotContain("not-current");
    }
    @Test void aNamelessGroup() throws Exception {
        source("ad", "active-directory", EntryResult.COMPLETE_ELIGIBLE, List.of(new EntryKey("dc=x", Kind.OBJECT, "ad.group")));
        object("ad", "ad.group", "11111111-1111-4111-8111-111111111111", "dc=x");
        System.out.println("REVC nameless " + run(Optional.of(declarations("[\"ad\"]", "[{\"source\": \"ad\", \"name\": \"Admins\", \"members\": []}]"))).get("missing"));
    }
    @Test void anUnseenMember() throws Exception {
        source("ad", "active-directory", EntryResult.COMPLETE_ELIGIBLE, List.of(new EntryKey("dc=x", Kind.OBJECT, "ad.group")));
        object("ad", "ad.group", "11111111-1111-4111-8111-111111111111", "dc=x", "sam_account_name", "Admins");
        rels.get("ad").add(new RelationshipState("ad", "ad.member-of", new EndpointState("ad.user", "22222222-2222-4222-8222-222222222222", false, null, null, RUN), new EndpointState("ad.group", "11111111-1111-4111-8111-111111111111", true, null, "dc=x", RUN),
                "dc=x", Applicability.CONTEMPORARY, List.of(), "PRESENT", new LatestObservation(RUN, RUN, Instant.EPOCH, Instant.EPOCH, List.of(), "0.3.0"), RUN, Instant.EPOCH, null, null, null, IdentityConfidence.CONFIRMED));
        Map<String, Object> r = run(Optional.of(declarations("[\"ad\"]", "[{\"source\": \"ad\", \"name\": \"Admins\", \"members\": []}]")));
        System.out.println("REVC unseen " + r.get("privileges") + " missing " + r.get("missing"));
        assertThat(r.toString()).contains("22222222-2222-4222-8222-222222222222");
    }
    @Test void aNameThatWritesALine() throws Exception {
        source("pg", "postgresql", EntryResult.COMPLETE_ELIGIBLE, List.of(new EntryKey("cluster", Kind.OBJECT, "pg.role")));
        object("pg", "pg.role", "20001", "cluster", "name", "x\npostgresql pg-superuser: pg.role innocent @ database-cluster\u001b[2J", "superuser", "true");
        String t = text(run(Optional.empty()));
        System.out.println("REVC text " + t.replace("\u001b", "<ESC>"));
        assertThat(t.lines().filter(l -> l.startsWith("postgresql ")).toList()).hasSize(1);
        assertThat(t).doesNotContain("\u001b");
    }
}
