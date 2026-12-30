package io.identivyr.app.core.projection;

import static io.identivyr.app.core.projection.ProjectionLab.grant;
import static org.assertj.core.api.Assertions.assertThat;

import io.identivyr.app.core.access.SourceLoader;
import io.identivyr.app.core.access.SourceLoader.Bounds;
import io.identivyr.app.core.access.SourceLoader.CoverageSummary;
import io.identivyr.app.core.access.SourceLoader.Load;
import io.identivyr.app.core.access.SourceLoader.Loaded;
import io.identivyr.app.core.access.SourceLoader.Refusal;
import io.identivyr.app.core.access.SourceLoader.Refused;
import io.identivyr.app.core.access.SourceLoader.SourceFacts;
import io.identivyr.app.core.persistence.PlatformTestDatabase;
import io.identivyr.app.core.projection.ProjectionLab.Run;
import io.identivyr.observation.CoverageStatus;
import io.identivyr.observation.projection.CurrentStateProjection;
import io.identivyr.observation.projection.CurrentStateProjection.ObjectKey;
import io.identivyr.observation.projection.Projection.CoverageEntryState;
import io.identivyr.observation.projection.Projection.EvidenceScope;
import io.identivyr.observation.projection.Projection.ObjectState;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.atomic.AtomicBoolean;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/** M2-1: the loader over the real projection, as the unmodified runtime role. */
class SourceLoaderIT {

    static final PlatformTestDatabase DB = PlatformTestDatabase.shared();
    static final String NS = "namespace:a";
    static final Bounds WIDE = new Bounds(5, 10_000, 1000, 500, Duration.ofMinutes(1));

    private static ProjectionLab k8s(String source) {
        return new ProjectionLab(DB).configure(source, "k8s-1", "kubernetes", "uid-a",
                grant(NS, List.of("k8s.role", "k8s.service-account"), List.of("k8s.binds-role")));
    }

    private static Run filled(ProjectionLab lab, String source, int accounts, int roles) {
        Run run = lab.run(source);
        for (int i = 0; i < roles; i++) {
            run.object(NS, "k8s.role", "role-" + i, "verbs", "get");
        }
        for (int i = 0; i < accounts; i++) {
            run.object(NS, "k8s.service-account", "sa-" + i);
            run.relationship(NS, "k8s.binds-role", "k8s.service-account", "sa-" + i, "k8s.role", "role-" + i % roles);
        }
        return run;
    }

    /** The projection of the lab at the lab's time, returning at most {@code cap} items per page. */
    private static Load load(ProjectionLab lab, Bounds bounds, int cap, String... sources) {
        JdbcCurrentStateProjection projection = lab.projection(new ProjectionProperties(null, cap, null));
        return new SourceLoader(projection, bounds).load(List.of(sources));
    }

    private static SourceFacts facts(Load load, String source) {
        assertThat(load).isInstanceOf(Loaded.class);
        return ((Loaded) load).sources().get(source);
    }

    @Test
    @DisplayName("The facts equal the projection read directly, also when the session shortens every page")
    void equalsTheProjection() {
        String s = ProjectionLab.key("load");
        ProjectionLab lab = k8s(s);
        filled(lab, s, 60, 20).publish();
        lab.advance(Duration.ofMinutes(5));
        filled(lab, s, 45, 20).publish();
        for (int cap : new int[] {7, 1000}) {
            SourceFacts f = facts(load(lab, WIDE, cap, s), s);
            assertThat(f.objects()).as("cap %s", cap).hasSize(80).containsExactlyElementsOf(lab.objects(s));
            assertThat(f.relationships()).hasSize(60).containsExactlyElementsOf(lab.relationships(s));
            assertThat(f.coverage()).containsExactlyElementsOf(lab.coverage(s));
            assertThat(f.state()).isEqualTo(lab.source(s));
            assertThat(f.summary()).isEqualTo(CoverageSummary.ENTRIES_READ);
        }
        Loaded loaded = (Loaded) load(lab, WIDE, 7, s);
        assertThat(loaded.context().evaluatedAt()).isEqualTo(lab.now);
        assertThat(loaded.context().epochs()).containsEntry(s, loaded.sources().get(s).state().epoch());
    }

    @Test
    @DisplayName("Keys that sort differently in Java and in the database are neither lost nor repeated, at every page size")
    void hardKeys() {
        String s = ProjectionLab.key("load-keys");
        ProjectionLab lab = k8s(s);
        List<String> ids = List.of("a", "B", "b", "A", "a-b", "a_b", "a.b", "ab", "a b", "Z", "z", "10", "9", "é", "e", "f",
                "ß", "ss", "\uFF5E", "\uD83D\uDE00", "system:x", "system.x", "SYSTEM:x");
        Run run = lab.run(s);
        for (String id : ids) {
            run.object(NS, "k8s.service-account", id).object(NS, "k8s.role", id);
            for (String to : List.of("a", "B", "é")) {
                run.relationship(NS, "k8s.binds-role", "k8s.service-account", id, "k8s.role", to);
            }
        }
        run.publish();
        for (int cap : new int[] {1, 2, 5, 1000}) {
            SourceFacts f = facts(load(lab, WIDE, cap, s), s);
            assertThat(f.objects()).as("cap %s", cap).hasSize(2 * ids.size()).doesNotHaveDuplicates();
            assertThat(f.objects().stream().filter(o -> o.type().equals("k8s.role")).map(ObjectState::nativeId))
                    .containsExactlyInAnyOrderElementsOf(ids);
            assertThat(f.relationships()).hasSize(3 * ids.size()).doesNotHaveDuplicates();
        }
    }

    @Test
    @DisplayName("One type of a source read in part is the same as in a full read, at every page size, with others before and after it")
    void onlyOneType() {
        String s = ProjectionLab.key("load-part");
        ProjectionLab lab = k8s(s).configure(s, "k8s-1", "kubernetes", "uid-a",
                grant(NS, List.of("k8s.role", "k8s.role-binding", "k8s.service-account"), List.of("k8s.binds-role")));
        filled(lab, s, 9, 4).publish();
        lab.advance(Duration.ofMinutes(5));
        Run second = filled(lab, s, 6, 4);
        for (String id : List.of("a", "B", "b", "10", "9", "é", "system:x")) {
            second.object(NS, "k8s.role-binding", id);
        }
        second.publish();
        SourceFacts whole = facts(load(lab, WIDE, 1000, s), s);
        for (int cap : new int[] {1, 2, 3, 7, 8, 1000}) {
            for (String type : List.of("k8s.role", "k8s.role-binding", "k8s.service-account", "k8s.pod")) {
                SourceFacts part = facts(new SourceLoader(lab.projection(new ProjectionProperties(null, cap, null)), WIDE)
                        .load(List.of(), Map.of(s, type)), s);
                assertThat(part.objects()).as("%s, cap %s", type, cap).hasSize(switch (type) {
                    case "k8s.role" -> 4;
                    case "k8s.role-binding" -> 7;
                    case "k8s.service-account" -> 9;
                    default -> 0;
                }).containsExactlyElementsOf(whole.objects().stream().filter(o -> o.type().equals(type)).toList());
                assertThat(part.relationships()).isEmpty();
                assertThat(part.coverage()).isEqualTo(whole.coverage());
                assertThat(part.state()).isEqualTo(whole.state());
            }
        }
    }

    @Test
    @DisplayName("Several sources in one load; the bound holds over all of them, exactly")
    void severalSources() {
        String a = ProjectionLab.key("load-a");
        String b = ProjectionLab.key("load-b");
        ProjectionLab lab = k8s(a).configure(b, "k8s-2", "kubernetes", "uid-b",
                grant(NS, List.of("k8s.role", "k8s.service-account"), List.of("k8s.binds-role")));
        filled(lab, a, 10, 5).publish();
        filled(lab, b, 3, 2).publish();
        int items = 10 + 5 + 10 + 3 + 2 + 3;
        Load exact = load(lab, new Bounds(2, items, 1000, 4, Duration.ofMinutes(1)), 500, a, b);
        assertThat(facts(exact, a).objects()).hasSize(15);
        assertThat(facts(exact, b).relationships()).hasSize(3);
        Bounds below = new Bounds(2, items - 1, 1000, 4, Duration.ofMinutes(1));
        assertThat(load(lab, below, 500, a, b)).isEqualTo(new Refused(Refusal.TOO_MANY_ITEMS, b, below));
    }

    @Test
    @DisplayName("Unknown, never discovered, empty and incomplete sources give four different answers")
    void absentEmptyIncomplete() {
        String s = ProjectionLab.key("load-empty");
        ProjectionLab lab = k8s(s);
        assertThat(load(lab, WIDE, 500, s + "-missing")).isEqualTo(new Refused(Refusal.UNKNOWN_SOURCE, s + "-missing", WIDE));
        assertThat(facts(load(lab, WIDE, 500, s), s).summary()).as("configured, never discovered").isEqualTo(CoverageSummary.ENTRIES_NOT_ALL_READ);
        lab.run(s).publish();
        assertThat(facts(load(lab, WIDE, 500, s), s).summary()).as("discovered, nothing there").isEqualTo(CoverageSummary.ENTRIES_READ_NO_ITEMS);
        lab.advance(Duration.ofMinutes(5));
        lab.run(s).object(NS, "k8s.role", "r").status(NS, "k8s.role", CoverageStatus.PARTIAL).publish();
        SourceFacts partial = facts(load(lab, WIDE, 500, s), s);
        assertThat(partial.summary()).isEqualTo(CoverageSummary.ENTRIES_NOT_ALL_READ);
        assertThat(partial.objects()).extracting(ObjectState::nativeId).containsExactly("r");
    }

    @Test
    @DisplayName("Every covered entry carries its consistency scope: one per entry, per database or per run, never across runs")
    void consistencyScopes() {
        String k = ProjectionLab.key("scope-k8s");
        String p = ProjectionLab.key("scope-pg");
        String d = ProjectionLab.key("scope-ad");
        ProjectionLab lab = k8s(k)
                .configure(p, "pg-1", "postgresql", "pg-id", grant("cluster", List.of("pg.role"), List.of()),
                        grant("database:app", List.of("pg.schema"), List.of()),
                        grant("schema:app.public", List.of("pg.table"), List.of()))
                .configure(d, "ad-1", "active-directory", "ad-id", grant("subtree:ou=a,dc=lab", List.of("ad.user"), List.of()),
                        grant("subtree:ou=b,dc=lab", List.of("ad.group"), List.of()));
        assertThat(facts(load(lab, WIDE, 500, k), k).coverage()).isNotEmpty()
                .allSatisfy(e -> assertThat(e.scope()).as("never covered").isNull());
        Run run = lab.run(k);
        run.publish();
        lab.run(p).publish();
        lab.run(d).publish();
        Load load = load(lab, WIDE, 500, k, p, d);
        List<EvidenceScope> perEntry = facts(load, k).coverage().stream().map(CoverageEntryState::scope).toList();
        assertThat(perEntry).hasSize(3).doesNotHaveDuplicates().allSatisfy(x -> assertThat(x.runId()).isEqualTo(run.id.value()));
        assertThat(scope(load, p, "pg.schema")).isEqualTo(scope(load, p, "pg.table")).isNotEqualTo(scope(load, p, "pg.role"));
        assertThat(scope(load, d, "ad.user")).isEqualTo(scope(load, d, "ad.group"));

        EvidenceScope before = scope(load, d, "ad.group");
        lab.advance(Duration.ofMinutes(5));
        lab.run(d).boundary("subtree:ou=a,dc=lab ad.user").publish();
        Load later = load(lab, WIDE, 500, d);
        assertThat(scope(later, d, "ad.group")).as("still covered by the first run").isEqualTo(before);
        assertThat(scope(later, d, "ad.user")).as("another run, another scope").isNotEqualTo(before);
    }

    private static EvidenceScope scope(Load load, String source, String type) {
        return facts(load, source).coverage().stream().filter(e -> e.entry().type().equals(type)).findFirst().orElseThrow()
                .scope();
    }

    @Test
    @DisplayName("A load sees one snapshot while publications run: every item comes from the same generation")
    void oneSnapshot() throws Exception {
        String s = ProjectionLab.key("load-conc");
        ProjectionLab lab = k8s(s);
        generation(lab, s, 0);
        CurrentStateProjection projection = lab.projection(new ProjectionProperties(null, 40, null));
        AtomicBoolean done = new AtomicBoolean();
        List<String> violations = new ArrayList<>();
        int loads = 0;
        UUID first = lab.source(s).latestPublished().runId();
        ExecutorService publisher = Executors.newSingleThreadExecutor();
        try {
            Future<?> writes = publisher.submit(() -> {
                try {
                    for (int g = 1; g <= 10; g++) {
                        lab.advance(Duration.ofSeconds(10));
                        generation(lab, s, g);
                    }
                } finally {
                    done.set(true);
                }
            });
            SourceLoader loader = new SourceLoader(projection, WIDE);
            while (!done.get()) {
                SourceFacts f = facts(loader.load(List.of(s)), s);
                loads++;
                UUID run = f.state().latestPublished().runId();
                if (f.objects().size() != 200 || !f.objects().stream().allMatch(o -> o.latestObservation().runId().equals(run))) {
                    violations.add(run + " " + f.objects().size());
                }
            }
            writes.get();
        } finally {
            publisher.shutdownNow();
        }
        assertThat(violations).isEmpty();
        assertThat(loads).isGreaterThan(1);
        assertThat(lab.source(s).latestPublished().runId()).isNotEqualTo(first);
    }

    private static void generation(ProjectionLab lab, String s, int g) {
        Run run = lab.run(s);
        for (int i = 0; i < 200; i++) {
            run.object(NS, "k8s.role", "role-" + i, "generation", String.valueOf(g));
        }
        run.publish();
    }

    @Test
    @DisplayName("The pages do not depend on a new session: a publication between two loads changes the epoch")
    void epochChanges() {
        String s = ProjectionLab.key("load-epoch");
        ProjectionLab lab = k8s(s);
        filled(lab, s, 3, 2).publish();
        String before = ((Loaded) load(lab, WIDE, 500, s)).context().epochs().get(s);
        assertThat(((Loaded) load(lab, WIDE, 500, s)).context().epochs()).containsEntry(s, before);
        lab.advance(Duration.ofMinutes(1));
        filled(lab, s, 3, 2).publish();
        assertThat(((Loaded) load(lab, WIDE, 500, s)).context().epochs().get(s)).isNotEqualTo(before);
        assertThat(lab.<List<ObjectState>>read(x -> x.objects(s, Optional.of(new ObjectKey("k8s.role", "role-0")), 1)))
                .extracting(ObjectState::nativeId).containsExactly("role-1");
    }
}
