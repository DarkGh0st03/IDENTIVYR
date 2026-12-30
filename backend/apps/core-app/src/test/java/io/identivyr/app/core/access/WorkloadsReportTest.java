package io.identivyr.app.core.access;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.identivyr.access.EvaluationRefusedException;
import io.identivyr.app.core.access.SourceLoader.Bounds;
import io.identivyr.app.core.access.WorkloadsReport.Options;
import io.identivyr.governance.Declarations;
import io.identivyr.observation.projection.CurrentStateProjection;
import io.identivyr.observation.projection.CurrentStateProjection.ObjectKey;
import io.identivyr.observation.projection.CurrentStateProjection.ProjectionSession;
import io.identivyr.observation.projection.Projection.Applicability;
import io.identivyr.observation.projection.Projection.CoverageEntryState;
import io.identivyr.observation.projection.Projection.EntryResult;
import io.identivyr.observation.projection.Projection.EvaluationContext;
import io.identivyr.observation.projection.Projection.FactVersion;
import io.identivyr.observation.projection.Projection.Freshness;
import io.identivyr.observation.projection.Projection.FreshnessState;
import io.identivyr.observation.projection.Projection.IdentityConfidence;
import io.identivyr.observation.projection.Projection.LatestObservation;
import io.identivyr.observation.projection.Projection.ObjectState;
import io.identivyr.observation.projection.Projection.SourceState;
import io.identivyr.observation.projection.ProjectionEvidence.EntryKey;
import io.identivyr.observation.projection.ProjectionEvidence.Kind;
import java.lang.reflect.Proxy;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.TreeMap;
import java.util.UUID;
import org.junit.jupiter.api.Test;

/** The document and the text of workloads-report, over a projection held in memory. */
class WorkloadsReportTest {

    private static final String P = "--identivyr.workloads-report.";
    private static final UUID RUN = new UUID(1, 1);
    private final Map<String, SourceState> sources = new TreeMap<>();
    private final Map<String, List<ObjectState>> objects = new TreeMap<>();
    private final Map<String, List<CoverageEntryState>> coverage = new TreeMap<>();

    private void source(String key, String type) {
        sources.put(key, new SourceState(key, true, null, type, List.of(), null, null, null, null, null, null, null, List.of(), 0, false, null, List.of(),
                IdentityConfidence.CONFIRMED, List.of(), null, null, List.of(), "e1"));
        objects.put(key, new ArrayList<>());
        coverage.put(key, new ArrayList<>());
    }

    private void entry(String source, String partition, String type, EntryResult result) {
        coverage.get(source).add(new CoverageEntryState(new EntryKey(partition, Kind.OBJECT, type), true, true, result, null, null, null, null, null,
                new Freshness(FreshnessState.FRESH, null, null, null, Duration.ofHours(1)), List.of(), null));
    }

    private void object(String source, String type, String id, String partition, String... f) {
        Map<String, String> facts = new TreeMap<>();
        for (int i = 0; i < f.length; i += 2) {
            facts.put(f[i], f[i + 1]);
        }
        objects.get(source).add(new ObjectState(source, type, id, partition, Applicability.UNCERTAIN, List.of(), "OBSERVED",
                new FactVersion(1, RUN, RUN, Instant.EPOCH, facts), new LatestObservation(RUN, RUN, Instant.EPOCH, Instant.EPOCH, List.of()), RUN,
                Instant.EPOCH, null, null, IdentityConfidence.CONFIRMED));
        objects.get(source).sort(java.util.Comparator.comparing(o -> o.type() + "\0" + o.nativeId()));
    }

    /** A cluster where web runs as builder and cites the secret db, and a database. */
    private void lab() {
        source("k8s", "kubernetes");
        for (String t : List.of("k8s.service-account", "k8s.workload", "k8s.workload-reference")) {
            entry("k8s", "namespace:app", t, EntryResult.COMPLETE_NOT_ELIGIBLE);
        }
        object("k8s", "k8s.namespace", "ns-1", "namespace:app", "name", "app");
        object("k8s", "k8s.service-account", "sa-1", "namespace:app", "namespace", "app", "name", "builder");
        object("k8s", "k8s.service-account", "sa-2", "namespace:app", "namespace", "app", "name", "spare");
        object("k8s", "k8s.workload", "d-1", "namespace:app", "namespace", "app", "kind", "Deployment", "name", "web", "service_account", "builder",
                "host_path", "true");
        object("k8s", "k8s.workload-reference", "d-1:x", "namespace:app", "namespace", "app", "kind", "Secret", "name", "db", "ways", "[\"env\"]");
        source("pg", "postgresql");
        for (String t : List.of("pg.database", "pg.schema", "pg.relation")) {
            entry("pg", "database:app", t, EntryResult.COMPLETE_ELIGIBLE);
        }
        object("pg", "pg.database", "1", "cluster", "name", "app");
        object("pg", "pg.schema", "2", "database:app", "database", "app", "name", "s");
        object("pg", "pg.relation", "3", "database:app", "database", "app", "schema", "s", "name", "people");
        object("pg", "pg.relation", "4", "database:app", "database", "app", "schema", "s", "name", "other");
    }

    private Map<String, Object> run(Optional<Declarations> d, String... args) {
        ProjectionSession session = (ProjectionSession) Proxy.newProxyInstance(getClass().getClassLoader(), new Class<?>[] {ProjectionSession.class},
                (p, m, a) -> switch (m.getName()) {
                    case "context" -> new EvaluationContext(Instant.EPOCH, "cfg", Map.of());
                    case "sources" -> List.copyOf(sources.values());
                    case "source" -> Optional.ofNullable(sources.get(a[0]));
                    case "coverage" -> coverage.get(a[0]);
                    case "objects" -> {
                        String after = ((Optional<?>) a[1]).map(k -> ((ObjectKey) k).type() + "\0" + ((ObjectKey) k).nativeId()).orElse("");
                        yield objects.get(a[0]).stream().filter(o -> (o.type() + "\0" + o.nativeId()).compareTo(after) > 0).limit((int) a[2]).toList();
                    }
                    default -> throw new AssertionError(m.getName());
                });
        CurrentStateProjection projection = new CurrentStateProjection() {
            @Override
            public <T> T read(Reader<T> r) {
                return r.read(session);
            }
        };
        return WorkloadsReport.report(projection, new SourceLoader(projection, new Bounds(10, 200_000, 1000, 500, Duration.ofMinutes(1))),
                Options.of(args), d);
    }

    private static Optional<Declarations> declarations(String resources) {
        return Optional.of(DeclarationsFile.decode(("""
                {"schema": "identivyr.governance-declarations/v1", "id": "x", "version": 1, "people": "hr", "directories": [], "clusters": ["k8s"],
                 "nonHumanOwners": [], "roleBindings": [], "privilegedGroups": [], "exceptions": [],
                 "databaseServers": [{"source": "pg", "personalRoles": []}], "resources": [%s]}""").formatted(resources).getBytes(StandardCharsets.UTF_8)));
    }

    @SuppressWarnings("unchecked")
    private static List<Map<String, Object>> rows(Map<String, Object> report, String key) {
        return (List<Map<String, Object>>) report.get(key);
    }

    private static Map<String, Object> row(Map<String, Object> report, String key, String name) {
        return rows(report, key).stream().filter(r -> name.equals(r.get("name"))).findFirst().orElseThrow();
    }

    @Test
    void whoRunsAsEachAccountAndWhatItDependsOn() {
        lab();
        Map<String, Object> r = run(Optional.empty());
        assertThat(rows(r, "missing")).isEmpty();
        Map<String, Object> builder = row(r, "service_accounts", "builder");
        assertThat(builder).containsEntry("conclusion", "workloads-observed").containsEntry("id", "sa-1")
                .containsEntry("depends_on", List.of(Map.of("type", "Secret", "name", "db")));
        assertThat(rows(builder, "workloads")).singleElement().satisfies(w -> assertThat(w).containsEntry("name", "web").containsEntry("token", "mounted")
                .containsEntry("state", "running").containsEntry("mounts_a_path_of_the_node", true).doesNotContainKeys("a_pod_cites_more", "controller_kind"));
        assertThat(row(r, "service_accounts", "spare")).containsEntry("conclusion", "none-observed").containsEntry("workloads", List.of());
        List<String> keys = new ArrayList<>(r.keySet());
        assertThat(keys.indexOf("missing")).isLessThan(keys.indexOf("service_accounts"));
        assertThat(r.toString()).doesNotContain("unused");
    }

    @Test
    void whatTheReadingLacksIsSaidOnTheWorkload() {
        lab();
        object("k8s", "k8s.workload", "d-2", "namespace:app", "namespace", "app", "kind", "Deployment", "name", "half-read", "service_account", "builder",
                "citations_incomplete", "true");
        object("k8s", "k8s.workload", "d-3", "namespace:app", "namespace", "app", "kind", "Deployment", "name", "changed", "service_account", "builder",
                "pods_differ", "true");
        object("k8s", "k8s.workload", "d-4", "namespace:app", "namespace", "app", "kind", "Deployment", "name", "keeps", "service_account", "builder",
                "automount", "false", "pods_account_volume", "true");
        List<Map<String, Object>> workloads = rows(row(run(Optional.empty()), "service_accounts", "builder"), "workloads");
        assertThat(workloads).filteredOn(w -> w.containsKey("citations_incomplete")).extracting(w -> w.get("name")).containsExactly("half-read");
        assertThat(workloads).filteredOn(w -> w.containsKey("a_pod_cites_more")).extracting(w -> w.get("name")).containsExactly("changed");
        assertThat(workloads).filteredOn(w -> w.containsKey("a_pod_still_mounts_the_token")).singleElement()
                .satisfies(w -> assertThat(w).containsEntry("name", "keeps").containsEntry("token", "not-mounted"));
    }

    @Test
    void whatADatabaseNoLongerHasIsNotCounted() {
        lab();
        ObjectState o = objects.get("pg").stream().filter(x -> x.nativeId().equals("4")).findFirst().orElseThrow();
        objects.get("pg").set(objects.get("pg").indexOf(o), new ObjectState(o.source(), o.type(), o.nativeId(), o.partition(), Applicability.HISTORICAL_ONLY, List.of(), "OBSERVED",
                o.applicableVersion(), o.latestObservation(), RUN, Instant.EPOCH, null, null, IdentityConfidence.CONFIRMED));
        assertThat(run(Optional.empty()).get("resource_counts").toString()).contains("pg.relation=1");
    }

    @Test
    void natureComesFromTheTypeAndClassFromTheDeclarations() {
        lab();
        Map<String, Object> none = run(Optional.empty());
        assertThat(none.get("declarations")).isNull();
        assertThat(rows(none, "resources")).extracting(x -> x.get("name")).containsExactly("app", "db", "app", "s");
        assertThat(rows(none, "resources")).allSatisfy(x -> assertThat(x.get("classes")).isEqualTo(List.of("not-declared")));
        assertThat(row(none, "resources", "db")).containsEntry("nature", "credential-or-secret").containsEntry("evidence", "cited");
        assertThat(row(none, "resources", "s")).containsEntry("nature", "database-schema").containsEntry("evidence", "observed");
        assertThat(none.get("resource_counts")).isEqualTo(Map.of("credential-or-secret", Map.of("Secret", 1), "namespace", Map.of("k8s.namespace", 1),
                "database", Map.of("pg.database", 1), "database-schema", Map.of("pg.schema", 1), "database-relation", Map.of("pg.relation", 2)));

        Map<String, Object> r = run(declarations("""
                {"source": "k8s", "type": "Secret", "namespace": "app", "name": "db", "classes": ["personal-data", "critical"]},
                {"source": "k8s", "type": "Secret", "namespace": "app", "name": "nobody", "classes": ["critical"]},
                {"source": "k8s", "type": "Secret", "namespace": "far", "name": "db", "classes": ["critical"]},
                {"source": "k8s", "type": "k8s.namespace", "name": "far", "classes": ["critical"]},
                {"source": "pg", "type": "pg.relation", "database": "app", "schema": "s", "name": "people", "classes": ["personal-data"]},
                {"source": "pg", "type": "pg.relation", "database": "app", "schema": "t", "name": "people", "classes": ["personal-data"]}"""));
        assertThat(row(r, "resources", "db")).containsEntry("classes", List.of("critical", "personal-data"));
        assertThat(row(r, "resources", "people")).containsEntry("place", List.of("app", "s"));
        assertThat(rows(r, "resources")).noneMatch(x -> "other".equals(x.get("name")));
        assertThat(rows(r, "declared_resources_not_matched")).extracting(x -> x.get("name") + " " + x.get("reasons")).containsExactly(
                "nobody [no-observed-workload-cites-it]", "db [citations-not-read-whole-and-recently]", "far [not-among-what-was-read]",
                "people [not-among-what-was-read]");
    }

    @Test
    void whatWasNotReadIsSaid() {
        assertThat(rows(run(Optional.empty()), "missing")).extracting(m -> m.get("reason")).containsExactly("no-source-read");
        lab();
        coverage.get("k8s").clear();
        coverage.get("pg").clear();
        assertThat(rows(run(Optional.empty()), "missing")).extracting(m -> m.get("source") + " " + m.get("reason"))
                .containsExactly("k8s source-never-read", "pg source-never-read");
        entry("k8s", "namespace:app", "k8s.service-account", EntryResult.FAILED);
        entry("k8s", "namespace:app", "k8s.workload-reference", EntryResult.PARTIAL);
        entry("pg", "database:app", "pg.relation", EntryResult.ABANDONED_RUN);
        entry("pg", "database:app", "pg.role", EntryResult.FAILED);
        assertThat(rows(run(Optional.empty()), "missing")).extracting(m -> m.get("partition") + " " + m.get("reason"))
                .containsExactly("namespace:app service-accounts-not-read", "namespace:app workloads-not-asked", "namespace:app citations-in-part",
                        "database:app database-relation-not-read");
        // A declared source that no discovery knows.
        sources.remove("pg");
        assertThat(rows(run(declarations("{\"source\": \"pg\", \"type\": \"pg.database\", \"name\": \"app\", \"classes\": [\"ordinary\"]}")),
                "declared_resources_not_matched")).singleElement().satisfies(x -> assertThat(x).containsEntry("reasons", List.of("source-not-read")));
    }

    @Test
    void theSourceFilterLeavesTheRestOut() {
        lab();
        Map<String, Object> r = run(declarations("{\"source\": \"pg\", \"type\": \"pg.database\", \"name\": \"no\", \"classes\": [\"ordinary\"]}"), P + "source=k8s");
        assertThat(rows(r, "sources")).extracting(s -> s.get("source")).containsExactly("k8s");
        assertThat(rows(r, "declared_resources_not_matched")).isEmpty();
        assertThatThrownBy(() -> run(Optional.empty(), P + "source=other")).isInstanceOf(EvaluationRefusedException.class)
                .hasMessageContaining("unknown-or-not-a-source-with-resources");
        source("ad", "active-directory");
        assertThatThrownBy(() -> run(Optional.empty(), P + "source=ad")).isInstanceOf(EvaluationRefusedException.class);
    }

    @Test
    void theLimitOfLinesRefusesAndDoesNotCut() {
        source("pg", "postgresql");
        entry("pg", "cluster", "pg.database", EntryResult.COMPLETE_ELIGIBLE);
        // One line is the source's.
        for (int i = 0; i < WorkloadsReport.MAX_ROWS - 1; i++) {
            objects.get("pg").add(new ObjectState("pg", "pg.database", "%06d".formatted(i), "cluster", Applicability.CONTEMPORARY, List.of(), "OBSERVED",
                    new FactVersion(1, RUN, RUN, Instant.EPOCH, Map.of("name", "d" + i)), null, RUN, Instant.EPOCH, null, null, IdentityConfidence.CONFIRMED));
        }
        assertThat(rows(run(Optional.empty()), "resources")).hasSize(WorkloadsReport.MAX_ROWS - 1);
        object("pg", "pg.database", "last", "cluster", "name", "last");
        assertThatThrownBy(() -> run(Optional.empty())).isInstanceOf(EvaluationRefusedException.class)
                .hasMessageContaining("too-many-rows-use-source-to-narrow");
    }

    @Test
    void theTextSaysTheSameAndNoNameWritesALine() {
        lab();
        object("k8s", "k8s.service-account", "sa-3", "namespace:app", "namespace", "app", "name", "x\nservice account k8s/app/forged: none-observed\u001b[2J");
        String text = WorkloadsText.of(run(declarations("{\"source\": \"k8s\", \"type\": \"Secret\", \"namespace\": \"app\", \"name\": \"db\", \"classes\": [\"critical\"]}")));
        assertThat(text).contains("service account k8s/app/builder: workloads-observed\n  Deployment web: running, token mounted, mounts a path of the node, observed 1970",
                "  depends on Secret db", "resource Secret k8s/app/db: credential-or-secret, critical, cited\n  cited by Deployment web (running, as builder) by env",
                "count database-relation pg.relation: 2");
        assertThat(text.lines().filter(l -> l.startsWith("service account "))).hasSize(3);
        assertThat(text).doesNotContain("\u001b", "null");
    }

    @Test
    void optionsThatAreNotUnderstoodAreRefused() {
        // Refused before Spring starts: no database is needed.
        assertThat(WorkloadsReport.run(new String[] {P + "format=xml"}, Map.of())).isEqualTo(3);
        assertThat(Options.of(new String[] {P + "format=text", "--spring.datasource.url=x"}).text()).isTrue();
        assertThat(Options.of(new String[] {}).text()).isFalse();
        for (String bad : List.of(P + "format=xml", P + "format", P + "source=", P + "sources=x", "--identivyr.workload-report.source=x", "source=k8s", "--x")) {
            assertThatThrownBy(() -> Options.of(new String[] {bad})).as(bad).isInstanceOf(EvaluationRefusedException.class);
        }
        assertThatThrownBy(() -> Options.of(new String[] {P + "source=a", P + "source=b"})).isInstanceOf(EvaluationRefusedException.class);
    }
}
