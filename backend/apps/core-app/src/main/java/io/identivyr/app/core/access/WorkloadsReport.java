package io.identivyr.app.core.access;

import io.identivyr.access.EvaluationRefusedException;
import io.identivyr.access.kubernetes.KubernetesWorkloads;
import io.identivyr.access.kubernetes.KubernetesWorkloads.Account;
import io.identivyr.access.kubernetes.KubernetesWorkloads.Citation;
import io.identivyr.access.kubernetes.KubernetesWorkloads.Cited;
import io.identivyr.access.kubernetes.KubernetesWorkloads.Place;
import io.identivyr.access.kubernetes.KubernetesWorkloads.Reading;
import io.identivyr.access.kubernetes.KubernetesWorkloads.Workload;
import io.identivyr.app.core.access.SourceLoader.Load;
import io.identivyr.app.core.access.SourceLoader.Loaded;
import io.identivyr.app.core.access.SourceLoader.Refused;
import io.identivyr.app.core.access.SourceLoader.SourceFacts;
import io.identivyr.app.core.command.ReportOutput;
import io.identivyr.app.core.observation.ObservationIngestProperties;
import io.identivyr.app.core.projection.ProjectionProperties;
import io.identivyr.governance.Declarations;
import io.identivyr.governance.DeclaredResource;
import io.identivyr.governance.InvalidDeclarationsException;
import io.identivyr.observation.projection.CurrentStateProjection;
import io.identivyr.observation.projection.CurrentStateProjection.ProjectionSession;
import io.identivyr.observation.projection.Projection.Applicability;
import io.identivyr.observation.projection.Projection.CoverageEntryState;
import io.identivyr.observation.projection.Projection.ObjectState;
import io.identivyr.observation.projection.Projection.SourceState;
import io.identivyr.platform.security.commands.CommandEvent;
import io.identivyr.platform.security.commands.CommandEvent.WhenStopped;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Comparator;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.SortedSet;
import java.util.TreeMap;
import java.util.TreeSet;
import org.springframework.boot.WebApplicationType;
import org.springframework.boot.builder.SpringApplicationBuilder;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.ConfigurableApplicationContext;
import org.springframework.context.annotation.Import;
import tools.jackson.core.json.JsonWriteFeature;
import tools.jackson.databind.json.JsonMapper;

/**
 * The {@code workloads-report} command (FR-010, FR-027, FR-032): which Kubernetes workloads run as each service account,
 * whether its token is mounted, which objects they cite, and of what nature and class every resource is. It reads the
 * last discoveries, writes nothing to the database and exits.
 *
 * <p>The nature of a resource is fixed by its type. Its class is what the optional part {@code resources} of the
 * declarations says, never a guess from its name. Options, as arguments: {@code --identivyr.workloads-report.format=json|text}
 * and {@code .source=<key>}. The document goes to {@code IDENTIVYR_WORKLOADS_REPORT} or to standard output.
 *
 * <p>Exit codes: 0 written, even when nothing was read; 3 refused, with the reason on standard error and no report; 1 failed.
 */
public final class WorkloadsReport {

    private static final String PREFIX = "--identivyr.workloads-report.";
    private static final String DECLARATIONS = "IDENTIVYR_GOVERNANCE_DECLARATIONS";
    /** How many lines a report may have; with one more it is refused, never cut. */
    static final int MAX_ROWS = 50_000;
    private static final String KUBERNETES = "kubernetes";
    private static final String POSTGRESQL = "postgresql";

    private static final Set<String> DATABASE_TYPES = Set.of("pg.database", "pg.schema", "pg.relation");

    /** What a resource is, by its type alone. */
    static final Map<String, String> NATURE = Map.of(
            "Secret", "credential-or-secret",
            "ConfigMap", "configuration",
            "PersistentVolumeClaim", "stored-data",
            "PersistentVolumeClaimTemplate", "stored-data",
            "k8s.namespace", "namespace",
            "pg.database", "database",
            "pg.schema", "database-schema",
            "pg.relation", "database-relation");

    static final List<String> LIMITS = List.of(
            "'none-observed' means that no observed workload runs as the account, not that nobody uses it: its token also works outside "
                    + "the cluster, and a pod that starts and ends between two discoveries is not seen",
            "a citation is what a workload names; that the object exists was not observed, and its content is never read",
            "a pod with a controller that was read is not listed; whoever creates a pod writes that reference, and one that names a real "
                    + "replica set of the same account is not told apart",
            "of the earlier revisions of a deployment only the account is read, not what they cite",
            "nature comes from the type alone; class is what somebody declared, and nobody verified it",
            "the relations of a database are counted, and listed only if a class is declared",
            "each line says when it was observed; the reading leaves no audit trace");

    private WorkloadsReport() {
    }

    record Options(boolean text, Optional<String> source, String[] rest) {

        /** An option that is not understood is refused: ignored, it would give another report than the one asked for. */
        static Options of(String[] args) {
            Map<String, String> own = new TreeMap<>();
            List<String> rest = new ArrayList<>();
            for (String arg : args) {
                int end = arg.indexOf('=');
                String name = end < 0 ? arg : arg.substring(0, end);
                if (name.equals(PREFIX + "format") || name.equals(PREFIX + "source")) {
                    if (end < 0 || arg.substring(end + 1).isBlank() || own.put(name, arg.substring(end + 1)) != null) {
                        throw new EvaluationRefusedException("option-not-valid");
                    }
                } else if (!name.startsWith("--") || !name.contains(".") || meantForThis(name)) {
                    throw new EvaluationRefusedException("option-not-valid");
                } else {
                    rest.add(arg);
                }
            }
            boolean text = switch (own.getOrDefault(PREFIX + "format", "json")) {
                case "json" -> false;
                case "text" -> true;
                default -> throw new EvaluationRefusedException("option-not-valid");
            };
            return new Options(text, Optional.ofNullable(own.get(PREFIX + "source")), rest.toArray(String[]::new));
        }
    }

    /** Spring would not find the setting, and would not say so. */
    private static boolean meantForThis(String name) {
        String letters = name.toLowerCase(Locale.ROOT).replaceAll("[-_]", "");
        return letters.startsWith("identivyr.workload") || letters.contains("workloadsreport");
    }

    @EnableConfigurationProperties({ObservationIngestProperties.class, ProjectionProperties.class, SourceLoadingProperties.class})
    @Import(PrivilegedReport.ReportConfiguration.class)
    static class ReportConfiguration {
    }

    public static int run(String[] args, Map<String, String> environment) {
        return CommandEvent.record(WorkloadsReport.class, "identivyr-core", "workloads-report", WhenStopped.SAY_SO, System.err,
                event -> run(args, environment, event));
    }

    private static int run(String[] args, Map<String, String> environment, CommandEvent event) {
        try {
            Options options = Options.of(args);
            String file = environment.get(DECLARATIONS);
            Optional<Declarations> declarations = file == null || file.isBlank() ? Optional.empty()
                    : Optional.of(DeclarationsFile.read(Path.of(file)));
            try (ConfigurableApplicationContext context = new SpringApplicationBuilder(ReportConfiguration.class)
                    .web(WebApplicationType.NONE)
                    .properties("spring.main.banner-mode=off", "logging.level.root=WARN")
                    .run(options.rest())) {
                Map<String, Object> report = report(context.getBean(CurrentStateProjection.class), context.getBean(SourceLoader.class),
                        options, declarations);
                byte[] out = options.text() ? WorkloadsText.of(report).getBytes(StandardCharsets.UTF_8)
                        : JsonMapper.builder().enable(JsonWriteFeature.ESCAPE_NON_ASCII).build().writeValueAsBytes(report);
                ReportOutput.write(out, environment.get("IDENTIVYR_WORKLOADS_REPORT"));
                return 0;
            }
        } catch (InvalidDeclarationsException e) {
            event.reason("declarations-invalid"); // The message can repeat what the file says.
            return refused("declarations " + e.getMessage());
        } catch (EvaluationRefusedException e) {
            event.reason(e.bound());
            return refused(e.bound());
        } catch (IOException | RuntimeException e) {
            System.err.println("workloads-report failed: " + e.getClass().getSimpleName());
            event.failed(e).reason("command-failed");
            return 1;
        }
    }

    private static int refused(String reason) {
        System.err.println("workloads-report refused: " + reason);
        return 3;
    }

    /** What is written, and how many lines it may still have. */
    private static final class Rows {
        final List<Map<String, Object>> sources = new ArrayList<>();
        final List<Map<String, Object>> missing = new ArrayList<>();
        final List<Map<String, Object>> accounts = new ArrayList<>();
        final List<Map<String, Object>> resources = new ArrayList<>();
        final List<Map<String, Object>> unmatched = new ArrayList<>();
        final Map<String, Map<String, Integer>> counts = new TreeMap<>();
        private int used;

        void add(List<Map<String, Object>> to, Map<String, Object> row, int lines) {
            used += lines;
            if (used > MAX_ROWS) {
                throw new EvaluationRefusedException("too-many-rows-use-source-to-narrow");
            }
            to.add(row);
        }

        void miss(String source, String partition, String reason) {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("source", source);
            put(m, "partition", partition);
            m.put("reason", reason);
            add(missing, m, 1);
        }

        void count(String nature, String type) {
            counts.computeIfAbsent(nature, n -> new TreeMap<>()).merge(type, 1, Integer::sum);
        }
    }

    /** The whole report as a document, or a refusal thrown as {@link EvaluationRefusedException}. */
    static Map<String, Object> report(CurrentStateProjection projection, SourceLoader loader, Options options, Optional<Declarations> declarations) {
        List<DeclaredResource> declared = declarations.map(Declarations::resources).orElse(List.of()).stream()
                .filter(r -> options.source().isEmpty() || options.source().get().equals(r.source())).toList();
        Map<String, SourceState> known = new TreeMap<>();
        projection.read(ProjectionSession::sources).stream()
                .filter(s -> KUBERNETES.equals(s.connectorType()) || POSTGRESQL.equals(s.connectorType()))
                .filter(s -> options.source().isEmpty() || options.source().get().equals(s.source()))
                .forEach(s -> known.put(s.source(), s));
        if (options.source().isPresent() && known.isEmpty()) {
            throw new EvaluationRefusedException("unknown-or-not-a-source-with-resources");
        }
        Rows rows = new Rows();
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("report", "workloads-report/1");
        options.source().ifPresent(v -> out.put("source_filter", v));
        out.put("limits", LIMITS);
        if (known.isEmpty()) {
            rows.miss(null, null, "no-source-read");
        } else {
            Map<String, SortedSet<String>> types = new TreeMap<>();
            known.values().forEach(s -> types.put(s.source(), new TreeSet<>(KUBERNETES.equals(s.connectorType()) ? KubernetesWorkloads.TYPES
                    : DATABASE_TYPES)));
            Load load = loader.loadTypes(types);
            if (load instanceof Refused r) {
                throw new EvaluationRefusedException(r.reason() == SourceLoader.Refusal.TOO_MANY_SOURCES || r.reason() == SourceLoader.Refusal.TOO_MANY_ITEMS
                        ? "too-many-items-use-source-to-narrow" : code(r.reason()));
            }
            Loaded loaded = (Loaded) load;
            out.put("evaluated_at", loaded.context().evaluatedAt().toString());
            loaded.sources().values().forEach(s -> {
                Map<ResourceName, DeclaredResource> classes = new LinkedHashMap<>();
                declared.stream().filter(d -> d.source().equals(s.state().source()))
                        .forEach(d -> classes.put(new ResourceName(d.type(), d.place(), d.name()), d));
                if (KUBERNETES.equals(s.state().connectorType())) {
                    kubernetes(s, classes, rows);
                } else {
                    postgresql(s, classes, rows);
                }
            });
        }
        declared.stream().filter(d -> !known.containsKey(d.source())).forEach(d -> unmatched(d, List.of("source-not-read"), rows));
        out.put("declarations", declarations.map(d -> Map.<String, Object>of("id", d.id(), "version", d.version(), "digest", d.digest())).orElse(null));
        // Before the lists: whoever reads them has to know what they cannot contain.
        out.put("sources", rows.sources);
        out.put("missing", rows.missing);
        out.put("service_accounts", rows.accounts);
        out.put("resources", rows.resources);
        out.put("resource_counts", rows.counts);
        out.put("declared_resources_not_matched", rows.unmatched);
        return out;
    }

    /** @param place as in {@link DeclaredResource} */
    private record ResourceName(String type, List<String> place, String name) {
    }

    // --- Kubernetes -----------------------------------------------------------------------------------------

    private static void kubernetes(SourceFacts s, Map<ResourceName, DeclaredResource> classes, Rows rows) {
        String source = s.state().source();
        KubernetesWorkloads.Report report = KubernetesWorkloads.of(s.objects(), s.coverage());
        rows.add(rows.sources, source(s, report.places().stream().map(WorkloadsReport::place).toList()), 1 + report.places().size());
        if (report.places().isEmpty()) {
            rows.miss(source, null, "source-never-read");
        }
        for (Place p : report.places()) {
            Map<String, Reading> readings = new LinkedHashMap<>();
            readings.put("service-accounts", p.accounts());
            readings.put("workloads", p.workloads());
            readings.put("citations", p.citations());
            readings.forEach((what, reading) -> {
                if (!reading.conclusive()) {
                    rows.miss(source, "namespace:" + p.namespace(), what + "-" + code(reading));
                }
            });
        }
        for (Account a : report.accounts()) {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("source", source);
            m.put("namespace", a.namespace());
            m.put("name", a.name());
            m.put("account_observed", a.item() != null);
            if (a.item() != null) {
                m.put("id", a.item().nativeId());
                put(m, "observed_at", observedAt(a.item()));
            }
            m.put("conclusion", code(a.conclusion()));
            m.put("workloads", a.workloads().stream().map(WorkloadsReport::workload).toList());
            m.put("workloads_citing_its_secrets", a.throughSecret().stream().map(WorkloadsReport::citation).toList());
            m.put("depends_on", a.cites().stream().map(c -> Map.of("type", c.kind(), "name", c.name())).toList());
            rows.add(rows.accounts, m, 1 + a.workloads().size() + a.throughSecret().size() + a.cites().size());
        }
        Set<ResourceName> matched = new HashSet<>();
        for (ObjectState o : s.objects()) {
            if (o.type().equals(KubernetesWorkloads.NAMESPACE) && seen(o)) {
                ResourceName name = new ResourceName(o.type(), List.of(), fact(o, "name"));
                rows.add(rows.resources, resource(source, name, classes, matched, o), 1);
                rows.count(NATURE.get(o.type()), o.type());
            }
        }
        report.citations().forEach((cited, by) -> {
            ResourceName name = new ResourceName(cited.kind(), List.of(cited.namespace()), cited.name());
            Map<String, Object> m = resource(source, name, classes, matched, null);
            m.put("cited_by", by.stream().map(WorkloadsReport::citation).toList());
            rows.add(rows.resources, m, 1 + by.size());
            rows.count(NATURE.get(cited.kind()), cited.kind());
        });
        classes.forEach((name, d) -> {
            if (!matched.contains(name)) {
                List<String> why = d.place().isEmpty() ? List.of("not-among-what-was-read")
                        : List.copyOf(report.doubts(new Cited(d.place().getFirst(), d.type(), d.name())));
                unmatched(d, why.isEmpty() ? List.of("no-observed-workload-cites-it") : why, rows);
            }
        });
    }

    private static Map<String, Object> place(Place p) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("namespace", p.namespace());
        m.put("service_accounts", code(p.accounts()));
        m.put("workloads", code(p.workloads()));
        m.put("citations", code(p.citations()));
        m.put("workloads_not_seen_again", p.notSeen());
        return m;
    }

    private static Map<String, Object> workload(Workload w) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("kind", w.kind());
        m.put("name", w.name());
        m.put("id", w.item().nativeId());
        m.put("state", code(w.state()));
        m.put("token", code(w.token()));
        put(m, "controller_kind", w.controller());
        if (w.hostPath()) {
            m.put("mounts_a_path_of_the_node", true);
        }
        if (w.podsMountToken()) {
            m.put("a_pod_still_mounts_the_token", true);
        }
        if (w.podsDiffer()) {
            m.put("a_pod_cites_more", true);
        }
        if (w.citationsIncomplete()) {
            m.put("citations_incomplete", true);
        }
        put(m, "observed_at", observedAt(w.item()));
        return m;
    }

    private static Map<String, Object> citation(Citation c) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("kind", c.workload().kind());
        m.put("name", c.workload().name());
        m.put("id", c.workload().item().nativeId());
        m.put("state", code(c.workload().state()));
        m.put("service_account", c.workload().account());
        m.put("ways", c.ways());
        m.put("optional", c.optional());
        return m;
    }

    // --- PostgreSQL -----------------------------------------------------------------------------------------

    private static void postgresql(SourceFacts s, Map<ResourceName, DeclaredResource> classes, Rows rows) {
        String source = s.state().source();
        rows.add(rows.sources, source(s, List.of()), 1);
        if (s.coverage().isEmpty()) {
            rows.miss(source, null, "source-never-read");
        }
        s.coverage().stream().filter(c -> DATABASE_TYPES.contains(c.entry().type()) && !Reading.of(c).conclusive())
                .sorted(Comparator.comparing((CoverageEntryState c) -> String.valueOf(c.entry().partition())).thenComparing(c -> c.entry().type()))
                .forEach(c -> rows.miss(source, c.entry().partition(), NATURE.get(c.entry().type()) + "-" + code(Reading.of(c))));
        Set<ResourceName> matched = new HashSet<>();
        for (ObjectState o : s.objects()) {
            if (!seen(o)) {
                continue;
            }
            List<String> place = switch (o.type()) {
                case "pg.schema" -> List.of(fact(o, "database"));
                case "pg.relation" -> List.of(fact(o, "database"), fact(o, "schema"));
                default -> List.of();
            };
            ResourceName name = new ResourceName(o.type(), place, fact(o, "name"));
            rows.count(NATURE.get(o.type()), o.type());
            if (!o.type().equals("pg.relation") || classes.containsKey(name)) {
                rows.add(rows.resources, resource(source, name, classes, matched, o), 1);
            }
        }
        classes.forEach((name, d) -> {
            if (!matched.contains(name)) {
                unmatched(d, List.of("not-among-what-was-read"), rows);
            }
        });
    }

    // --- Shared ----------------------------------------------------------------------------------------------

    private static Map<String, Object> source(SourceFacts s, List<Map<String, Object>> places) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("source", s.state().source());
        m.put("system", s.state().connectorType());
        m.put("run_in_progress", s.state().openRun() != null);
        if (!places.isEmpty()) {
            m.put("namespaces", places);
        }
        return m;
    }

    private static Map<String, Object> resource(String source, ResourceName name, Map<ResourceName, DeclaredResource> classes,
            Set<ResourceName> matched, ObjectState observed) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("source", source);
        m.put("type", name.type());
        m.put("place", name.place());
        m.put("name", name.name());
        m.put("nature", NATURE.get(name.type()));
        DeclaredResource d = classes.get(name);
        m.put("classes", d == null ? List.of("not-declared") : List.copyOf(d.classes()));
        if (d != null) {
            matched.add(name);
        }
        m.put("evidence", observed == null ? "cited" : "observed");
        if (observed != null) {
            put(m, "observed_at", observedAt(observed));
        }
        return m;
    }

    private static void unmatched(DeclaredResource d, Collection<String> why, Rows rows) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("source", d.source());
        m.put("type", d.type());
        m.put("place", d.place());
        m.put("name", d.name());
        m.put("classes", List.copyOf(d.classes()));
        m.put("reasons", List.copyOf(why));
        rows.add(rows.unmatched, m, 1);
    }

    private static boolean seen(ObjectState o) {
        return o.applicability() == Applicability.CONTEMPORARY || o.applicability() == Applicability.UNCERTAIN;
    }

    private static String observedAt(ObjectState o) {
        return o.latestObservation() == null || o.latestObservation().observedAtClaim() == null ? null
                : o.latestObservation().observedAtClaim().toString();
    }

    private static void put(Map<String, Object> m, String key, String value) {
        if (value != null) {
            m.put(key, value);
        }
    }

    private static String fact(ObjectState o, String name) {
        return o.applicableVersion() == null ? "" : o.applicableVersion().facts().getOrDefault(name, "");
    }

    static String code(Enum<?> e) {
        return e.name().toLowerCase(Locale.ROOT).replace('_', '-');
    }
}
