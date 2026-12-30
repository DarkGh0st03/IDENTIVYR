package io.identivyr.app.core.access;

import io.identivyr.access.EntityRef;
import io.identivyr.access.EvaluationRefusedException;
import io.identivyr.access.Work;
import io.identivyr.access.directory.DirectoryFacts;
import io.identivyr.access.directory.DirectoryPrivileges;
import io.identivyr.access.kubernetes.KubernetesFacts;
import io.identivyr.access.kubernetes.KubernetesPrivileges;
import io.identivyr.access.postgresql.PostgresqlFacts;
import io.identivyr.access.postgresql.PostgresqlPrivileges;
import io.identivyr.app.core.access.SourceLoader.Load;
import io.identivyr.app.core.access.SourceLoader.Loaded;
import io.identivyr.app.core.access.SourceLoader.Refused;
import io.identivyr.app.core.access.SourceLoader.SourceFacts;
import io.identivyr.app.core.command.ReportOutput;
import io.identivyr.app.core.observation.ConnectorAuthorization;
import io.identivyr.app.core.observation.ObservationIngestProperties;
import io.identivyr.app.core.persistence.CommandDataSource;
import io.identivyr.app.core.projection.JdbcCurrentStateProjection;
import io.identivyr.app.core.projection.ProjectionProperties;
import io.identivyr.governance.Declarations;
import io.identivyr.governance.InvalidDeclarationsException;
import io.identivyr.governance.PrivilegedGroups;
import io.identivyr.governance.PrivilegedGroups.Group;
import io.identivyr.observation.projection.CurrentStateProjection;
import io.identivyr.observation.projection.CurrentStateProjection.ProjectionSession;
import io.identivyr.observation.projection.Projection.CoverageEntryState;
import io.identivyr.observation.projection.Projection.EntryResult;
import io.identivyr.observation.projection.Projection.LatestObservation;
import io.identivyr.observation.projection.Projection.SourceState;
import io.identivyr.platform.security.commands.CommandEvent;
import io.identivyr.platform.security.commands.CommandEvent.WhenStopped;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.time.Clock;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.TreeMap;
import javax.sql.DataSource;
import org.springframework.boot.WebApplicationType;
import org.springframework.boot.builder.SpringApplicationBuilder;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.ConfigurableApplicationContext;
import org.springframework.context.annotation.Bean;
import org.springframework.core.env.Environment;
import tools.jackson.core.json.JsonWriteFeature;
import tools.jackson.databind.json.JsonMapper;

/**
 * The {@code privileged-report} command (FR-054, FR-055): who has a privileged access, by which path, and whether it
 * expires, on the evidence of the last discoveries. It reads what the evaluators read and reuses their judgments through
 * the readers {@link KubernetesPrivileges}, {@link PostgresqlPrivileges} and the Active Directory membership evaluator;
 * it writes nothing to the database and exits.
 *
 * <p>Criteria are fixed and written; every line names the one that made it. What was not read is said before the list:
 * an empty list is not "no privilege". Options, as arguments:
 * {@code --identivyr.privileged-report.format=json|text}, {@code .source=<key>} and {@code .system=kubernetes|postgresql|directory}.
 * The declarations file is named by {@code IDENTIVYR_GOVERNANCE_DECLARATIONS}: absent, the report says so; present but
 * invalid, it refuses. The document goes to {@code IDENTIVYR_PRIVILEGED_REPORT} or to standard output.
 *
 * <p>Exit codes: 0 written, even when no source was read; 3 refused (invalid option, invalid declarations, unknown
 * source, too many rows), with the reason on standard error and no report; 1 failed.
 */
public final class PrivilegedReport {

    private static final String PREFIX = "--identivyr.privileged-report.";
    private static final String DECLARATIONS = "IDENTIVYR_GOVERNANCE_DECLARATIONS";
    /** How many lines a report may have; with one more it is refused, never cut. A laboratory value. */
    static final int MAX_ROWS = 50_000;
    private static final long WORK = 50_000_000L;

    /** The connector type of each system, and the name of the {@code system} filter. */
    private static final Map<String, String> SYSTEMS = Map.of("kubernetes", "kubernetes", "postgresql", "postgresql", "directory", "active-directory");
    /** People and their employment: it holds no access. */
    private static final String HUMAN_RESOURCES = "hr-csv";

    static final List<String> LIMITS = List.of(
            "fixed written criteria, no score; each line names its criterion, and a '*' on verbs or resources counts",
            "expiry has three values: no-expiry-on-this-system, expires:<time>, expiry-not-observed; a role's password expiry is not the privilege's",
            "paths the criteria do not look for: object owners in PostgreSQL (every table has one); the predefined PostgreSQL "
                    + "roles the criteria leave out, some of which (such as pg_read_all_stats, pg_monitor) can show the text of other "
                    + "sessions' queries but grant no read of the table data itself (pg_monitor, pg_read_all_settings, pg_read_all_stats, "
                    + "pg_stat_scan_tables, pg_signal_backend, pg_signal_autovacuum_worker, pg_checkpoint, pg_use_reserved_connections, "
                    + "pg_database_owner); undeclared Active Directory groups and rights delegated through ACLs; in Kubernetes, a "
                    + "certificate for system:masters, and the ways to reach a cluster by another route, among them create on "
                    + "deployments, daemonsets, statefulsets, replicasets, replicationcontrollers, jobs, cronjobs, pods/exec and "
                    + "pods/ephemeralcontainers, create on persistentvolumes, approve on certificatesigningrequests, update or patch on "
                    + "existing workloads, changes to namespaces, nodes/proxy and admission webhooks",
            "a 'system:' group (system:masters, system:authenticated, system:unauthenticated and the rest) has no observable "
                    + "membership, so a grant to one is a privilege this report names but does not expand to its members",
            "only Kubernetes, PostgreSQL and Active Directory are covered: a source of another system, such as Keycloak or midPoint, is "
                    + "named in missing as source-not-covered, unless one source or one system was asked for",
            "only identifiers are listed, never the names of people from human resources; the reading leaves no audit trace");

    private PrivilegedReport() {
    }

    record Options(boolean text, Optional<String> source, Optional<String> system, String[] rest) {

        /** An option not understood is refused; one plainly for Spring (another {@code --x.y}) is passed through in {@code rest} (R1). */
        static Options of(String[] args) {
            Map<String, String> own = new TreeMap<>();
            List<String> rest = new ArrayList<>();
            for (String arg : args) {
                int end = arg.indexOf('=');
                String name = end < 0 ? arg : arg.substring(0, end);
                if (name.equals(PREFIX + "format") || name.equals(PREFIX + "source") || name.equals(PREFIX + "system")) {
                    if (end < 0 || arg.substring(end + 1).isBlank() || own.put(name, arg.substring(end + 1)) != null) {
                        throw new EvaluationRefusedException("option-not-valid");
                    }
                } else if (!name.startsWith("--") || !name.contains(".") || meantForThis(name)) {
                    throw new EvaluationRefusedException("option-not-valid");
                } else {
                    rest.add(arg); // a Spring setting the command does not own: Spring reads it, and says so if it is wrong
                }
            }
            boolean text = switch (own.getOrDefault(PREFIX + "format", "json")) {
                case "json" -> false;
                case "text" -> true;
                default -> throw new EvaluationRefusedException("option-not-valid");
            };
            Optional<String> system = Optional.ofNullable(own.get(PREFIX + "system"));
            if (system.isPresent() && !SYSTEMS.containsKey(system.get())) {
                throw new EvaluationRefusedException("option-not-valid");
            }
            return new Options(text, Optional.ofNullable(own.get(PREFIX + "source")), system, rest.toArray(String[]::new));
        }
    }

    private static boolean meantForThis(String name) {
        String letters = name.toLowerCase(Locale.ROOT).replaceAll("[-_]", "");
        return letters.startsWith("identivyr.privileged") || letters.contains("privilegedreport");
    }

    @EnableConfigurationProperties({ObservationIngestProperties.class, ProjectionProperties.class, SourceLoadingProperties.class})
    static class ReportConfiguration {

        @Bean
        CurrentStateProjection reportProjection(Environment env, ObservationIngestProperties ingest, ProjectionProperties properties) {
            DataSource dataSource = CommandDataSource.of(env);
            return new JdbcCurrentStateProjection(dataSource, new ConnectorAuthorization(ingest), properties, ingest.abandonOpenRunsAfter(),
                    Clock.systemUTC());
        }

        @Bean
        SourceLoader reportLoader(CurrentStateProjection projection, SourceLoadingProperties loading) {
            return new SourceLoader(projection, loading.bounds());
        }
    }

    public static int run(String[] args, Map<String, String> environment) {
        return CommandEvent.record(PrivilegedReport.class, "identivyr-core", "privileged-report", WhenStopped.SAY_SO, System.err,
                event -> run(args, environment, event));
    }

    private static int run(String[] args, Map<String, String> environment, CommandEvent event) {
        try {
            Options options = Options.of(args);
            Optional<Declarations> declarations = declarations(environment);
            try (ConfigurableApplicationContext context = new SpringApplicationBuilder(ReportConfiguration.class)
                    .web(WebApplicationType.NONE)
                    .properties("spring.main.banner-mode=off", "logging.level.root=WARN")
                    .run(options.rest())) {
                Map<String, Object> report = report(context.getBean(CurrentStateProjection.class), context.getBean(SourceLoader.class),
                        options, declarations);
                byte[] out = options.text() ? text(report).getBytes(StandardCharsets.UTF_8)
                        : JsonMapper.builder().enable(JsonWriteFeature.ESCAPE_NON_ASCII).build().writeValueAsBytes(report);
                ReportOutput.write(out, environment.get("IDENTIVYR_PRIVILEGED_REPORT"));
                return 0;
            }
        } catch (InvalidDeclarationsException e) {
            event.reason("declarations-invalid");
            return refused("declarations " + e.getMessage());
        } catch (EvaluationRefusedException e) {
            event.reason(e.bound());
            return refused(e.bound());
        } catch (IOException | RuntimeException e) {
            System.err.println("privileged-report failed: " + e.getClass().getSimpleName());
            event.failed(e).reason("command-failed");
            return 1;
        }
    }

    /** Absent variable: no declarations, said in {@code missing}. Present but unreadable or invalid: refused. */
    private static Optional<Declarations> declarations(Map<String, String> environment) throws IOException {
        String file = environment.get(DECLARATIONS);
        if (file == null || file.isBlank()) {
            return Optional.empty();
        }
        return Optional.of(DeclarationsFile.read(Path.of(file)));
    }

    private static int refused(String reason) {
        System.err.println("privileged-report refused: " + reason);
        return 3;
    }

    /** The whole report as a document, or a refusal thrown as {@link EvaluationRefusedException}. */
    public static Map<String, Object> report(CurrentStateProjection projection, SourceLoader loader, Options options,
            Optional<Declarations> declarations) {
        List<SourceState> all = projection.read(ProjectionSession::sources);
        List<String> keys = new ArrayList<>();
        List<Map<String, Object>> missing = new ArrayList<>();
        for (SourceState s : all) {
            String system = system(s.connectorType());
            if (system == null) {
                if (options.source().isEmpty() && options.system().isEmpty() && !HUMAN_RESOURCES.equals(s.connectorType())) {
                    missing.add(miss(s.source(), "source-not-covered", "this report does not cover the source '" + s.source()
                            + "' (" + s.connectorType() + "): its privileges are not in the list"));
                }
                continue;
            }
            if (options.system().isPresent() && !options.system().get().equals(system)) {
                continue;
            }
            if (options.source().isPresent() && !options.source().get().equals(s.source())) {
                continue;
            }
            keys.add(s.source());
        }
        if (options.source().isPresent() && keys.isEmpty()) {
            throw new EvaluationRefusedException("unknown-or-not-a-privileged-source");
        }
        Map<String, Object> out = header(options);
        List<Map<String, Object>> rows = new ArrayList<>();
        if (keys.isEmpty()) {
            missing.add(miss(null, "no-source-read", "no Kubernetes, PostgreSQL or Active Directory source was read"));
            return body(out, List.of(), rows, missing);
        }
        Load load = loader.loadOnly(keys, KubernetesDomain::reads);
        if (load instanceof Refused r) {
            throw new EvaluationRefusedException(r.reason() == SourceLoader.Refusal.TOO_MANY_SOURCES || r.reason() == SourceLoader.Refusal.TOO_MANY_ITEMS
                    ? "too-many-items-use-source-to-narrow" : r.reason().name().toLowerCase(Locale.ROOT).replace('_', '-'));
        }
        Loaded loaded = (Loaded) load;
        List<Map<String, Object>> sources = new ArrayList<>();
        for (String key : keys) {
            SourceFacts s = loaded.sources().get(key);
            String system = system(s.state().connectorType());
            String reading = reading(s.coverage());
            String age = age(s.coverage());
            Map<String, Object> src = new LinkedHashMap<>();
            src.put("source", key);
            src.put("system", system);
            src.put("reading", reading);
            src.put("age", age);
            if (s.state().openRun() != null) {
                src.put("run_in_progress", true);
            }
            sources.add(src);
            // A source not read to the end could hide a privilege; an empty list for it is not "no privilege" (R2, rule 5).
            if (!reading.equals("complete")) {
                String why = incompleteResults(s.coverage()); // the distinct outcomes behind "not complete" (C6)
                missing.add(miss(key, "source-" + reading, "the source '" + key + "' was " + readingDetail(reading)
                        + (why.isEmpty() ? "" : " (" + why + ")") + (s.state().openRun() != null ? ", with a run in progress" : "")
                        + "; its privileges may be incomplete"));
            }
            Work work = Work.atMost(WORK);
            switch (system) {
                case "kubernetes" -> kubernetes(s, work, rows, missing);
                case "postgresql" -> postgresql(s, work, rows, missing);
                case "directory" -> directory(loaded, s, declarations, work, rows, missing);
                default -> { }
            }
            if (rows.size() + missing.size() > MAX_ROWS) { // the limit counts the missing block too (C2)
                throw new EvaluationRefusedException("too-many-rows-use-source-to-narrow");
            }
        }
        // A directory whose declared privileged groups were never read (its source not among those read, within the filter):
        // its privileges are unknown, not absent, so it is named in missing rather than silently left out (defect A).
        if (declarations.isPresent()) {
            new PrivilegedGroups(declarations.get()).groups().stream().map(Group::source).distinct().sorted()
                    .filter(dir -> !keys.contains(dir))
                    .filter(dir -> options.source().isEmpty() || options.source().get().equals(dir))
                    .filter(dir -> options.system().isEmpty() || options.system().get().equals("directory"))
                    .forEach(dir -> missing.add(miss(dir, "declared-directory-not-read", "the directory '" + dir
                            + "' has declared privileged groups but was not among the sources read")));
        }
        out.put("evaluated_at", loaded.context().evaluatedAt().toString());
        return body(out, sources, rows, missing);
    }

    /** How completely the source was read, from its coverage: complete, not-complete, or never-read (R2). */
    private static String reading(List<CoverageEntryState> coverage) {
        if (coverage.isEmpty()) {
            return "never-read";
        }
        boolean allComplete = true;
        boolean allNever = true;
        for (CoverageEntryState c : coverage) {
            EntryResult r = c.latestResult();
            allComplete &= r == EntryResult.COMPLETE_ELIGIBLE || r == EntryResult.COMPLETE_NOT_ELIGIBLE;
            allNever &= r == EntryResult.NEVER_ATTEMPTED;
        }
        return allNever ? "never-read" : allComplete ? "complete" : "not-complete";
    }

    /** The freshness of the source's evidence, worst entry first: undetermined, never-observed, stale, else fresh (R2). */
    private static String age(List<CoverageEntryState> coverage) {
        boolean undetermined = false;
        boolean never = false;
        boolean stale = false;
        boolean any = false;
        for (CoverageEntryState c : coverage) {
            if (c.freshness() == null) {
                continue;
            }
            any = true;
            switch (c.freshness().state()) {
                case UNDETERMINED -> undetermined = true;
                case NEVER_OBSERVED -> never = true;
                case STALE -> stale = true;
                case FRESH -> { }
            }
        }
        if (!any || undetermined) {
            return "undetermined";
        }
        return never ? "never-observed" : stale ? "stale" : "fresh";
    }

    /** The distinct coverage outcomes that make a source not complete, named one by one (C6, as in owners-report). */
    private static String incompleteResults(List<CoverageEntryState> coverage) {
        return coverage.stream().map(CoverageEntryState::latestResult)
                .filter(r -> r != EntryResult.COMPLETE_ELIGIBLE && r != EntryResult.COMPLETE_NOT_ELIGIBLE)
                .map(Enum::name).distinct().sorted().collect(java.util.stream.Collectors.joining(", "));
    }

    private static String readingDetail(String reading) {
        return switch (reading) {
            case "never-read" -> "never read";
            case "not-complete" -> "not read completely";
            default -> reading;
        };
    }

    private static String system(String connectorType) {
        if ("kubernetes".equals(connectorType)) {
            return "kubernetes";
        }
        if ("postgresql".equals(connectorType)) {
            return "postgresql";
        }
        return "active-directory".equals(connectorType) ? "directory" : null;
    }

    private static void kubernetes(SourceFacts s, Work work, List<Map<String, Object>> rows, List<Map<String, Object>> missing) {
        KubernetesFacts facts = KubernetesDomain.facts(s);
        KubernetesPrivileges.Report report = new KubernetesPrivileges().of(facts, work);
        report.missing().stream().filter(m -> m.criterion().equals("k8s-refused")).findFirst()
                .ifPresent(m -> { throw new EvaluationRefusedException(m.reason().code()); }); // a cut list is refused (code 3), C1
        for (KubernetesPrivileges.Row r : report.rows()) {
            Map<String, Object> row = row(s.state().source(), "kubernetes", r.criterion(), r.scope(), r.certain());
            row.put("subject", subject(r.subjectKind(), r.subjectNamespace(), r.subjectName(), r.subject()));
            Map<String, Object> path = new LinkedHashMap<>(); // ordered, so two reports on the same data are byte for byte equal (C5)
            path.put("binding", id(r.binding()));
            path.put("role", r.roleName());
            path.put("role_ref", id(r.role()));
            path.put("rule", id(r.rule()));
            row.put("path", path);
            if (!r.names().isEmpty()) {
                row.put("resource_names", r.names());
            }
            if (r.wildcard()) {
                row.put("note", "grants everything: contains the other Kubernetes criteria");
            }
            observedAt(r.observation()).ifPresent(t -> row.put("observed_at", t));
            rows.add(row);
        }
        report.missing().forEach(m -> missing.add(miss(id(m.about()), m.criterion() + "/" + m.reason().code(), m.reason().detail())));
    }

    private static void postgresql(SourceFacts s, Work work, List<Map<String, Object>> rows, List<Map<String, Object>> missing) {
        PostgresqlFacts facts = PostgresqlDomain.facts(s);
        PostgresqlPrivileges.Report report = new PostgresqlPrivileges().of(facts, work);
        report.missing().stream().filter(m -> m.criterion().equals("pg-refused")).findFirst()
                .ifPresent(m -> { throw new EvaluationRefusedException(m.reason().code()); }); // C1
        for (PostgresqlPrivileges.Row r : report.rows()) {
            Map<String, Object> row = row(s.state().source(), "postgresql", r.criterion(), "database-cluster", r.certain());
            row.put("subject", subject("pg.role", null, r.subjectName(), r.subject()));
            Map<String, Object> path = new LinkedHashMap<>();
            if (r.target() != null) {
                path.put("to_role", r.target());
                if (r.targetName() != null) {
                    path.put("to_role_name", r.targetName()); // the reached role's name, not only its OID (C4)
                }
            }
            if (r.via() != null && !r.via().isEmpty()) {
                path.put("chain", r.via().stream().map(st -> st.name() + ":" + st.to().nativeId()).toList()); // R3: the reached-role chain
            }
            if (!path.isEmpty()) {
                row.put("path", path);
            }
            if (r.canLogin() != null) {
                row.put("can_enter", r.canLogin());
            }
            observedAt(r.observation()).ifPresent(t -> row.put("observed_at", t));
            rows.add(row);
        }
        report.missing().forEach(m -> missing.add(miss(id(m.subject()), m.criterion() + "/" + m.reason().code(), m.reason().detail())));
    }

    private static void directory(Loaded loaded, SourceFacts s, Optional<Declarations> declarations, Work work, List<Map<String, Object>> rows,
            List<Map<String, Object>> missing) {
        if (declarations.isEmpty()) {
            missing.add(miss(s.state().source(), "no-declarations", "no declarations file: the privileged Active Directory groups are not known"));
            return;
        }
        if (s.state().configuredBoundary().isEmpty()) {
            missing.add(miss(s.state().source(), "no-configured-subtree", "the directory source has no configured boundary to read membership in"));
            return;
        }
        PrivilegedGroups privileged = new PrivilegedGroups(declarations.get());
        if (privileged.none()) {
            // A valid declarations file that names no privileged group: the report cannot list any, and says so (R7, none()).
            missing.add(miss(null, "no-privileged-group-declared", "the declarations name no privileged Active Directory group"));
            return;
        }
        String source = s.state().source();
        // Only the groups declared for THIS directory; a group of another directory is not its concern (R7).
        Map<String, Group> byKey = new LinkedHashMap<>();
        privileged.groups().stream().filter(g -> g.source().equals(source)).forEach(g -> byKey.put(g.foldedName(), g));
        if (byKey.isEmpty()) {
            // This directory was read, but every declared privileged group is for another directory: an empty list for this
            // source is not "no privilege", and the report says so rather than stay silent (defect A, reported by the guide).
            missing.add(miss(source, "no-privileged-group-for-source", "the directory '" + source
                    + "' was read, but no privileged group is declared for it"));
            return;
        }
        DirectoryPrivileges.Declared declared = new DirectoryPrivileges.Declared() {
            @Override
            public Optional<String> match(String groupSamName) {
                return privileged.match(source, groupSamName).map(Group::foldedName);
            }

            @Override
            public boolean admits(String key, EntityRef principal, String principalName) {
                return privileged.admits(byKey.get(key), principal, principalName);
            }

            @Override
            public java.util.Collection<String> all() {
                return byKey.keySet();
            }
        };
        DirectoryFacts facts = DirectoryDomain.facts(s);
        DirectoryPrivileges.Report report = new DirectoryPrivileges().of(s.objects(), facts, s.state(), loaded.context(), declared, work);
        report.missing().stream().filter(m -> m.criterion().equals("ad-refused")).findFirst()
                .ifPresent(m -> { throw new EvaluationRefusedException(m.reason().code()); }); // C1
        for (DirectoryPrivileges.Row r : report.rows()) {
            Map<String, Object> row = row(source, "directory", "ad-member", "domain", r.certain());
            row.put("subject", subject(r.subject().type(), null, r.subjectName(), r.subject()));
            Map<String, Object> path = new LinkedHashMap<>(); // ordered (C5)
            path.put("group", r.group().nativeId());
            path.put("group_name", r.groupName());
            row.put("path", path);
            row.put("expiry", "expiry-not-observed");
            row.put("admitted", r.admitted());
            if (r.canEnter() != null) {
                row.put("can_enter", r.canEnter());
            }
            observedAt(r.observation()).ifPresent(t -> row.put("observed_at", t));
            rows.add(row);
        }
        report.missing().forEach(m -> missing.add(miss(id(m.about()), m.criterion() + "/" + m.reason().code(), m.reason().detail())));
    }

    private static String id(EntityRef e) {
        return e == null ? null : e.type() + "/" + e.nativeId();
    }

    /** When the evidence behind a row claims to have been observed, for the row's data age (R3). */
    private static Optional<String> observedAt(LatestObservation observation) {
        return observation == null || observation.observedAtClaim() == null ? Optional.empty()
                : Optional.of(observation.observedAtClaim().toString());
    }

    private static Map<String, Object> row(String source, String system, String criterion, String scope, boolean certain) {
        Map<String, Object> row = new LinkedHashMap<>();
        row.put("source", source);
        row.put("system", system);
        row.put("criterion", criterion);
        row.put("scope", scope);
        row.put("certainty", certain ? "observed" : "uncertain");
        if (!system.equals("directory")) {
            row.put("expiry", "no-expiry-on-this-system");
        }
        return row;
    }

    private static Map<String, Object> subject(String kind, String namespace, String name, EntityRef ref) {
        Map<String, Object> subject = new LinkedHashMap<>();
        subject.put("kind", kind);
        if (namespace != null) {
            subject.put("namespace", namespace);
        }
        subject.put("name", name);
        if (ref != null) {
            subject.put("id", ref.nativeId());
        }
        return subject;
    }

    private static Map<String, Object> miss(String about, String reason, String detail) {
        Map<String, Object> m = new LinkedHashMap<>();
        if (about != null) {
            m.put("about", about);
        }
        m.put("reason", reason);
        m.put("detail", detail);
        return m;
    }

    private static Map<String, Object> header(Options options) {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("report", "privileged-report/1");
        options.source().ifPresent(v -> out.put("source_filter", v));
        options.system().ifPresent(v -> out.put("system_filter", v));
        out.put("limits", LIMITS);
        return out;
    }

    private static Map<String, Object> body(Map<String, Object> out, List<Map<String, Object>> sources, List<Map<String, Object>> rows,
            List<Map<String, Object>> missing) {
        out.put("sources", sources);
        out.put("missing", missing);
        out.put("privileges", rows);
        return out;
    }

    /**
     * The text report (R10): the fixed limits, the sources with how completely each was read and how fresh; then the missing
     * block; then one line per privilege, with its path, resource names and observation date. Every field that comes from the
     * data is escaped (R8), so a name with a line break or a terminal control cannot forge a line or move the cursor.
     */
    @SuppressWarnings("unchecked")
    static String text(Map<String, Object> report) {
        StringBuilder b = new StringBuilder();
        for (Object limit : (List<Object>) report.get("limits")) {
            b.append("LIMIT: ").append(safe(String.valueOf(limit))).append('\n');
        }
        for (Map<String, Object> s : (List<Map<String, Object>>) report.get("sources")) {
            b.append("SOURCE: ").append(safe(String.valueOf(s.get("source")))).append(" (").append(s.get("system")).append(", read ")
                    .append(s.get("reading")).append(", ").append(s.get("age"))
                    .append(Boolean.TRUE.equals(s.get("run_in_progress")) ? ", run in progress" : "").append(")\n");
        }
        for (Map<String, Object> m : (List<Map<String, Object>>) report.get("missing")) {
            b.append("NOT READ: ").append(m.get("reason")).append(m.get("about") == null ? "" : " [" + safe(String.valueOf(m.get("about"))) + "]")
                    .append(" - ").append(safe(String.valueOf(m.get("detail")))).append('\n');
        }
        for (Map<String, Object> r : (List<Map<String, Object>>) report.get("privileges")) {
            Map<String, Object> s = (Map<String, Object>) r.get("subject");
            // The subject's identifier is always shown: an unseen member has no name, so the id is the only thing that says who.
            b.append(r.get("system")).append(' ').append(r.get("criterion")).append(": ")
                    .append(s.get("kind")).append(' ').append(safe(String.valueOf(s.get("name"))))
                    .append(" [").append(safe(String.valueOf(s.get("id")))).append(']')
                    .append(" @ ").append(safe(String.valueOf(r.get("scope"))));
            Object via = via(r);
            if (via != null) {
                b.append(" via ").append(safe(via.toString()));
            }
            if (r.get("resource_names") instanceof List<?> names && !names.isEmpty()) {
                b.append(" on ").append(safe(names.toString()));
            }
            b.append(" (").append(r.get("certainty")).append(", ").append(r.get("expiry"));
            if (r.get("observed_at") != null) {
                b.append(", observed ").append(r.get("observed_at"));
            }
            if (r.containsKey("admitted")) {
                b.append(Boolean.TRUE.equals(r.get("admitted")) ? ", admitted" : ", not in the declared list");
            }
            if (r.get("can_enter") != null) {
                b.append(Boolean.TRUE.equals(r.get("can_enter")) ? ", can sign in" : ", cannot sign in");
            }
            b.append(")\n");
        }
        return b.toString().stripTrailing();
    }

    /** The derivation chain of a row, as the output carries it, for the text line; {@code null} when there is none. */
    @SuppressWarnings("unchecked")
    private static Object via(Map<String, Object> row) {
        Object path = row.get("path");
        return path instanceof Map<?, ?> p && !p.isEmpty() ? p : null;
    }

    /** Make a value from the data safe for one terminal line: no line break, and every control character shown escaped (R8). */
    static String safe(String value) {
        StringBuilder out = new StringBuilder();
        value.codePoints().forEach(c -> {
            switch (Character.getType(c)) {
                case Character.CONTROL, Character.FORMAT, Character.LINE_SEPARATOR, Character.PARAGRAPH_SEPARATOR, Character.SURROGATE,
                        Character.PRIVATE_USE, Character.UNASSIGNED -> out.append(String.format("\\u{%x}", c));
                default -> out.append(Character.toString(c));
            }
        });
        return out.toString();
    }
}
