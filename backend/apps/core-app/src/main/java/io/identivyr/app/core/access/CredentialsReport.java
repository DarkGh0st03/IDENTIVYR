package io.identivyr.app.core.access;

import io.identivyr.access.EntityRef;
import io.identivyr.access.EvaluationRefusedException;
import io.identivyr.access.directory.CredentialsDirectory;
import io.identivyr.access.kubernetes.CredentialsKubernetes;
import io.identivyr.access.postgresql.CredentialsPostgresql;
import io.identivyr.access.postgresql.PostgresqlFacts;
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
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.TreeMap;
import javax.sql.DataSource;
import org.springframework.boot.WebApplicationType;
import org.springframework.boot.builder.SpringApplicationBuilder;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.ConfigurableApplicationContext;
import org.springframework.context.annotation.Bean;
import org.springframework.core.env.Environment;
import java.time.Clock;
import tools.jackson.core.json.JsonWriteFeature;
import tools.jackson.databind.json.JsonMapper;

/**
 * The {@code credentials-report} command (M7-c, FR-005/066/067/069): an inventory of credential <em>metadata</em> on
 * PostgreSQL, Active Directory and Kubernetes, on the evidence of the last discoveries. Only metadata: never a value, a
 * hash or a key, in any branch, any log or this report. A credential is a derived record, not a new table (DR-003): it
 * references the identity it belongs to by its native id, without being it.
 *
 * <p>What was not read is said before the list; an empty list is not "no credential". Options, as arguments:
 * {@code --identivyr.credentials-report.format=json|text}, {@code .source=<key>} and
 * {@code .system=kubernetes|postgresql|directory}. The document goes to {@code IDENTIVYR_CREDENTIALS_REPORT} or to
 * standard output.
 *
 * <p>Exit codes: 0 written, even when no source was read; 3 refused (invalid option, unknown source, too many rows),
 * with the reason on standard error and no report; 1 failed.
 */
public final class CredentialsReport {

    private static final String PREFIX = "--identivyr.credentials-report.";
    /** How many rows a report may have; with one more it is refused, never cut. A laboratory value. */
    static final int MAX_ROWS = 50_000;

    private static final Map<String, String> SYSTEMS = Map.of("kubernetes", "kubernetes", "postgresql", "postgresql", "directory", "active-directory");
    /** It has people and no accounts, so no credential is missing from it. */
    private static final String HUMAN_RESOURCES = "hr-csv";

    /** The closed set of expiry values is in the guide and in {@link CredentialsPostgresql#expiry}. */
    static final List<String> LIMITS = List.of(
            "only credential metadata: never a password, hash or key; a credential is a derived record, not a new table (DR-003)",
            "expiry has a closed set of values: expires:<time>, expired:<time>, expired-no-date, change-at-next-sign-in, "
                    + "no-expiry, no-expiry-set, not-set, not-observed; password expiry and account expiry are two separate fields",
            "what is not a row: a ServiceAccount token asked for at the moment, a client certificate, a key registered in Active "
                    + "Directory, a Kerberos ticket, an application's own credentials; and an Active Directory source read before its "
                    + "dates were collected, which produces no row and is named once in missing (not shown with not-observed dates); "
                    + "once collection is on, one account with a date gives every row and no warning, the others showing not-observed",
            "in Kubernetes only a Secret that a ServiceAccount names is a row: one that only a workload names (in a variable, in a volume or "
                    + "to pull an image) is not; if the workloads are collected, workloads-report lists it",
            "only PostgreSQL, Kubernetes and Active Directory are covered: every other source except human resources, such as Keycloak, is "
                    + "named in missing as source-not-covered, unless one source or one system was asked for",
            "a referenced Kubernetes Secret is named, not read: its type is not observed (never 'token') and a cited Secret may not exist",
            "in PostgreSQL a role's row does not prove a password exists (rolpassword needs superuser): existence and persistence "
                    + "stay not-observed, and valid_until null means no-expiry-set, not no-expiry",
            "only identifiers are listed, never the names of people from human resources");

    /** Of the command only: the API records each reading. */
    static final String NO_TRACE = "the reading of this report leaves no audit trace";

    private CredentialsReport() {
    }

    record Options(boolean text, Optional<String> source, Optional<String> system, String[] rest) {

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
                    rest.add(arg);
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
        return letters.startsWith("identivyr.credentials") || letters.contains("credentialsreport");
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
        return CommandEvent.record(CredentialsReport.class, "identivyr-core", "credentials-report", WhenStopped.SAY_SO, System.err,
                event -> run(args, environment, event));
    }

    private static int run(String[] args, Map<String, String> environment, CommandEvent event) {
        try {
            Options options = Options.of(args);
            try (ConfigurableApplicationContext context = new SpringApplicationBuilder(ReportConfiguration.class)
                    .web(WebApplicationType.NONE)
                    .properties("spring.main.banner-mode=off", "logging.level.root=WARN")
                    .run(options.rest())) {
                Map<String, Object> report = report(context.getBean(CurrentStateProjection.class), context.getBean(SourceLoader.class), options);
                byte[] out = options.text() ? text(report).getBytes(StandardCharsets.UTF_8)
                        : JsonMapper.builder().enable(JsonWriteFeature.ESCAPE_NON_ASCII).build().writeValueAsBytes(report);
                ReportOutput.write(out, environment.get("IDENTIVYR_CREDENTIALS_REPORT"));
                return 0;
            }
        } catch (EvaluationRefusedException e) {
            event.reason(e.bound());
            return refused(e.bound());
        } catch (IOException | RuntimeException e) {
            System.err.println("credentials-report failed: " + e.getClass().getSimpleName());
            event.failed(e).reason("command-failed");
            return 1;
        }
    }

    private static int refused(String reason) {
        System.err.println("credentials-report refused: " + reason);
        return 3;
    }

    /** The whole report as a document, or a refusal thrown as {@link EvaluationRefusedException}. */
    public static Map<String, Object> report(CurrentStateProjection projection, SourceLoader loader, Options options) {
        List<SourceState> all = projection.read(ProjectionSession::sources);
        List<String> keys = new ArrayList<>();
        List<Map<String, Object>> missing = new ArrayList<>();
        for (SourceState s : all) {
            String system = system(s.connectorType());
            if (system == null) {
                if (options.source().isEmpty() && options.system().isEmpty() && !HUMAN_RESOURCES.equals(s.connectorType())) {
                    missing.add(miss(s.source(), s.source(), "source-not-covered", "this report does not cover the source '" + s.source()
                            + "' (" + s.connectorType() + "): its credentials are not in the list"));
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
            throw new EvaluationRefusedException("unknown-or-not-a-credential-source");
        }
        Map<String, Object> out = header(options);
        List<Map<String, Object>> rows = new ArrayList<>();
        if (keys.isEmpty()) {
            String scope = options.system().isPresent() ? switch (options.system().get()) {
                case "postgresql" -> "PostgreSQL";
                case "kubernetes" -> "Kubernetes";
                case "directory" -> "Active Directory";
                default -> options.system().get();
            } : "Kubernetes, PostgreSQL or Active Directory";
            missing.add(miss(null, null, "no-source-read", "no " + scope + " source was read"));
            return body(out, List.of(), rows, missing);
        }
        Load load = loader.load(keys);
        if (load instanceof Refused r) {
            throw new EvaluationRefusedException(r.reason() == SourceLoader.Refusal.TOO_MANY_SOURCES || r.reason() == SourceLoader.Refusal.TOO_MANY_ITEMS
                    ? "too-many-items-use-source-to-narrow" : r.reason().name().toLowerCase(Locale.ROOT).replace('_', '-'));
        }
        Loaded loaded = (Loaded) load;
        Instant asOf = loaded.context().evaluatedAt();
        List<Map<String, Object>> sources = new ArrayList<>();
        for (String key : keys) {
            SourceFacts s = loaded.sources().get(key);
            String system = system(s.state().connectorType());
            String reading = reading(s.coverage());
            Map<String, Object> src = new LinkedHashMap<>();
            src.put("source", key);
            src.put("system", system);
            src.put("reading", reading);
            src.put("age", age(s.coverage()));
            if (s.state().openRun() != null) {
                src.put("run_in_progress", true);
            }
            sources.add(src);
            if (!reading.equals("complete")) {
                missing.add(miss(key, key, "source-" + reading, "the source '" + key + "' was " + readingDetail(reading)
                        + (s.state().openRun() != null ? ", with a run in progress" : "") + "; its credentials may be incomplete"));
            }
            switch (system) {
                case "postgresql" -> postgresql(s, asOf, rows, missing);
                case "kubernetes" -> kubernetes(s, rows, missing);
                case "directory" -> directory(s, asOf, rows, missing);
                default -> { }
            }
            if (rows.size() + missing.size() > MAX_ROWS) {
                throw new EvaluationRefusedException("too-many-rows-use-source-to-narrow");
            }
        }
        out.put("evaluated_at", asOf.toString());
        return body(out, sources, rows, missing);
    }

    private static void postgresql(SourceFacts s, Instant asOf, List<Map<String, Object>> rows, List<Map<String, Object>> missing) {
        PostgresqlFacts facts = PostgresqlDomain.facts(s);
        CredentialsPostgresql.Report report = new CredentialsPostgresql().of(facts, asOf);
        for (CredentialsPostgresql.Credential c : report.credentials()) {
            Map<String, Object> row = row(s.state().source(), "postgresql", "password", c.subject(), c.subjectName(), c.observation());
            row.put("changed_at", "not-observed");
            row.put("password_expiry", c.passwordExpiry());
            row.put("account_expiry", "not-observed");
            row.put("persistent", "not-observed"); // valid_until says nothing about whether a password exists (C7)
            row.put("existence", "not-observed");
            Map<String, Object> context = new LinkedHashMap<>();
            if (c.canLogin() != null) {
                context.put("can_enter", c.canLogin());
            }
            if (c.predefined()) {
                context.put("note", "a predefined PostgreSQL role; a password is unlikely");
            }
            if (!context.isEmpty()) {
                row.put("context", context);
            }
            rows.add(row);
        }
        report.missing().forEach(m -> missing.add(miss(s.state().source(), id(m.subject()), m.reason(), m.detail())));
    }

    private static void kubernetes(SourceFacts s, List<Map<String, Object>> rows, List<Map<String, Object>> missing) {
        CredentialsKubernetes.Report report = new CredentialsKubernetes().of(s.state(), s.objects());
        for (CredentialsKubernetes.Credential c : report.credentials()) {
            Map<String, Object> row = row(s.state().source(), "kubernetes", "referenced-secret", c.subject(), c.subjectName(), c.observation());
            if (c.namespace() != null) {
                ((Map<String, Object>) row.get("subject")).put("namespace", c.namespace());
            }
            Map<String, Object> secret = new LinkedHashMap<>();
            secret.put("name", c.secretName());
            secret.put("field", c.field()); // the use (secrets / imagePullSecrets), not the type
            secret.put("type", "not-observed"); // never "token"
            row.put("secret", secret);
            row.put("changed_at", "not-observed"); // created is the ServiceAccount's, not the Secret's (C8)
            row.put("password_expiry", "not-observed");
            row.put("account_expiry", "not-observed");
            row.put("persistent", "not-observed");
            row.put("existence", "not-observed"); // cited is not present
            if (c.automount() != null) {
                Map<String, Object> context = new LinkedHashMap<>();
                context.put("token_automounted", c.automount());
                row.put("context", context);
            }
            rows.add(row);
        }
        report.missing().forEach(m -> missing.add(miss(s.state().source(), id(m.subject()), m.reason(), m.detail())));
    }

    private static void directory(SourceFacts s, Instant asOf, List<Map<String, Object>> rows, List<Map<String, Object>> missing) {
        CredentialsDirectory.Report report = new CredentialsDirectory().of(s.state(), s.objects(), asOf);
        for (CredentialsDirectory.Credential c : report.credentials()) {
            Map<String, Object> row = row(s.state().source(), "directory", "password", c.subject(), c.subjectName(), c.observation());
            row.put("changed_at", c.changedAt());
            row.put("password_expiry", c.passwordExpiry());
            row.put("account_expiry", c.accountExpiry());
            row.put("persistent", c.persistent());
            row.put("existence", c.existence());
            Map<String, Object> context = new LinkedHashMap<>();
            if (c.accountDisabled() != null) {
                context.put("account_disabled", c.accountDisabled());
            }
            if (c.smartCardRequired()) {
                context.put("note", "sign-in requires a smart card");
            }
            if (c.lastSignIn() != null) {
                context.put("last_sign_in", c.lastSignIn()); // computers and managed service accounts only (FR-033)
            }
            if (!context.isEmpty()) {
                row.put("context", context);
            }
            rows.add(row);
        }
        report.missing().forEach(m -> missing.add(miss(s.state().source(), m.subject() == null ? s.state().source() : id(m.subject()), m.reason(),
                m.detail())));
    }

    private static String id(EntityRef e) {
        return e == null ? null : e.type() + "/" + e.nativeId();
    }

    private static Optional<String> observedAt(LatestObservation observation) {
        return observation == null || observation.observedAtClaim() == null ? Optional.empty()
                : Optional.of(observation.observedAtClaim().toString());
    }

    private static Map<String, Object> row(String source, String system, String type, EntityRef subject, String subjectName,
            LatestObservation observation) {
        Map<String, Object> row = new LinkedHashMap<>();
        row.put("source", source);
        row.put("system", system);
        row.put("type", type);
        Map<String, Object> s = new LinkedHashMap<>();
        s.put("kind", subject.type());
        s.put("name", subjectName);
        s.put("id", subject.nativeId());
        row.put("subject", s);
        observedAt(observation).ifPresent(t -> row.put("observed_at", t));
        return row;
    }

    /** @param source where: an identifier alone can be in two sources. {@code about} is the source itself if it is about all of it */
    private static Map<String, Object> miss(String source, String about, String reason, String detail) {
        Map<String, Object> m = new LinkedHashMap<>();
        if (source != null) {
            m.put("source", source);
        }
        if (about != null) {
            Objects.requireNonNull(source, "an object is in a source"); // where() writes both
            m.put("about", about);
        }
        m.put("reason", reason);
        m.put("detail", detail);
        return m;
    }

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

    private static Map<String, Object> header(Options options) {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("report", "credentials-report/1");
        options.source().ifPresent(v -> out.put("source_filter", v));
        options.system().ifPresent(v -> out.put("system_filter", v));
        List<String> limits = new ArrayList<>(LIMITS);
        limits.add(NO_TRACE);
        out.put("limits", limits);
        return out;
    }

    private static Map<String, Object> body(Map<String, Object> out, List<Map<String, Object>> sources, List<Map<String, Object>> rows,
            List<Map<String, Object>> missing) {
        out.put("sources", sources);
        out.put("missing", missing);
        out.put("credentials", rows);
        return out;
    }

    /** The text report: the fixed limits, the sources, the missing block, then one line per credential. Every data field is escaped. */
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
            b.append("NOT READ: ").append(m.get("reason")).append(m.get("about") == null ? "" : " [" + safe(where(m)) + "]")
                    .append(" - ").append(safe(String.valueOf(m.get("detail")))).append('\n');
        }
        for (Map<String, Object> r : (List<Map<String, Object>>) report.get("credentials")) {
            Map<String, Object> s = (Map<String, Object>) r.get("subject");
            b.append(r.get("system")).append(' ').append(r.get("type")).append(": ")
                    .append(s.get("kind")).append(' ').append(safe(String.valueOf(s.get("name"))))
                    .append(" [").append(safe(String.valueOf(s.get("id")))).append(']');
            if (r.get("secret") instanceof Map<?, ?> secret) {
                b.append(" -> ").append(safe(String.valueOf(secret.get("name")))).append(" (").append(secret.get("field")).append(")");
            }
            b.append(" changed:").append(r.get("changed_at")).append(" password:").append(r.get("password_expiry"))
                    .append(" account:").append(r.get("account_expiry"))
                    .append(" persistent:").append(r.get("persistent")).append(" existence:").append(r.get("existence"));
            if (r.get("context") instanceof Map<?, ?> context) {
                if (context.get("last_sign_in") != null) {
                    b.append(" last-sign-in:").append(context.get("last_sign_in"));
                }
                if (context.get("account_disabled") != null) {
                    b.append(" disabled:").append(context.get("account_disabled"));
                }
                if (context.get("note") != null) {
                    b.append(" note:").append(safe(String.valueOf(context.get("note"))));
                }
            }
            if (r.get("observed_at") != null) {
                b.append(" observed ").append(r.get("observed_at"));
            }
            b.append('\n');
        }
        return b.toString().stripTrailing();
    }

    private static String where(Map<String, Object> missing) {
        return missing.get("about").equals(missing.get("source")) ? String.valueOf(missing.get("about"))
                : missing.get("source") + ": " + missing.get("about");
    }

    private static String safe(String value) {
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
