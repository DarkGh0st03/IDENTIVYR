package io.identivyr.app.core.governance;

import io.identivyr.access.Reason;
import io.identivyr.app.core.access.DeclarationsFile;
import io.identivyr.app.core.access.SourceLoadingProperties;
import io.identivyr.app.core.command.ReportOutput;
import io.identivyr.app.core.governance.GovernanceEvaluator.RefusedException;
import io.identivyr.app.core.governance.GovernanceEvaluator.RunInProgress;
import io.identivyr.app.core.identity.IdentityProperties;
import io.identivyr.app.core.observation.ConnectorAuthorization;
import io.identivyr.app.core.observation.ObservationIngestProperties;
import io.identivyr.app.core.persistence.CommandDataSource;
import io.identivyr.app.core.projection.JdbcCurrentStateProjection;
import io.identivyr.app.core.projection.ProjectionProperties;
import io.identivyr.governance.Declarations;
import io.identivyr.governance.Evaluation;
import io.identivyr.governance.Facts;
import io.identivyr.governance.GovernanceRules;
import io.identivyr.governance.InvalidDeclarationsException;
import io.identivyr.governance.OwnerRegister;
import io.identivyr.governance.OwnerRegister.Declared;
import io.identivyr.governance.OwnerRegister.Entry;
import io.identivyr.governance.OwnerRegister.SourceReading;
import io.identivyr.identity.EvaluationRefusedException;
import io.identivyr.identity.Results.CorrelationResult;
import io.identivyr.observation.projection.Projection.SourceState;
import io.identivyr.platform.security.commands.CommandEvent;
import io.identivyr.platform.security.commands.CommandEvent.WhenStopped;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.time.Clock;
import java.util.ArrayList;
import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.TreeMap;
import java.util.stream.Stream;
import org.springframework.boot.WebApplicationType;
import org.springframework.boot.builder.SpringApplicationBuilder;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.ConfigurableApplicationContext;
import org.springframework.context.annotation.Bean;
import org.springframework.core.env.Environment;
import tools.jackson.core.json.JsonWriteFeature;
import tools.jackson.databind.SerializationFeature;
import tools.jackson.databind.json.JsonMapper;

/**
 * The {@code owners-report} command (FR-028): who is declared to answer for every identity that rule G02 looks at, on the
 * evidence of the last discoveries and the declarations file named by {@code IDENTIVYR_GOVERNANCE_DECLARATIONS}. It reads
 * what {@code governance-evaluate} reads, gives the answers of the same rule, and records nothing.
 *
 * <p>Options, as arguments: {@code --identivyr.owners-report.format=json|text} and
 * {@code --identivyr.owners-report.person=<HR identifier>}, which leaves only what that person is declared to answer for
 * and the login roles that are declared to be theirs.
 * The report goes to the file named by {@code IDENTIVYR_OWNERS_REPORT} or to standard output. Exit codes: 0 written; 3
 * refused, with no report and the reason on standard error; 1 failed.
 */
public final class OwnersReport {

    private static final String PREFIX = "--identivyr.owners-report.";

    /** What the register does not say, whatever it holds. */
    static final List<String> LIMITS = List.of(
            "the declarations say who answers for an identity; nobody verified it",
            "an identity that is not evaluable is not an identity without an owner",
            "whether a person or a program uses a PostgreSQL role is not known",
            "a directory user without a service principal name is not recognised as a service account, and is not in the list of identities");

    /** Of the command only: the API records each reading. */
    static final String NO_TRACE = "this report reads personal data (HR identifiers, account names), and the audit record has no trace of the reading";

    static final List<String> PERSONAL_ROLES = List.of(
            "a PostgreSQL role is this person's only because the declarations say so; nobody verified it, and it is not a correlation",
            "a PostgreSQL role that the declarations call personal without saying whose it is is not here",
            "the directory accounts that this person holds are not here, unless the declarations name the person as their owner");

    private OwnersReport() {
    }

    /** What was asked. {@code person} is empty for the whole register. */
    record Options(boolean text, Optional<String> person, String[] rest) {

        /** An option that is not understood is refused: ignored, it would give another report than the one asked for. */
        static Options of(String[] args) {
            Map<String, String> own = new TreeMap<>();
            List<String> rest = new ArrayList<>();
            for (String arg : args) {
                int end = arg.indexOf('=');
                String name = end < 0 ? arg : arg.substring(0, end);
                if (name.equals(PREFIX + "format") || name.equals(PREFIX + "person")) {
                    if (end < 0 || arg.substring(end + 1).isBlank() || own.put(name, arg.substring(end + 1)) != null) {
                        throw new RefusedException("option-not-valid");
                    }
                } else if (!name.startsWith("--") || !name.contains(".") || meantForThis(name)) {
                    throw new RefusedException("option-not-valid");
                } else {
                    rest.add(arg);
                }
            }
            boolean text = switch (own.getOrDefault(PREFIX + "format", "json")) {
                case "json" -> false;
                case "text" -> true;
                default -> throw new RefusedException("option-not-valid");
            };
            return new Options(text, Optional.ofNullable(own.get(PREFIX + "person")), rest.toArray(String[]::new));
        }
    }

    /** Spring would not find the setting, and would not say so. */
    private static boolean meantForThis(String name) {
        String letters = name.toLowerCase(Locale.ROOT).replaceAll("[-_]", "");
        return letters.startsWith("identivyr.owner") || letters.contains("ownersreport");
    }

    /** The minimal context; deliberately not a {@code @Configuration} stereotype (see {@code ProjectionReport}). */
    @EnableConfigurationProperties({ObservationIngestProperties.class, ProjectionProperties.class, IdentityProperties.class,
            SourceLoadingProperties.class})
    static class ReportConfiguration {

        @Bean
        GovernanceEvaluator reportEvaluator(Environment env, ObservationIngestProperties ingest, ProjectionProperties projection,
                IdentityProperties identity, SourceLoadingProperties loading) {
            return new GovernanceEvaluator(new JdbcCurrentStateProjection(CommandDataSource.of(env), new ConnectorAuthorization(ingest), projection,
                    ingest.abandonOpenRunsAfter(), Clock.systemUTC()), identity.configuration(), loading.bounds());
        }
    }

    public static int run(String[] args, Map<String, String> environment) {
        return CommandEvent.record(OwnersReport.class, "identivyr-core", "owners-report", WhenStopped.SAY_SO, System.err,
                event -> run(args, environment, event));
    }

    private static int run(String[] args, Map<String, String> environment, CommandEvent event) {
        String file = environment.get(GovernanceEvaluate.DECLARATIONS);
        if (file == null || file.isBlank()) {
            event.reason("declarations-file-not-configured");
            return refused("declarations-file-not-configured");
        }
        try {
            Options options = Options.of(args);
            try (ConfigurableApplicationContext context = new SpringApplicationBuilder(ReportConfiguration.class)
                    .web(WebApplicationType.NONE)
                    .properties("spring.main.banner-mode=off", "logging.level.root=WARN")
                    .run(options.rest())) {
                Declarations declarations = DeclarationsFile.read(Path.of(file));
                Report report = report(context.getBean(GovernanceEvaluator.class), declarations, options.person());
                // Without its last line end, which ReportOutput writes on standard output.
                byte[] out = options.text() ? OwnersText.of(report).stripTrailing().getBytes(StandardCharsets.UTF_8) : json(report);
                ReportOutput.write(out, environment.get("IDENTIVYR_OWNERS_REPORT"));
                return 0;
            }
        } catch (InvalidDeclarationsException e) {
            event.reason("declarations-invalid"); // The message can repeat what the file says.
            return refused("declarations " + e.getMessage());
        } catch (RefusedException e) {
            event.reason(e.code());
            return refused(e.code());
        } catch (EvaluationRefusedException e) {
            event.reason(e.code());
            return refused("correlation " + e.code());
        } catch (IOException | RuntimeException e) {
            System.err.println("owners-report failed: " + e.getClass().getSimpleName());
            event.failed(e).reason("command-failed");
            return 1;
        }
    }

    private static int refused(String reason) {
        System.err.println("owners-report refused: " + reason);
        return 3;
    }

    /** A source the core knows and the declarations do not name. */
    record NotDeclared(String source, String connectorType) {
    }

    /**
     * @param whole every identity: the counts are always of all of them
     * @param shown the part that was asked for
     */
    public record Report(Evaluation evaluation, OwnerRegister whole, OwnerRegister shown, Optional<String> person,
            List<RunInProgress> inProgress, List<NotDeclared> notDeclared) {
    }

    /** @throws RefusedException as {@link GovernanceEvaluator#evaluate}, and if nothing is known of the person */
    public static Report report(GovernanceEvaluator evaluator, Declarations declared, Optional<String> person) {
        return evaluator.read(declared, false, (loaded, correlation) -> {
            Facts facts = ObservedFacts.of(declared, loaded, correlation);
            person.ifPresent(p -> {
                switch (OwnerRegister.known(declared, facts, p)) {
                    case YES -> { }
                    case NO -> throw new RefusedException("person-not-found");
                    case NOT_ESTABLISHED -> throw new RefusedException("person-not-found-and-hr-not-completely-read");
                }
            });
            // Only the answers of G02 are used. Nothing that G04 and G08 need was read, so theirs say nothing.
            Evaluation evaluation = GovernanceRules.evaluate(declared, facts, Optional.empty());
            OwnerRegister whole = OwnerRegister.of(declared, facts, evaluation);
            return new Report(evaluation, whole, person.map(whole::answeredBy).orElse(whole), person, GovernanceEvaluator.inProgress(loaded),
                    notDeclared(whole, correlation));
        });
    }

    /**
     * The whole register of an evaluation that was made of these facts, for {@code governance-evaluate} to save (UIR-003).
     *
     * @param sources every source the core knows
     */
    static Report report(Declarations declared, Facts facts, Evaluation evaluation, List<SourceState> sources, List<RunInProgress> inProgress) {
        OwnerRegister whole = OwnerRegister.of(declared, facts, evaluation);
        return new Report(evaluation, whole, whole, Optional.empty(), inProgress, notDeclared(whole, sources));
    }

    private static List<NotDeclared> notDeclared(OwnerRegister register, CorrelationResult correlation) {
        return notDeclared(register, correlation.sources().stream().map(s -> new NotDeclared(s.source(), String.valueOf(s.connectorType()))));
    }

    private static List<NotDeclared> notDeclared(OwnerRegister register, List<SourceState> sources) {
        return notDeclared(register, sources.stream().map(s -> new NotDeclared(s.source(), String.valueOf(s.connectorType()))));
    }

    private static List<NotDeclared> notDeclared(OwnerRegister register, Stream<NotDeclared> known) {
        List<String> declared = register.sources().stream().map(SourceReading::source).toList();
        return known.filter(s -> !declared.contains(s.source())).toList();
    }

    // --- JSON ---------------------------------------------------------------------------------------------

    private static byte[] json(Report report) {
        // Names come from the sources: nothing of them can move the cursor or the direction of a terminal.
        return JsonMapper.builder().enable(SerializationFeature.INDENT_OUTPUT).enable(JsonWriteFeature.ESCAPE_NON_ASCII).build()
                .writeValueAsString(document(report)).getBytes(StandardCharsets.US_ASCII);
    }

    public static Map<String, Object> document(Report report) {
        Evaluation e = report.evaluation();
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("report", "owners-report/1");
        out.put("evaluated_at", e.evaluatedAt().toString());
        out.put("rules_version", e.rulesVersion());
        out.put("declarations", Map.of("id", e.declarationsId(), "version", e.declarationsVersion(), "digest", e.declarationsDigest()));
        report.person().ifPresent(p -> out.put("person", p));
        out.put("limits", limits(report));
        // Before the list: whoever reads it has to know what it cannot contain.
        out.putAll(sources(report));
        out.put("identities", report.shown().entries().stream().map(OwnersReport::entry).toList());
        out.put("declarations_without_identity", report.shown().withoutIdentity().stream().map(OwnersReport::declared).toList());
        return out;
    }

    /** What is said of the sources, and how many identities they gave. */
    static Map<String, Object> sources(Report report) {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("sources", report.whole().sources().stream().map(s -> source(s, report.inProgress())).toList());
        out.put("sources_not_declared", report.notDeclared().stream().map(s -> Map.of("source", s.source(), "connector_type", s.connectorType())).toList());
        out.put("counts", counts(report.whole().entries()));
        return out;
    }

    static List<String> limits(Report report) {
        List<String> out = new ArrayList<>(LIMITS);
        out.add(NO_TRACE);
        report.person().ifPresent(p -> out.addAll(PERSONAL_ROLES));
        return out;
    }

    private static Map<String, Object> source(SourceReading s, List<RunInProgress> inProgress) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("source", s.source());
        m.put("types", s.types());
        m.put("reading", code(s.reading()));
        m.put("reasons", codes(s.problems()));
        m.put("not_evaluable", s.notEvaluable());
        m.put("run_not_published_yet", inProgress.stream().filter(r -> r.source().equals(s.source())).map(r -> r.status().toLowerCase(Locale.ROOT))
                .findFirst().orElse(null));
        return m;
    }

    /** By type, and then by outcome. */
    static Map<String, Map<String, Integer>> counts(List<Entry> entries) {
        Map<String, Map<String, Integer>> out = new TreeMap<>();
        entries.forEach(e -> out.computeIfAbsent(e.ref().type(), t -> new TreeMap<>())
                .merge(outcome(e), 1, Integer::sum));
        return out;
    }

    /** The answer of G02, or that the declarations disable the rule. */
    static String outcome(Entry e) {
        return e.outcome().map(OwnersReport::code).orElse("not-judged");
    }

    static Map<String, Object> entry(Entry e) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("source", e.ref().source());
        m.put("type", e.ref().type());
        m.put("id", e.ref().nativeId());
        m.put("namespace", e.namespace());
        m.put("name", e.name());
        m.put("nature", code(e.nature()));
        m.put("outcome", e.outcome().map(OwnersReport::code).orElse(null));
        m.put("reasons", codes(e.reasons()));
        m.put("problem", e.problem().map(Enum::name).orElse(null));
        m.put("accepted_until", e.acceptedUntil().map(Object::toString).orElse(null));
        m.put("declared_owner", e.owner().map(o -> o.nativeId()).orElse(null));
        m.put("declared_person", e.person().map(p -> p.nativeId()).orElse(null));
        m.put("observation", code(e.observed().standing()));
        m.put("last_observed", e.observed().since().toString());
        m.put("age", code(e.observed().age()));
        return m;
    }

    private static Map<String, Object> declared(Declared d) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("source", d.source());
        m.put("type", d.type());
        m.put("namespace", d.namespace());
        m.put("name", d.name());
        m.put("declared_as", d.owner().isPresent() ? "owned" : "personal");
        m.put("declared_owner", d.owner().map(o -> o.nativeId()).orElse(null));
        m.put("declared_person", d.person().map(p -> p.nativeId()).orElse(null));
        m.put("reason", code(d.why()));
        m.put("observation", d.standing().map(OwnersReport::code).orElse(null));
        return m;
    }

    static List<String> codes(Collection<Reason> reasons) {
        return reasons.stream().map(r -> r.detail().isEmpty() ? r.code() : r.code() + " " + r.detail()).toList();
    }

    static String code(Enum<?> e) {
        return e.name().toLowerCase(Locale.ROOT).replace('_', '-');
    }
}
