package io.identivyr.app.core.access;

import io.identivyr.access.AccessEvaluator;
import io.identivyr.access.AccessQuery;
import io.identivyr.access.AccessQuery.Action;
import io.identivyr.access.AccessQuery.Resource;
import io.identivyr.access.AccessQuery.Subject;
import io.identivyr.access.AccessResult;
import io.identivyr.access.Condition;
import io.identivyr.access.EntityRef;
import io.identivyr.access.EvaluationRefusedException;
import io.identivyr.access.Reason;
import io.identivyr.access.directory.DirectoryFacts;
import io.identivyr.access.directory.DirectoryMembershipEvaluator;
import io.identivyr.access.directory.DirectorySubjects;
import io.identivyr.access.inverse.InverseAnswer;
import io.identivyr.access.inverse.InverseAnswer.Line;
import io.identivyr.access.inverse.InverseEvaluator;
import io.identivyr.access.inverse.SubjectCatalog;
import io.identivyr.access.kubernetes.KubernetesFacts;
import io.identivyr.access.kubernetes.KubernetesRbacEvaluator;
import io.identivyr.access.kubernetes.KubernetesSubjects;
import io.identivyr.access.postgresql.PostgresqlEvaluator;
import io.identivyr.access.postgresql.PostgresqlFacts;
import io.identivyr.access.postgresql.PostgresqlRequest;
import io.identivyr.access.postgresql.PostgresqlSubjects;
import io.identivyr.app.core.access.SourceLoader.Loaded;
import io.identivyr.app.core.access.SourceLoader.Refused;
import io.identivyr.app.core.access.SourceLoader.SourceFacts;
import io.identivyr.app.core.command.ReportOutput;
import io.identivyr.app.core.observation.ConnectorAuthorization;
import io.identivyr.app.core.observation.ObservationIngestProperties;
import io.identivyr.app.core.persistence.CommandDataSource;
import io.identivyr.app.core.projection.JdbcCurrentStateProjection;
import io.identivyr.app.core.projection.ProjectionProperties;
import io.identivyr.observation.projection.Projection.EvaluationContext;
import io.identivyr.platform.security.commands.CommandEvent;
import io.identivyr.platform.security.commands.CommandEvent.WhenStopped;
import java.io.IOException;
import java.time.Clock;
import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import javax.sql.DataSource;
import org.springframework.boot.WebApplicationType;
import org.springframework.boot.builder.SpringApplicationBuilder;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.ConfigurableApplicationContext;
import org.springframework.context.annotation.Bean;
import org.springframework.core.env.Environment;
import tools.jackson.databind.json.JsonMapper;

/**
 * An experimental command (M2-9, ADR-055 part A): which observed subjects of one source have one access to one resource, from
 * one read-only projection snapshot, with the core's own configuration and database role. It starts no web server and changes
 * nothing. Subjects are native references of the source; no person is named and no display name is given.
 *
 * <p>It is a main class of its own in the core's jar, like {@link DirectoryMembershipReport}. The question is given by
 * {@code identivyr.inverse-access-report.source}, {@code .action}, {@code .resource-type} and {@code .resource-id}, in the
 * vocabulary of the evaluator of the source. The JSON document goes to the file named by
 * {@code IDENTIVYR_INVERSE_ACCESS_REPORT} or to standard output.
 *
 * <p>Exit codes: 0 answered, UNKNOWN and an incomplete set of subjects included; 3 refused: there is no list, and the
 * document says why; 1 failed.
 */
public final class InverseAccessReport {

    private static final String PREFIX = "identivyr.inverse-access-report.";

    /** What a list does not cover, whatever it holds. */
    static final List<String> LIMITS = List.of(
            "layer L1 only: what the authorization data of the source gives, not whether the subject can log in or reach it",
            "subjects are those the source names: a group is one subject, and no subject is matched to a person",
            "denied subjects are counted, not listed",
            "POTENTIAL is not evaluated yet: that group is empty whatever a subject could give itself");

    private InverseAccessReport() {
    }

    /** What is asked about a source, in the vocabulary of its evaluator. */
    public record Question(String source, String action, String resourceType, String resourceId) {
    }

    /** The minimal context; deliberately not a {@code @Configuration} stereotype (see {@code ProjectionReport}). */
    @EnableConfigurationProperties({ObservationIngestProperties.class, ProjectionProperties.class, SourceLoadingProperties.class})
    static class ReportConfiguration {

        @Bean
        SourceLoader reportLoader(Environment env, ObservationIngestProperties ingest, ProjectionProperties properties,
                SourceLoadingProperties loading) {
            DataSource dataSource = CommandDataSource.of(env);
            return new SourceLoader(new JdbcCurrentStateProjection(dataSource, new ConnectorAuthorization(ingest), properties,
                    ingest.abandonOpenRunsAfter(), Clock.systemUTC()), loading.bounds());
        }
    }

    public static void main(String[] args) {
        System.exit(run(args));
    }

    static int run(String[] args) {
        return CommandEvent.record(InverseAccessReport.class, "identivyr-core", "inverse-access-report", WhenStopped.SAY_SO, System.err, event -> run(args, event));
    }

    private static int run(String[] args, CommandEvent event) {
        try (ConfigurableApplicationContext context = new SpringApplicationBuilder(ReportConfiguration.class)
                .web(WebApplicationType.NONE)
                .properties("spring.main.banner-mode=off", "logging.level.root=WARN")
                .run(args)) {
            Environment env = context.getEnvironment();
            Map<String, Object> report = report(context.getBean(SourceLoader.class), new Question(env.getRequiredProperty(PREFIX + "source"),
                    env.getRequiredProperty(PREFIX + "action"), env.getRequiredProperty(PREFIX + "resource-type"),
                    env.getRequiredProperty(PREFIX + "resource-id")), InverseEvaluator.MAX_CANDIDATES, InverseEvaluator.MAX_WORK);
            byte[] json = JsonMapper.builder().build().writeValueAsBytes(report);
            ReportOutput.write(json, System.getenv("IDENTIVYR_INVERSE_ACCESS_REPORT"));
            if (report.containsKey("refused")) {
                event.reason("refused");
                return 3;
            }
            return 0;
        } catch (IOException | RuntimeException e) {
            System.err.println("inverse-access-report failed: " + e.getClass().getSimpleName());
            event.failed(e).reason("command-failed");
            return 1;
        }
    }

    /** The whole list, or why there is none. The source is loaded once, whatever the number of subjects. */
    public static Map<String, Object> report(SourceLoader loader, Question question, int maxCandidates, long maxWork) {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("report", "inverse-access-report/1");
        out.put("experimental", true);
        out.put("source", question.source());
        out.put("action", question.action());
        out.put("resource", Map.of("type", question.resourceType(), "id", question.resourceId()));
        out.put("limits", LIMITS);
        return switch (loader.loadOnly(List.of(question.source()), KubernetesDomain::reads)) {
            case Refused r -> refused(out, r.reason().name().toLowerCase(Locale.ROOT).replace('_', '-'));
            case Loaded loaded -> answer(out, loaded.context(), loaded.sources().get(question.source()), question, maxCandidates, maxWork);
        };
    }

    private static Map<String, Object> answer(Map<String, Object> out, EvaluationContext context, SourceFacts s, Question q, int maxCandidates, long maxWork) {
        String source = s.state().source();
        return switch (String.valueOf(s.state().connectorType())) {
            case "active-directory" -> s.state().configuredBoundary().isEmpty() ? refused(out, "no-configured-subtree")
                    : ask(out, context, q, DirectoryMembershipEvaluator.of(s.state()), DirectoryMembershipEvaluator.NAME + "/"
                            + DirectoryMembershipEvaluator.VERSION, DirectoryMembershipEvaluator.DOMAIN, new DirectorySubjects(s.state(), context),
                            DirectoryDomain.facts(s),
                            new EntityRef(source, "ad.user", "00000000-0000-0000-0000-000000000000"), maxCandidates, maxWork);
            case "kubernetes" -> ask(out, context, q, new KubernetesRbacEvaluator(), KubernetesRbacEvaluator.NAME + "/" + KubernetesRbacEvaluator.VERSION,
                    KubernetesRbacEvaluator.DOMAIN, new KubernetesSubjects(s.state(), context),
                    KubernetesDomain.facts(s), new EntityRef(source, "k8s.user", "anybody"), maxCandidates, maxWork);
            case "postgresql" -> ask(out, context, q, new PostgresqlEvaluator(), PostgresqlEvaluator.NAME + "/" + PostgresqlEvaluator.VERSION,
                    PostgresqlEvaluator.DOMAIN, new PostgresqlSubjects(s.state(), context),
                    PostgresqlDomain.facts(s), PostgresqlRequest.everybody(source), maxCandidates, maxWork);
            default -> refused(out, "no-evaluator-for-this-source");
        };
    }

    /** @param anybody a subject the evaluator accepts, to tell a question it does not know from a failure while it answers */
    private static <F> Map<String, Object> ask(Map<String, Object> out, EvaluationContext context, Question q, AccessEvaluator<F> evaluator,
            String name, Map<String, String> domain, SubjectCatalog<F> catalog, F facts, EntityRef anybody, int maxCandidates, long maxWork) {
        Action action;
        Resource resource;
        try {
            action = new Action(q.action());
            resource = new Resource(new EntityRef(q.source(), q.resourceType(), q.resourceId()));
            evaluator.dependencies(new AccessQuery(new Subject(anybody), action, resource));
        } catch (IllegalArgumentException e) {
            return refused(out, "not-a-question-of-this-source");
        }
        InverseAnswer a;
        try {
            a = new InverseEvaluator<>(evaluator, catalog, maxCandidates, maxWork).whoCan(action, resource, facts);
        } catch (EvaluationRefusedException e) {
            return refused(out, e.bound());
        }
        out.put("evaluated_at", context.evaluatedAt().toString());
        out.put("evaluator", name);
        out.put("domain", new TreeMap<>(domain));
        out.put("layer", a.layer().name());
        // Before the lists: whoever reads them has to know what they cannot contain.
        out.put("subject_set", a.enumerable() ? Map.of("enumerable", true)
                : Map.of("enumerable", false, "notice", InverseAnswer.SUBJECT_SET_NOT_ENUMERABLE, "reasons", codes(a.notEnumerable())));
        out.put("counts", counts(a));
        out.put("denied_answers_by_reason", a.deniedReasons());
        out.put("confirmed", lines(a.confirmed()));
        out.put("potential", lines(a.potential()));
        out.put("unknown", lines(a.unknown()));
        if (!a.notEvaluated().isEmpty()) {
            out.put("not_evaluated", a.notEvaluated().stream().map(e -> Map.of("type", e.type(), "id", e.nativeId())).toList());
        }
        return out;
    }

    private static Map<String, Integer> counts(InverseAnswer a) {
        Map<String, Integer> out = new LinkedHashMap<>();
        out.put("subjects", a.candidates());
        out.put("CONFIRMED", a.confirmed().size());
        out.put("POTENTIAL", a.potential().size());
        out.put("UNKNOWN", a.unknown().size());
        out.put("DENIED", a.denied());
        out.put("NOT_EVALUATED", a.notEvaluated().size());
        return out;
    }

    private static List<Map<String, Object>> lines(List<Line> lines) {
        return lines.stream().map(l -> {
            Map<String, Object> line = new LinkedHashMap<>();
            line.put("type", l.subject().type());
            line.put("id", l.subject().nativeId());
            l.result().currency().ifPresent(c -> line.put("currency", c.name()));
            line.put("reasons", codes(l.result().reasons()));
            if (!l.notes().isEmpty()) {
                line.put("notes", codes(l.notes()));
            }
            if (!l.result().query().subject().ref().equals(l.subject())) {
                line.put("asked_as", l.result().query().subject().ref().nativeId());
            }
            Set<Condition> open = switch (l.result()) {
                case AccessResult.Unknown u -> u.residual();
                case AccessResult.Potential p -> p.openPreconditions();
                default -> Set.of();
            };
            if (!open.isEmpty()) {
                line.put("open_conditions", codes(open.stream().map(Condition::about).toList()));
            }
            if (!l.result().conditionalOn().isEmpty()) {
                line.put("conditional_on", l.result().conditionalOn());
            }
            return line;
        }).toList();
    }

    private static List<String> codes(Collection<Reason> reasons) {
        return reasons.stream().map(r -> r.detail().isEmpty() ? r.code() : r.code() + " " + r.detail()).toList();
    }

    private static Map<String, Object> refused(Map<String, Object> out, String code) {
        out.put("refused", Map.of("code", code, "meaning", "there is no list of subjects: this says nothing about anybody's access"));
        return out;
    }
}
