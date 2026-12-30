package io.identivyr.app.core.access;

import io.identivyr.access.AccessResult;
import io.identivyr.access.AccessResult.Outcome;
import io.identivyr.access.EntityRef;
import io.identivyr.access.EvaluationProvenance;
import io.identivyr.access.EvaluationRefusedException;
import io.identivyr.access.Reason;
import io.identivyr.access.directory.DirectoryFacts;
import io.identivyr.access.directory.DirectoryMembershipEvaluator;
import io.identivyr.app.core.access.SourceLoader.Loaded;
import io.identivyr.app.core.access.SourceLoader.Refused;
import io.identivyr.app.core.access.SourceLoader.SourceFacts;
import io.identivyr.app.core.command.ReportOutput;
import io.identivyr.app.core.observation.ConnectorAuthorization;
import io.identivyr.app.core.observation.ObservationIngestProperties;
import io.identivyr.app.core.persistence.CommandDataSource;
import io.identivyr.app.core.projection.JdbcCurrentStateProjection;
import io.identivyr.app.core.projection.ProjectionProperties;
import io.identivyr.observation.projection.Projection.Applicability;
import io.identivyr.observation.projection.Projection.ObjectState;
import io.identivyr.platform.security.commands.CommandEvent;
import io.identivyr.platform.security.commands.CommandEvent.WhenStopped;
import java.io.IOException;
import java.time.Clock;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;
import javax.sql.DataSource;
import org.springframework.boot.WebApplicationType;
import org.springframework.boot.builder.SpringApplicationBuilder;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.ConfigurableApplicationContext;
import org.springframework.context.annotation.Bean;
import org.springframework.core.env.Environment;
import tools.jackson.databind.json.JsonMapper;

/**
 * An experimental command (M2-8, ADR-050): whether each observed account and group of one Active Directory source is a
 * member of each observed group, from one read-only projection snapshot, with the core's own configuration and database
 * role. It serves the laboratory comparison and the UNKNOWN rates. It starts no web server and changes nothing.
 *
 * <p>It is a main class of its own in the core's jar:
 * {@code java -Dloader.main=io.identivyr.app.core.access.DirectoryMembershipReport -cp core.jar
 * org.springframework.boot.loader.launch.PropertiesLauncher --identivyr.directory-membership-report.source=KEY}. The JSON
 * document goes to the file named by {@code IDENTIVYR_DIRECTORY_MEMBERSHIP_REPORT} or to standard output.
 *
 * <p>Exit codes: 0 answered, UNKNOWN included; 3 refused: no answer was given, and the document says why; 1 failed.
 */
public final class DirectoryMembershipReport {

    /** Questions of one report. A laboratory value. */
    static final int MAX_QUESTIONS = 1_000_000;
    private static final Set<String> PRINCIPALS = Set.of("ad.user", "ad.computer", "ad.group");

    /** What an answer does not cover, whatever it is. */
    static final List<String> LIMITS = List.of(
            "layer L1 only: the membership the directory stores, not the token of a logon and not access to anything",
            "one domain: members and groups of other domains, trusts and SID history are not evaluated",
            "what a connector before 0.2.0 read decides nothing: evidence-from-superseded-connector until a later one has completed a discovery",
            "a disabled account is still a member: account_disabled is given beside the answers",
            "groups that nobody maintains, such as Authenticated Users, are not evaluated");

    private DirectoryMembershipReport() {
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
        return CommandEvent.record(DirectoryMembershipReport.class, "identivyr-core", "directory-membership-report", WhenStopped.SAY_SO, System.err, event -> run(args, event));
    }

    private static int run(String[] args, CommandEvent event) {
        try (ConfigurableApplicationContext context = new SpringApplicationBuilder(ReportConfiguration.class)
                .web(WebApplicationType.NONE)
                .properties("spring.main.banner-mode=off", "logging.level.root=WARN")
                .run(args)) {
            Map<String, Object> report = report(context.getBean(SourceLoader.class),
                    context.getEnvironment().getRequiredProperty("identivyr.directory-membership-report.source"), MAX_QUESTIONS);
            byte[] json = JsonMapper.builder().build().writeValueAsBytes(report);
            ReportOutput.write(json, System.getenv("IDENTIVYR_DIRECTORY_MEMBERSHIP_REPORT"));
            if (report.containsKey("refused")) {
                event.reason("refused");
                return 3;
            }
            return 0;
        } catch (IOException | RuntimeException e) {
            System.err.println("directory-membership-report failed: " + e.getClass().getSimpleName());
            event.failed(e).reason("command-failed");
            return 1;
        }
    }

    /** All the answers, or why there is none. */
    public static Map<String, Object> report(SourceLoader loader, String source, int maxQuestions) {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("report", "directory-membership-report/1");
        out.put("experimental", true);
        out.put("source", source);
        out.put("limits", LIMITS);
        return switch (loader.load(List.of(source))) {
            case Refused r -> refused(out, r.reason().name().toLowerCase(Locale.ROOT).replace('_', '-'));
            case Loaded loaded -> answers(out, loaded, loaded.sources().get(source), maxQuestions);
        };
    }

    private static Map<String, Object> answers(Map<String, Object> out, Loaded loaded, SourceFacts s, int maxQuestions) {
        if (!"active-directory".equals(s.state().connectorType())) {
            return refused(out, "not-an-active-directory-source");
        }
        if (s.state().configuredBoundary().isEmpty()) {
            return refused(out, "no-configured-subtree");
        }
        List<ObjectState> principals = s.objects().stream().filter(o -> PRINCIPALS.contains(o.type()) && observed(o)).toList();
        List<ObjectState> groups = principals.stream().filter(o -> o.type().equals("ad.group")).toList();
        if ((long) principals.size() * groups.size() > maxQuestions) {
            return refused(out, "too-many-questions");
        }
        DirectoryFacts facts = DirectoryDomain.facts(s);
        DirectoryMembershipEvaluator evaluator = DirectoryMembershipEvaluator.of(s.state());
        EvaluationProvenance provenance = DirectoryMembershipEvaluator.provenance(loaded.context(), s.state().source());
        Map<String, Integer> counts = new TreeMap<>();
        Map<String, Integer> unknown = new TreeMap<>();
        List<Map<String, Object>> answers = new ArrayList<>();
        for (ObjectState p : principals) {
            Map<String, List<String>> byOutcome = new TreeMap<>();
            for (ObjectState g : groups) {
                AccessResult r;
                try {
                    r = evaluator.evaluate(DirectoryMembershipEvaluator.query(ref(p), ref(g)), facts, provenance);
                } catch (EvaluationRefusedException e) {
                    return refused(out, e.bound());
                }
                String outcome = r.outcome() + (r.outcome() == Outcome.UNKNOWN || r.definitive() ? "" : "_UNCERTAIN");
                byOutcome.computeIfAbsent(outcome, k -> new ArrayList<>()).add(g.nativeId());
                counts.merge(outcome, 1, Integer::sum);
                if (r.outcome() == Outcome.UNKNOWN) {
                    codes(r).forEach(c -> unknown.merge(c, 1, Integer::sum));
                }
            }
            Map<String, Object> answer = new LinkedHashMap<>();
            answer.put("type", p.type());
            answer.put("id", p.nativeId());
            String disabled = p.applicableVersion() == null ? null : p.applicableVersion().facts().get("account_disabled");
            if (disabled != null) {
                answer.put("account_disabled", disabled);
            }
            answer.put("groups", byOutcome);
            answers.add(answer);
        }
        out.put("evaluated_at", loaded.context().evaluatedAt().toString());
        out.put("evaluator", DirectoryMembershipEvaluator.NAME + "/" + DirectoryMembershipEvaluator.VERSION);
        out.put("domain", new TreeMap<>(DirectoryMembershipEvaluator.DOMAIN));
        out.put("counts", counts);
        out.put("unknown_answers_by_reason", unknown);
        out.put("answers", answers);
        return out;
    }

    /** Each reason once for an answer. One about coverage keeps the entry it names, so the partition is in the count. */
    private static Set<String> codes(AccessResult r) {
        Set<String> codes = new TreeSet<>();
        for (Reason x : r.reasons()) {
            codes.add(x.code().startsWith("coverage-") ? x.code() + " " + x.detail() : x.code());
        }
        return codes;
    }

    private static boolean observed(ObjectState o) {
        return o.applicability() == Applicability.CONTEMPORARY || o.applicability() == Applicability.UNCERTAIN;
    }

    private static EntityRef ref(ObjectState o) {
        return new EntityRef(o.source(), o.type(), o.nativeId());
    }

    private static Map<String, Object> refused(Map<String, Object> out, String code) {
        out.put("refused", Map.of("code", code, "meaning", "no answer about membership: this is neither DENIED nor UNKNOWN"));
        return out;
    }
}
