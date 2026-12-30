package io.identivyr.app.core.access;

import io.identivyr.access.AccessQuery;
import io.identivyr.access.AccessResult;
import io.identivyr.access.AccessResult.Confirmed;
import io.identivyr.access.AccessResult.Denied;
import io.identivyr.access.AccessResult.Unknown;
import io.identivyr.access.DependencySet;
import io.identivyr.access.EvaluationProvenance;
import io.identivyr.access.EvaluationRefusedException;
import io.identivyr.access.Witness;
import io.identivyr.access.kubernetes.KubernetesFacts;
import io.identivyr.access.kubernetes.KubernetesRbacEvaluator;
import io.identivyr.access.kubernetes.KubernetesRequest;
import io.identivyr.app.core.access.SourceLoader.Loaded;
import io.identivyr.app.core.access.SourceLoader.Refused;
import io.identivyr.app.core.access.SourceLoader.SourceFacts;
import io.identivyr.app.core.command.ReportOutput;
import io.identivyr.app.core.observation.ConnectorAuthorization;
import io.identivyr.app.core.observation.ObservationIngestProperties;
import io.identivyr.app.core.persistence.CommandDataSource;
import io.identivyr.app.core.projection.JdbcCurrentStateProjection;
import io.identivyr.app.core.projection.ProjectionProperties;
import io.identivyr.platform.security.commands.CommandEvent;
import io.identivyr.platform.security.commands.CommandEvent.WhenStopped;
import java.io.IOException;
import java.time.Clock;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import javax.sql.DataSource;
import org.springframework.boot.WebApplicationType;
import org.springframework.boot.builder.SpringApplicationBuilder;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.ConfigurableApplicationContext;
import org.springframework.context.annotation.Bean;
import org.springframework.core.env.Environment;
import tools.jackson.core.JacksonException;
import tools.jackson.databind.SerializationFeature;
import tools.jackson.databind.json.JsonMapper;

/**
 * The experimental {@code access-report} command (M2-4, ADR-048): answers <b>one</b> Kubernetes RBAC query from one
 * read-only projection snapshot, with the core's own configuration and database role, and writes the answer with its
 * evidence as JSON to the file named by {@code IDENTIVYR_ACCESS_REPORT} or to standard output. It starts no web server
 * and changes nothing. The query is a set of {@code --identivyr.access-report.*} arguments, declared groups included:
 * the product has no list of anybody's groups.
 *
 * <p>Exit codes: 0 answered, UNKNOWN included; 3 refused: no answer about access was given, and the document says why;
 * 1 failed.
 */
public final class AccessReport {

    /** What an answer does not cover, whatever it is. */
    static final List<String> LIMITS = List.of(
            "layer L1 only: what the RBAC objects grant, not whether the subject can log in or reach the API server",
            "clusters whose authorizers are Node,RBAC: webhooks, ABAC and other authorizers are not evaluated",
            "admission control and object validation are not evaluated: a granted request can still be refused",
            "whether a resource that is not part of Kubernetes itself is namespaced is not known: an answer that depends on it says so",
            "a ServiceAccount is assumed to authenticate with its own tokens: a client certificate with its name can carry other groups",
            "the groups of a user are not observed; a declared group is a hypothesis of the query and not a fact",
            "impersonation, and what a grant allows to obtain indirectly, are not evaluated",
            "roles, bindings, rules and subjects are read in separate lists: no decided answer is contemporary");

    private AccessReport() {
    }

    /** The minimal context; deliberately not a {@code @Configuration} stereotype (see {@code ProjectionReport}). */
    @EnableConfigurationProperties({ObservationIngestProperties.class, ProjectionProperties.class, SourceLoadingProperties.class,
        AccessReportProperties.class})
    static class ReportConfiguration {

        @Bean
        SourceLoader reportLoader(Environment env, ObservationIngestProperties ingest, ProjectionProperties properties,
                SourceLoadingProperties loading) {
            DataSource dataSource = CommandDataSource.of(env);
            return new SourceLoader(new JdbcCurrentStateProjection(dataSource, new ConnectorAuthorization(ingest), properties,
                    ingest.abandonOpenRunsAfter(), Clock.systemUTC()), loading.bounds());
        }
    }

    public static int run(String[] args) {
        return CommandEvent.record(AccessReport.class, "identivyr-core", "access-report", WhenStopped.SAY_SO, System.err, event -> run(args, event));
    }

    private static int run(String[] args, CommandEvent event) {
        try (ConfigurableApplicationContext context = new SpringApplicationBuilder(ReportConfiguration.class)
                .web(WebApplicationType.NONE)
                .properties("spring.main.banner-mode=off", "logging.level.root=WARN")
                .run(args)) {
            Map<String, Object> report = report(context.getBean(SourceLoader.class), context.getBean(AccessReportProperties.class));
            byte[] json = JsonMapper.builder().enable(SerializationFeature.INDENT_OUTPUT).build().writeValueAsBytes(report);
            ReportOutput.write(json, System.getenv("IDENTIVYR_ACCESS_REPORT"));
            if (report.containsKey("refused")) {
                event.reason("refused");
                return 3;
            }
            return 0;
        } catch (IOException | RuntimeException e) {
            System.err.println("access-report failed: " + e.getClass().getSimpleName());
            event.failed(e).reason("command-failed");
            return 1;
        }
    }

    /** The whole answer, or why there is none. */
    public static Map<String, Object> report(SourceLoader loader, AccessReportProperties p) {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("report", "access-report/1");
        out.put("experimental", true);
        AccessQuery query;
        Optional<List<String>> groups;
        try {
            groups = Optional.ofNullable(p.declaredGroups()).map(AccessReport::groups);
            query = request(p).askedFor(p.source(), p.user());
        } catch (IllegalArgumentException e) {
            return refused(out, "invalid-query", e.getMessage());
        }
        out.put("query", query(p, groups));
        switch (loader.loadOnly(List.of(p.source()), KubernetesDomain::reads)) {
            case Refused r -> {
                return refused(out, r.reason().name().toLowerCase(java.util.Locale.ROOT).replace('_', '-'), "nothing was loaded");
            }
            case Loaded loaded -> {
                SourceFacts s = loaded.sources().get(p.source());
                if (s.state().connectorType() != null && !s.state().connectorType().equals("kubernetes")) {
                    return refused(out, "not-a-kubernetes-source", "the source is read by another kind of connector");
                }
                KubernetesFacts facts = KubernetesDomain.facts(s);
                AccessResult result;
                try {
                    result = new KubernetesRbacEvaluator().evaluate(query, facts,
                            KubernetesRbacEvaluator.provenance(loaded.context(), p.source(), groups));
                } catch (EvaluationRefusedException e) {
                    return refused(out, e.bound(), "the evaluation would exceed its bound");
                } catch (IllegalArgumentException e) {
                    return refused(out, "invalid-query", e.getMessage());
                }
                result(out, result);
                return out;
            }
        }
    }

    private static Map<String, Object> refused(Map<String, Object> out, String code, String why) {
        Map<String, Object> r = new LinkedHashMap<>();
        r.put("code", code);
        r.put("why", why);
        r.put("meaning", "no answer about access: this is neither DENIED nor UNKNOWN");
        out.put("refused", r);
        return out;
    }

    private static List<String> groups(String json) {
        try {
            List<String> groups = List.of(JsonMapper.shared().readValue(json, String[].class));
            if (groups.stream().anyMatch(String::isBlank)) {
                throw new IllegalArgumentException("a declared group has no name");
            }
            return groups;
        } catch (JacksonException | NullPointerException e) {
            throw new IllegalArgumentException("declared groups are a JSON array of names");
        }
    }

    private static KubernetesRequest request(AccessReportProperties p) {
        if (p.source() == null || p.source().isBlank() || p.user() == null || p.user().isBlank()) {
            throw new IllegalArgumentException("a query names a source and a user");
        }
        if (p.url() != null) {
            return new KubernetesRequest(p.verb(), p.apiGroup(), p.resource(), p.subresource(), p.namespace(), p.name(), p.url());
        }
        return KubernetesRequest.resource(p.verb(), p.apiGroup(), p.resource(), p.subresource(),
                p.namespace(), p.name());
    }

    private static Map<String, Object> query(AccessReportProperties p, Optional<List<String>> groups) {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("source", p.source());
        out.put("user", p.user());
        out.put("declared_groups", groups.orElse(null));
        out.put("verb", p.verb());
        out.put("api_group", p.apiGroup());
        out.put("resource", p.resource());
        out.put("subresource", p.subresource());
        out.put("namespace", p.namespace());
        out.put("name", p.name());
        out.put("url", p.url());
        return out;
    }

    private static void result(Map<String, Object> out, AccessResult r) {
        out.put("layer", r.layer().name());
        out.put("outcome", r.outcome().name());
        out.put("currency", r.currency().map(Enum::name).orElse(null));
        out.put("definitive", r.definitive());
        out.put("conditional_on", r.conditionalOn());
        out.put("reasons", r.reasons().stream().map(x -> pair(x.code(), x.detail())).toList());
        switch (r) {
            case Confirmed c -> out.put("witness", c.witness().steps().stream().map(AccessReport::step).toList());
            case Denied d -> out.put("coverage", d.coverage().entries().stream().map(AccessReport::entry).toList());
            case Unknown u -> out.put("would_decide", u.residual().stream().map(x -> pair(x.about().code(), x.about().detail())).toList());
            case AccessResult.Potential p -> throw new IllegalStateException("this evaluator has no POTENTIAL");
        }
        EvaluationProvenance p = r.provenance();
        Map<String, Object> provenance = new LinkedHashMap<>();
        provenance.put("evaluated_at", p.evaluatedAt().toString());
        provenance.put("configuration_digest", p.configurationDigest());
        provenance.put("epochs", p.epochs());
        provenance.put("evaluator", p.evaluator());
        provenance.put("evaluator_version", p.evaluatorVersion());
        provenance.put("domain", p.domain());
        provenance.put("assumptions", p.assumptions());
        out.put("provenance", provenance);
        Map<String, Object> digests = new LinkedHashMap<>();
        digests.put("semantic", r.semanticDigest());
        digests.put("content", r.contentDigest());
        digests.put("context", r.contextDigest());
        out.put("digests", digests);
        out.put("limits", LIMITS);
    }

    private static Map<String, Object> pair(String code, String detail) {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("code", code);
        out.put("detail", detail);
        return out;
    }

    private static Map<String, Object> step(Witness.Step s) {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("kind", s.kind().name());
        out.put("name", s.name());
        out.put("from", Map.of("type", s.from().type(), "id", s.from().nativeId()));
        out.put("to", Map.of("type", s.to().type(), "id", s.to().nativeId()));
        out.put("applicability", s.applicability() == null ? null : s.applicability().name());
        out.put("findings", s.findings());
        out.put("run", s.runId() == null ? null : s.runId().toString());
        out.put("observation", s.observationId() == null ? null : s.observationId().toString());
        return out;
    }

    private static Map<String, Object> entry(DependencySet.Entry e) {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("partition", e.state().entry().partition());
        out.put("kind", e.state().entry().kind().name());
        out.put("type", e.state().entry().type());
        out.put("latest_result", String.valueOf(e.state().latestResult()));
        out.put("freshness", String.valueOf(e.state().freshness()));
        return out;
    }
}
