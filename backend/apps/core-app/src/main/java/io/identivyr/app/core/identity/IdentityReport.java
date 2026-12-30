package io.identivyr.app.core.identity;

import io.identivyr.app.core.command.ReportOutput;
import io.identivyr.app.core.observation.ConnectorAuthorization;
import io.identivyr.app.core.observation.ObservationIngestProperties;
import io.identivyr.app.core.persistence.CommandDataSource;
import io.identivyr.app.core.projection.JdbcCurrentStateProjection;
import io.identivyr.app.core.projection.ProjectionProperties;
import io.identivyr.identity.EvaluationRefusedException;
import io.identivyr.identity.IdentityConfiguration;
import io.identivyr.identity.IdentityCorrelation;
import io.identivyr.identity.Results.CorrelationResult;
import io.identivyr.platform.security.commands.CommandEvent;
import io.identivyr.platform.security.commands.CommandEvent.WhenStopped;
import java.io.IOException;
import java.time.Clock;
import java.util.Map;
import javax.sql.DataSource;
import org.springframework.boot.WebApplicationType;
import org.springframework.boot.builder.SpringApplicationBuilder;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.ConfigurableApplicationContext;
import org.springframework.context.annotation.Bean;
import org.springframework.core.env.Environment;
import tools.jackson.databind.SerializationFeature;
import tools.jackson.databind.json.JsonMapper;

/**
 * The {@code identity-report} command (M1.4c): evaluates the identity derivation once, in one read-only
 * projection snapshot, with the core's own configuration and database role, and writes the complete result
 * as JSON to the file named by {@code IDENTIVYR_IDENTITY_REPORT} or to standard output. Starts no web
 * server and no ingest listener, and changes nothing. Exit codes: 0 written; 3 refused (a bound or a
 * configuration mismatch, named on standard error); 1 failed.
 */
public final class IdentityReport {

    private IdentityReport() {
    }

    /** The minimal context; deliberately not a {@code @Configuration} stereotype (see {@code ProjectionReport}). */
    @EnableConfigurationProperties({ObservationIngestProperties.class, ProjectionProperties.class, IdentityProperties.class})
    static class ReportConfiguration {

        @Bean
        JdbcCurrentStateProjection reportProjection(Environment env, ObservationIngestProperties ingest,
                ProjectionProperties properties) {
            DataSource dataSource = CommandDataSource.of(env);
            return new JdbcCurrentStateProjection(dataSource, new ConnectorAuthorization(ingest), properties,
                    ingest.abandonOpenRunsAfter(), Clock.systemUTC());
        }
    }

    public static int run(String[] args) {
        return CommandEvent.record(IdentityReport.class, "identivyr-core", "identity-report", WhenStopped.SAY_SO, System.err, event -> run(args, event));
    }

    private static int run(String[] args, CommandEvent event) {
        try (ConfigurableApplicationContext context = new SpringApplicationBuilder(ReportConfiguration.class)
                .web(WebApplicationType.NONE)
                .properties("spring.main.banner-mode=off", "logging.level.root=WARN")
                .run(args)) {
            JdbcCurrentStateProjection projection = context.getBean(JdbcCurrentStateProjection.class);
            IdentityConfiguration configuration = context.getBean(IdentityProperties.class).configuration();
            CorrelationResult result = projection.read(session -> IdentityCorrelation.evaluate(session, configuration));
            Map<String, Object> report = IdentityDocuments.full(result);
            byte[] json = JsonMapper.builder().enable(SerializationFeature.INDENT_OUTPUT).build().writeValueAsBytes(report);
            ReportOutput.write(json, System.getenv("IDENTIVYR_IDENTITY_REPORT"));
            return 0;
        } catch (EvaluationRefusedException e) {
            System.err.println("identity-report refused: " + e.code());
            event.reason(e.code());
            return 3;
        } catch (IOException | RuntimeException e) {
            System.err.println("identity-report failed: " + e.getClass().getSimpleName());
            event.failed(e).reason("command-failed");
            return 1;
        }
    }
}
