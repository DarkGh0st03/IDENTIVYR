package io.identivyr.app.core.identity;

import io.identivyr.app.core.observation.ConnectorAuthorization;
import io.identivyr.app.core.observation.ObservationIngestProperties;
import io.identivyr.app.core.projection.JdbcCurrentStateProjection;
import io.identivyr.app.core.projection.ProjectionProperties;
import io.identivyr.identity.EvaluationRefusedException;
import io.identivyr.identity.IdentityConfiguration;
import io.identivyr.identity.IdentityCorrelation;
import io.identivyr.identity.Results.CorrelationResult;
import java.io.IOException;
import java.io.OutputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Clock;
import java.util.Map;
import org.springframework.boot.WebApplicationType;
import org.springframework.boot.builder.SpringApplicationBuilder;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.ConfigurableApplicationContext;
import org.springframework.context.annotation.Bean;
import org.springframework.core.env.Environment;
import org.springframework.jdbc.datasource.DriverManagerDataSource;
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
            DriverManagerDataSource dataSource = new DriverManagerDataSource(env.getRequiredProperty("spring.datasource.url"),
                    env.getRequiredProperty("spring.datasource.username"), env.getProperty("spring.datasource.password", ""));
            return new JdbcCurrentStateProjection(dataSource, new ConnectorAuthorization(ingest), properties,
                    ingest.abandonOpenRunsAfter(), Clock.systemUTC());
        }
    }

    public static int run(String[] args) {
        try (ConfigurableApplicationContext context = new SpringApplicationBuilder(ReportConfiguration.class)
                .web(WebApplicationType.NONE)
                .properties("spring.main.banner-mode=off", "logging.level.root=WARN")
                .run(args)) {
            JdbcCurrentStateProjection projection = context.getBean(JdbcCurrentStateProjection.class);
            IdentityConfiguration configuration = context.getBean(IdentityProperties.class).configuration();
            CorrelationResult result = projection.read(session -> IdentityCorrelation.evaluate(session, configuration));
            Map<String, Object> report = IdentityDocuments.full(result);
            byte[] json = JsonMapper.builder().enable(SerializationFeature.INDENT_OUTPUT).build().writeValueAsBytes(report);
            String target = System.getenv("IDENTIVYR_IDENTITY_REPORT");
            if (target == null || target.isBlank()) {
                OutputStream out = System.out;
                out.write(json);
                out.write('\n');
                out.flush();
            } else {
                Files.write(Path.of(target), json);
            }
            return 0;
        } catch (EvaluationRefusedException e) {
            System.err.println("identity-report refused: " + e.code());
            return 3;
        } catch (IOException | RuntimeException e) {
            System.err.println("identity-report failed: " + e.getClass().getSimpleName());
            return 1;
        }
    }
}
