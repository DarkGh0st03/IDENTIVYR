package io.identivyr.app.core.projection;

import io.identivyr.app.core.observation.ConnectorAuthorization;
import io.identivyr.app.core.observation.ObservationIngestProperties;
import io.identivyr.observation.projection.CurrentStateProjection.ObjectKey;
import io.identivyr.observation.projection.CurrentStateProjection.ProjectionSession;
import io.identivyr.observation.projection.CurrentStateProjection.RelationshipKey;
import io.identivyr.observation.projection.Projection.ObjectState;
import io.identivyr.observation.projection.Projection.RelationshipState;
import io.identivyr.observation.projection.Projection.SourceState;
import java.io.IOException;
import java.io.OutputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Clock;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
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
 * The {@code projection-report} command (M1.4b): evaluates the projection once, in one read-only
 * snapshot, with the core's own configuration (the same files and the same runtime database role), and
 * writes every source, coverage entry, object and relationship as JSON, to the file named by
 * {@code IDENTIVYR_PROJECTION_REPORT} or to standard output. Starts no web server and no ingest listener,
 * and changes nothing. Used by the lab scenarios to check the projection from outside the process.
 */
public final class ProjectionReport {

    /** Objects or relationships per source beyond which the report stops (and says so). */
    static final int MAX_ITEMS = 200_000;

    private ProjectionReport() {
    }

    /**
     * The minimal context: configuration binding, the platform database, the projection. Deliberately not a
     * {@code @Configuration} stereotype, so that component scanning of the core runtime never picks it up;
     * only {@link #run} registers it, as the primary source of its own context.
     */
    @EnableConfigurationProperties({ObservationIngestProperties.class, ProjectionProperties.class})
    static class ReportConfiguration {

        @Bean
        JdbcCurrentStateProjection reportProjection(Environment env, ObservationIngestProperties ingest,
                ProjectionProperties properties) {
            // One connection for the one read-only session; the runtime role, as the core itself uses.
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
            int pageSize = projection.properties().maxPageSize();
            Map<String, Object> report = projection.read(session -> report(session, pageSize));
            byte[] json = JsonMapper.builder().enable(SerializationFeature.INDENT_OUTPUT).build().writeValueAsBytes(report);
            String target = System.getenv("IDENTIVYR_PROJECTION_REPORT");
            if (target == null || target.isBlank()) {
                OutputStream out = System.out;
                out.write(json);
                out.write('\n');
                out.flush();
            } else {
                Files.write(Path.of(target), json);
            }
            return 0;
        } catch (IOException | RuntimeException e) {
            System.err.println("projection-report failed: " + e.getClass().getSimpleName());
            return 1;
        }
    }

    static Map<String, Object> report(ProjectionSession session, int pageSize) {
        Map<String, Object> report = new LinkedHashMap<>();
        report.put("context", ProjectionDocuments.context(session.context()));
        List<Map<String, Object>> sources = new ArrayList<>();
        for (SourceState s : session.sources()) {
            Map<String, Object> doc = new LinkedHashMap<>();
            doc.put("source", ProjectionDocuments.source(s));
            doc.put("coverage", session.coverage(s.source()).stream().map(ProjectionDocuments::entry).toList());
            List<Map<String, Object>> objects = new ArrayList<>();
            Optional<ObjectKey> afterObject = Optional.empty();
            boolean truncated = false;
            while (true) {
                List<ObjectState> page = session.objects(s.source(), afterObject, pageSize);
                page.forEach(o -> objects.add(ProjectionDocuments.object(o)));
                if (page.size() < pageSize) {
                    break;
                }
                if (objects.size() >= MAX_ITEMS) {
                    truncated = true;
                    break;
                }
                afterObject = Optional.of(new ObjectKey(page.getLast().type(), page.getLast().nativeId()));
            }
            List<Map<String, Object>> relationships = new ArrayList<>();
            Optional<RelationshipKey> afterRelationship = Optional.empty();
            while (true) {
                List<RelationshipState> page = session.relationships(s.source(), afterRelationship, pageSize);
                page.forEach(r -> relationships.add(ProjectionDocuments.relationship(r)));
                if (page.size() < pageSize) {
                    break;
                }
                if (relationships.size() >= MAX_ITEMS) {
                    truncated = true;
                    break;
                }
                RelationshipState last = page.getLast();
                afterRelationship = Optional.of(new RelationshipKey(last.type(), last.from().type(), last.from().nativeId(),
                        last.to().type(), last.to().nativeId()));
            }
            doc.put("objects", objects);
            doc.put("relationships", relationships);
            doc.put("truncated", truncated);
            sources.add(doc);
        }
        report.put("sources", sources);
        return report;
    }
}
