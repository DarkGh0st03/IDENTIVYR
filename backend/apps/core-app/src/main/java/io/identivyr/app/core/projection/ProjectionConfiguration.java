package io.identivyr.app.core.projection;

import io.identivyr.app.core.observation.ConnectorAuthorization;
import io.identivyr.app.core.observation.ObservationIngestProperties;
import java.time.Clock;
import javax.sql.DataSource;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

/** The current-state projection (M1.4b, ADR-042): read-only, evaluated on request, nothing materialized. */
@Configuration(proxyBeanMethods = false)
@EnableConfigurationProperties(ProjectionProperties.class)
public class ProjectionConfiguration {

    @Bean
    JdbcCurrentStateProjection currentStateProjection(DataSource dataSource, ConnectorAuthorization authorization,
            ProjectionProperties properties, ObservationIngestProperties ingest, Clock clock) {
        return new JdbcCurrentStateProjection(dataSource, authorization, properties, ingest.abandonOpenRunsAfter(), clock);
    }

    @Bean
    ProjectionCursor projectionCursor() {
        return new ProjectionCursor();
    }
}
