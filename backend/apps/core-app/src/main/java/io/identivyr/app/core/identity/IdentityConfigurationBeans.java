package io.identivyr.app.core.identity;

import io.identivyr.app.core.projection.JdbcCurrentStateProjection;
import javax.sql.DataSource;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

/** The identity derivation (M1.4c, ADR-043): read-only, evaluated on request, nothing persisted. */
@Configuration(proxyBeanMethods = false)
@EnableConfigurationProperties(IdentityProperties.class)
public class IdentityConfigurationBeans {

    @Bean
    IdentityService identityService(JdbcCurrentStateProjection projection, IdentityProperties properties) {
        return new IdentityService(projection, properties);
    }

    @Bean
    IdentityHistoryReader identityHistoryReader(DataSource dataSource) {
        return new IdentityHistoryReader(dataSource);
    }
}
