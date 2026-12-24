package io.identivyr.app.core.access;

import io.identivyr.observation.projection.CurrentStateProjection;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

/** The loader of M2-1. The access API uses it (M2-11); the experimental {@link AccessReport} builds its own from the same bounds. */
@Configuration(proxyBeanMethods = false)
@EnableConfigurationProperties(SourceLoadingProperties.class)
public class SourceLoadingConfiguration {

    @Bean
    SourceLoader sourceLoader(CurrentStateProjection projection, SourceLoadingProperties properties) {
        return new SourceLoader(projection, properties.bounds());
    }
}
