package io.identivyr.app.core.audit;

import java.nio.file.Path;
import java.time.Clock;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

@Configuration(proxyBeanMethods = false)
class AuditConfiguration {

    @Bean
    Clock auditClock() {
        return Clock.systemUTC();
    }

    /** The core does not start without the keys: a reading that names nobody would go unnoticed. */
    @Bean
    ViewedObjects viewedObjects(@Value("${identivyr.viewed-objects.keys-file}") Path file) {
        return ViewedObjects.read(file);
    }
}
