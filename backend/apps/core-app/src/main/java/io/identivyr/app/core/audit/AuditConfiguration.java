package io.identivyr.app.core.audit;

import io.identivyr.app.core.api.AdminSessionController;
import io.identivyr.app.core.api.LedgerController;
import io.identivyr.app.core.api.ObservationRunAdministrationController;
import java.time.Clock;
import java.util.Set;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

@Configuration(proxyBeanMethods = false)
class AuditConfiguration {

    @Bean
    Clock auditClock() {
        return Clock.systemUTC();
    }

    @Bean
    AdminApiEndpoints adminApiEndpoints() {
        return new AdminApiEndpoints(Set.of(
                AdminSessionController.PATH, LedgerController.EVENTS_PATH, LedgerController.VERIFICATION_PATH,
                ObservationRunAdministrationController.ABANDONMENT_PATH));
    }
}
