package io.identivyr.app.core.audit;

import io.identivyr.app.core.api.AccessController;
import io.identivyr.app.core.api.AdminSessionController;
import io.identivyr.app.core.api.GovernanceController;
import io.identivyr.app.core.api.IdentityController;
import io.identivyr.app.core.api.LedgerController;
import io.identivyr.app.core.api.ObservationRunAdministrationController;
import io.identivyr.app.core.api.ObservedChangesController;
import io.identivyr.app.core.api.ProjectionController;
import io.identivyr.app.core.api.RemediationController;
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
                ObservationRunAdministrationController.ABANDONMENT_PATH, ProjectionController.SOURCES_PATH,
                ProjectionController.SOURCE_PATH, ProjectionController.OBJECTS_PATH,
                ProjectionController.RELATIONSHIPS_PATH, IdentityController.SUMMARY_PATH,
                IdentityController.INVENTORY_PATH, IdentityController.PRINCIPAL_PATH, IdentityController.IDENTITY_PATH,
                GovernanceController.FINDINGS_PATH, GovernanceController.FINDING_PATH, GovernanceController.LATEST_EVALUATION_PATH,
                GovernanceController.EVALUATIONS_PATH, GovernanceController.EVALUATION_PATH,
                ObservedChangesController.PATH,
                RemediationController.PATH, RemediationController.ONE_PATH,
                AccessController.CAPABILITIES_PATH, AccessController.EVALUATIONS_PATH, AccessController.INVERSE_EVALUATIONS_PATH));
    }
}
