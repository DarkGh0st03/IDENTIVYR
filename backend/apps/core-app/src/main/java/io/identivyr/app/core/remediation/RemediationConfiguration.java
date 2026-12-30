package io.identivyr.app.core.remediation;

import io.identivyr.app.core.access.SourceLoader;
import io.identivyr.app.core.observation.ObservationIngestProperties;
import io.identivyr.app.core.observation.ServicePeer;
import io.identivyr.app.core.observation.ServicePeer.Route;
import io.identivyr.app.core.persistence.JdbcLedger;
import io.identivyr.app.core.persistence.LedgerComparisons;
import io.identivyr.observation.projection.CurrentStateProjection;
import io.identivyr.platform.security.ServiceTls;
import java.io.IOException;
import java.security.GeneralSecurityException;
import java.time.Clock;
import java.util.List;
import javax.sql.DataSource;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Conditional;
import org.springframework.context.annotation.Configuration;
import org.springframework.http.HttpMethod;

/** Wiring of remediation. Without {@code identivyr.remediation.enabled} none of it exists. */
@Configuration(proxyBeanMethods = false)
@Conditional(RemediationSwitch.On.class)
@EnableConfigurationProperties(RemediationProperties.class)
public class RemediationConfiguration {

    @Bean
    RemediationService remediationService(RemediationProperties properties, ObservationIngestProperties ingest, DataSource dataSource,
            JdbcLedger ledger, CurrentStateProjection projection, ObjectProvider<AuthorityClient> authority, SourceLoader loader, Clock clock)
            throws GeneralSecurityException, IOException {
        if (properties.verifier() != null && !ingest.enabled()) {
            throw new IllegalArgumentException("identivyr.remediation.verifier needs the service listener (identivyr.observation-ingest)");
        }
        if (properties.verifier() != null && ingest.isClient(properties.verifier())) {
            // What checks the effect of a change is not what observes for the evaluators.
            throw new IllegalArgumentException("identivyr.remediation.verifier must not be a read plane");
        }
        AuthorityClient client = authority.getIfAvailable();
        if (client == null) {
            RemediationProperties.Authority a = properties.authority();
            client = new HttpAuthorityClient(a.endpoint(), ServiceTls.clientContext(a.keystore(), a.keystorePassword().toCharArray(),
                    a.truststore(), a.truststorePassword().toCharArray(), a.identity()), a.timeout());
        }
        return new RemediationService(properties, new JdbcRemediationStore(dataSource, ledger), ledger,
                new LedgerComparisons(dataSource, clock), new ClusterObservation(projection), client, new ResidualAccess(loader), clock);
    }

    @Bean
    RemediationWorker remediationWorker(RemediationService service, RemediationProperties properties) {
        return new RemediationWorker(service, properties.pollInterval());
    }

    /** The verifier's two requests on the service listener. */
    @Bean
    ServicePeer accessVerifier(RemediationProperties properties) {
        return new ServicePeer("VERIFIER", properties::isVerifier, List.of(new Route(HttpMethod.GET, AccessReviewController.PATH),
                new Route(HttpMethod.PUT, AccessReviewController.PATH + "/*")));
    }

    /** The findings that governance stores. */
    @Bean
    RemediableFindings remediableFindings(DataSource dataSource) {
        return new GovernanceFindings(dataSource);
    }
}
