package io.identivyr.app.core.access;

import io.identivyr.app.core.identity.IdentityService;
import io.identivyr.app.core.projection.JdbcCurrentStateProjection;
import io.identivyr.observation.projection.CurrentStateProjection;
import io.identivyr.platform.security.metrics.Metrics;
import java.util.List;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.ApplicationListener;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.context.event.ContextClosedEvent;

/** What the read API can be asked about (M2-11). A new evaluator is one more {@link AccessDomain} in this list. */
@Configuration(proxyBeanMethods = false)
@EnableConfigurationProperties(AccessApiProperties.class)
public class AccessApiConfiguration {

    private static final List<AccessDomain> DOMAINS = List.of(new KubernetesDomain(), new PostgresqlDomain(), new DirectoryDomain(),
            new PostgresqlRowsDomain());

    @Bean
    AccessEvaluationService accessEvaluationService(SourceLoader sourceLoader, CurrentStateProjection projection, IdentityService identities,
            Metrics metrics, AccessApiProperties properties) {
        return new AccessEvaluationService(sourceLoader, projection, DOMAINS, identities, metrics, properties);
    }

    @Bean
    CredentialsList credentialsList(JdbcCurrentStateProjection projection, SourceLoadingProperties loading, AccessEvaluationService access) {
        return new CredentialsList(projection, loading.bounds(), access);
    }

    /** Before the web server waits for its requests to end: those in the line would end too late. */
    @Bean
    ApplicationListener<ContextClosedEvent> accessQuestionsStopWaiting(AccessEvaluationService service) {
        return stopping -> service.stopWaiting();
    }

    @Bean
    QuestionReader accessQuestionReader() {
        return new QuestionReader(DOMAINS);
    }
}
