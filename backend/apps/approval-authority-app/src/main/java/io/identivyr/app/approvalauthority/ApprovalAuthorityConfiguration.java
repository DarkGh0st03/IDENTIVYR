package io.identivyr.app.approvalauthority;

import io.identivyr.app.approvalauthority.operation.AuthorityProperties;
import io.identivyr.app.approvalauthority.operation.OperationService;
import io.identivyr.app.approvalauthority.operation.SigningKey;
import io.identivyr.app.approvalauthority.persistence.LedgerView;
import io.identivyr.approval.AttemptOutcome;
import io.identivyr.platform.security.metrics.Metrics;
import io.identivyr.platform.security.metrics.Metrics.Label;
import java.time.Clock;
import java.util.Arrays;
import java.util.Map;
import java.util.TreeSet;
import java.util.stream.Stream;
import javax.sql.DataSource;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.boot.flyway.autoconfigure.FlywayMigrationStrategy;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.env.Environment;

/**
 * The authority's own database, key and rules (ADR-052). At start the schema is validated and never migrated: that is the
 * {@code migrate} command, with another role.
 */
@Configuration(proxyBeanMethods = false)
@EnableConfigurationProperties(AuthorityProperties.class)
class ApprovalAuthorityConfiguration {

    private static final Logger LOG = LoggerFactory.getLogger(ApprovalAuthorityConfiguration.class);

    ApprovalAuthorityConfiguration(Environment environment) {
        AuthoritySettings.requireKnown(environment);
    }

    @Bean
    Clock clock() {
        return Clock.systemUTC();
    }

    @Bean
    FlywayMigrationStrategy validateOnly() {
        return flyway -> flyway.validate();
    }

    @Bean
    LedgerView ledgerView(DataSource dataSource) {
        return new LedgerView(dataSource);
    }

    @Bean
    OperationService operationService(DataSource dataSource, AuthorityProperties properties, Clock clock, Metrics metrics) {
        var operations = new OperationService(dataSource, properties, SigningKey.load(properties.signingKeyId(), properties.signingKeyFile()), clock);
        LOG.info("Nothing is ever granted in the namespaces {}", new TreeSet<>(properties.protectedNamespaces()));
        metrics.gauge("identivyr_attempts", "Attempts to carry out an operation, by the outcome reported so far.",
                new Label("outcome", Stream.concat(Stream.of("NONE"), Arrays.stream(AttemptOutcome.values()).map(Enum::name)).toList()),
                operations::attemptsByOutcome);
        metrics.gauge("identivyr_halted", "1 while no operation can be carried out.", Label.of("scope", "all"), () -> Map.of("all", operations.halted() ? 1L : 0L));
        return operations;
    }
}
