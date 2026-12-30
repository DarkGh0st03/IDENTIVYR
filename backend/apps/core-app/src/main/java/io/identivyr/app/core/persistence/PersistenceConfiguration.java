package io.identivyr.app.core.persistence;

import javax.sql.DataSource;
import org.springframework.boot.flyway.autoconfigure.FlywayMigrationStrategy;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

/**
 * Platform database wiring of the core runtime (ADR-035).
 *
 * <p>The runtime connects as {@code identivyr_app} (see {@code application.yml}). At startup it
 * validates the schema with Flyway and never migrates: pending, missing or modified migrations stop
 * the startup, and so do those of a later version. Only the startup is checked: not the commands, nor
 * a core that is already running when its database is migrated. Migrations are applied beforehand by
 * the separate {@code migrate} command ({@link PlatformDatabaseMigration}).
 */
@Configuration(proxyBeanMethods = false)
class PersistenceConfiguration {

    @Bean
    FlywayMigrationStrategy validateOnly() {
        return flyway -> flyway.validate();
    }

    @Bean
    JdbcLedger ledger(DataSource dataSource) {
        return new JdbcLedger(dataSource);
    }
}
