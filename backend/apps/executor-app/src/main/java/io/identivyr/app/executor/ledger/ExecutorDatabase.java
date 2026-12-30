package io.identivyr.app.executor.ledger;

import io.identivyr.platform.security.DatabaseChannel;
import java.nio.file.Path;
import org.flywaydb.core.Flyway;
import org.flywaydb.core.api.FlywayException;
import org.flywaydb.core.api.configuration.FluentConfiguration;
import org.flywaydb.core.api.output.MigrateResult;

/**
 * The schema of the executor's database (ADR-053), with the role separation of ADR-035: migrations run as a separate
 * command with {@value #MIGRATION_ROLE}, which acts as the owner; the executor itself only checks that the schema is
 * exactly the one it was built for.
 */
public final class ExecutorDatabase {

    public static final String MIGRATION_ROLE = "executor_migrator";
    public static final String RUNTIME_ROLE = "identivyr_executor";
    private static final String SCHEMA = "executor";

    private ExecutorDatabase() {
    }

    public static MigrateResult migrate(String url, String password, Path certificate) {
        // initSql: every object belongs to the owner, not to the login role (as in the core, ADR-035).
        return configuration(url, MIGRATION_ROLE, password, certificate).initSql("SET ROLE executor_owner").load().migrate();
    }

    static void requireCurrentSchema(String url, String password, Path certificate) {
        try {
            // Without patterns to ignore: Flyway by itself accepts the migrations of a later version.
            configuration(url, RUNTIME_ROLE, password, certificate).ignoreMigrationPatterns(new String[0]).load().validate();
        } catch (FlywayException e) {
            throw new LedgerUnavailableException("the ledger's database is not reachable or not at the expected version");
        }
    }

    private static FluentConfiguration configuration(String url, String role, String password, Path certificate) {
        return Flyway.configure().dataSource(DatabaseChannel.url(url, certificate), role, password).schemas(SCHEMA).defaultSchema(SCHEMA).createSchemas(false)
                .locations("classpath:db/executor").validateMigrationNaming(true).cleanDisabled(true).baselineOnMigrate(false);
    }
}
