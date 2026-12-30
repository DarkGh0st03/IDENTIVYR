package io.identivyr.app.core.persistence;

import io.identivyr.platform.security.DatabaseChannel;
import io.identivyr.platform.security.commands.CommandEvent;
import io.identivyr.platform.security.commands.CommandEvent.WhenStopped;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Map;
import org.flywaydb.core.Flyway;
import org.flywaydb.core.api.output.MigrateResult;

/**
 * Migrates the platform database schema: the one place where DDL runs (ADR-035).
 *
 * <p>Runs as a separate, short-lived process ({@code java -jar core-app-exec.jar migrate}) with the
 * migration role {@code identivyr_migrator}, which acts as the schema owner through
 * {@code SET ROLE identivyr_owner}. The long-running core never migrates: it connects as
 * {@code identivyr_app}, which cannot change the schema, and only validates that the schema is at
 * the version it expects.
 *
 * <p>Configuration, from the environment only (no Spring context is started):
 *
 * <ul>
 *   <li>{@code IDENTIVYR_PLATFORM_DB_URL}: JDBC URL, default {@value #DEFAULT_URL};
 *   <li>{@code IDENTIVYR_MIGRATION_SECRETS_DIR}: directory holding the file
 *       {@value #PASSWORD_FILE}, default {@value #DEFAULT_SECRETS_DIR}. The password is read from
 *       that file and never from an environment variable or the command line.
 * </ul>
 */
public final class PlatformDatabaseMigration {

    public static final String SCHEMA = "identivyr";
    public static final String MIGRATION_ROLE = "identivyr_migrator";
    public static final String OWNER_ROLE = "identivyr_owner";
    public static final String LOCATION = "classpath:db/migration";
    static final String DEFAULT_URL = "jdbc:postgresql://127.0.0.1:15432/identivyr";
    static final String DEFAULT_SECRETS_DIR = "/run/secrets/identivyr-migration";
    static final String PASSWORD_FILE = "identivyr_migrator_db_password";

    private PlatformDatabaseMigration() {
    }

    /** Applies pending migrations and returns Flyway's result. */
    public static MigrateResult migrate(String url, String password, Path certificate) {
        return Flyway.configure()
                .dataSource(DatabaseChannel.url(url, certificate), MIGRATION_ROLE, password)
                .schemas(SCHEMA)
                .defaultSchema(SCHEMA)
                .createSchemas(false)
                // Every migration connection acts as the schema owner, so all objects are owned by
                // identivyr_owner, not by the login role. Flyway 12 marks initSql as deprecated; its
                // suggested afterConnect callback runs after Flyway touches the schema, which the
                // migration role cannot do before SET ROLE. Revisit when initSql is removed.
                .initSql("SET ROLE " + OWNER_ROLE)
                .locations(LOCATION)
                .validateMigrationNaming(true)
                .cleanDisabled(true)
                .baselineOnMigrate(false)
                .load()
                .migrate();
    }

    /** Entry point of the {@code migrate} command. Returns the process exit status. */
    public static int run(Map<String, String> environment) {
        return CommandEvent.record(PlatformDatabaseMigration.class, "identivyr-core", "migrate", WhenStopped.SAY_SO, System.err, event -> run(environment, event));
    }

    private static int run(Map<String, String> environment, CommandEvent event) {
        String url = environment.getOrDefault("IDENTIVYR_PLATFORM_DB_URL", DEFAULT_URL);
        Path passwordFile = Path.of(environment.getOrDefault("IDENTIVYR_MIGRATION_SECRETS_DIR", DEFAULT_SECRETS_DIR))
                .resolve(PASSWORD_FILE);
        String password;
        try {
            password = Files.readString(passwordFile, StandardCharsets.UTF_8).strip();
        } catch (IOException e) {
            System.err.println("migrate: cannot read the migration credential " + passwordFile
                    + " (set IDENTIVYR_MIGRATION_SECRETS_DIR)");
            event.failed(e).reason("credential-missing");
            return 2;
        }
        if (password.isEmpty()) {
            System.err.println("migrate: the migration credential " + passwordFile + " is empty");
            event.reason("credential-missing");
            return 2;
        }
        try {
            MigrateResult result = migrate(url, password, passwordFile.resolveSibling(DatabaseChannel.CERTIFICATE_FILE));
            String version = result.targetSchemaVersion != null ? result.targetSchemaVersion : result.initialSchemaVersion;
            System.out.println("migrate: schema " + SCHEMA + " at version " + version
                    + " (" + result.migrationsExecuted + " migration(s) applied now)");
            event.count("migrations", result.migrationsExecuted);
            return 0;
        } catch (RuntimeException e) {
            // Flyway's messages name the failing migration and SQL state; they never contain the password.
            System.err.println("migrate: FAILED: " + e.getMessage());
            event.failed(e).reason("migration-failed");
            return 1;
        }
    }
}
