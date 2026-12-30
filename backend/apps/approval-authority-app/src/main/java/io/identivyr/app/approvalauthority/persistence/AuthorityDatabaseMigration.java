package io.identivyr.app.approvalauthority.persistence;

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
 * The {@code migrate} command of the Approval Authority: the only place where its schema changes, as in the core
 * (ADR-035). It connects as {@value #MIGRATION_ROLE} and acts as {@value #OWNER_ROLE}; the running authority connects as
 * {@code approval_app}, which cannot change the schema.
 *
 * <p>From the environment: {@code IDENTIVYR_APPROVAL_DB_URL} (default {@value #DEFAULT_URL}) and
 * {@code IDENTIVYR_APPROVAL_MIGRATION_SECRETS_DIR}, the directory of the file {@value #PASSWORD_FILE}.
 */
public final class AuthorityDatabaseMigration {

    public static final String SCHEMA = "approval";
    public static final String MIGRATION_ROLE = "approval_migrator";
    public static final String OWNER_ROLE = "approval_owner";
    public static final String LOCATION = "classpath:db/authority";
    static final String DEFAULT_URL = "jdbc:postgresql://127.0.0.1:15433/approval";
    static final String DEFAULT_SECRETS_DIR = "/run/secrets/identivyr-approval-migration";
    static final String PASSWORD_FILE = "approval_migrator_db_password";

    private AuthorityDatabaseMigration() {
    }

    public static MigrateResult migrate(String url, String password, Path certificate) {
        return Flyway.configure()
                .dataSource(DatabaseChannel.url(url, certificate), MIGRATION_ROLE, password)
                .schemas(SCHEMA)
                .defaultSchema(SCHEMA)
                .createSchemas(false)
                // As in the core's migration: the login role owns nothing and acts as the owner from the first statement.
                .initSql("SET ROLE " + OWNER_ROLE)
                .locations(LOCATION)
                .validateMigrationNaming(true)
                .cleanDisabled(true)
                .baselineOnMigrate(false)
                .load()
                .migrate();
    }

    /** Returns the process exit status. */
    public static int run(Map<String, String> environment) {
        return CommandEvent.record(AuthorityDatabaseMigration.class, "identivyr-approval-authority", "migrate", WhenStopped.SAY_SO, System.err, event -> run(environment, event));
    }

    private static int run(Map<String, String> environment, CommandEvent event) {
        String url = environment.getOrDefault("IDENTIVYR_APPROVAL_DB_URL", DEFAULT_URL);
        Path passwordFile = Path.of(environment.getOrDefault("IDENTIVYR_APPROVAL_MIGRATION_SECRETS_DIR", DEFAULT_SECRETS_DIR))
                .resolve(PASSWORD_FILE);
        String password;
        try {
            password = Files.readString(passwordFile, StandardCharsets.UTF_8).strip();
        } catch (IOException e) {
            password = "";
        }
        if (password.isEmpty()) {
            System.err.println("migrate: no migration credential in " + passwordFile
                    + " (set IDENTIVYR_APPROVAL_MIGRATION_SECRETS_DIR)");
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
            // Flyway names the failing migration and the SQL state, never the password.
            System.err.println("migrate: FAILED: " + e.getMessage());
            event.failed(e).reason("migration-failed");
            return 1;
        }
    }
}
