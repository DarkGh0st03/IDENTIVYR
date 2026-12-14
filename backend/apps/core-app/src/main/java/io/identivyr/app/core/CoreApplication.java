package io.identivyr.app.core;

import io.identivyr.app.core.persistence.PlatformDatabaseMigration;
import io.identivyr.platform.security.SecurityBaselineConfiguration;
import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.context.annotation.Import;

/**
 * Core control plane. Holds no target credentials.
 *
 * <p>Exposes health probes and the authenticated administrative API ({@code /api/**}, admin access
 * tokens from the admin Keycloak realm; see {@code AdminApiSecurityConfiguration}). Every other
 * request is rejected by the security baseline. Since M0.3 it records audit events in the evidence
 * ledger of the platform database (ADR-035).
 *
 * <p>Commands: no argument starts the runtime; {@code migrate} applies the platform database
 * migrations with the migration role and exits ({@link PlatformDatabaseMigration}).
 */
@SpringBootApplication
@Import(SecurityBaselineConfiguration.class)
public class CoreApplication {

    public static void main(String[] args) {
        if (args.length > 0 && "migrate".equals(args[0])) {
            System.exit(PlatformDatabaseMigration.run(System.getenv()));
        }
        SpringApplication.run(CoreApplication.class, args);
    }
}
