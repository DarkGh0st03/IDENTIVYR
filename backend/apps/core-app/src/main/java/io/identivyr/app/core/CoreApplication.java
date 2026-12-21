package io.identivyr.app.core;

import io.identivyr.app.core.persistence.PlatformDatabaseMigration;
import io.identivyr.app.core.identity.IdentityReport;
import io.identivyr.app.core.projection.ProjectionReport;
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
 * migrations with the migration role and exits ({@link PlatformDatabaseMigration}); {@code projection-report}
 * writes the current-state projection as JSON, read-only, and exits ({@link ProjectionReport}, M1.4b);
 * {@code identity-report} writes one identity evaluation as JSON, read-only, and exits ({@link IdentityReport}, M1.4c).
 */
@SpringBootApplication
@Import(SecurityBaselineConfiguration.class)
public class CoreApplication {

    public static void main(String[] args) {
        if (args.length > 0 && "migrate".equals(args[0])) {
            System.exit(PlatformDatabaseMigration.run(System.getenv()));
        }
        if (args.length > 0 && "projection-report".equals(args[0])) {
            System.exit(ProjectionReport.run(java.util.Arrays.copyOfRange(args, 1, args.length)));
        }
        if (args.length > 0 && "identity-report".equals(args[0])) {
            System.exit(IdentityReport.run(java.util.Arrays.copyOfRange(args, 1, args.length)));
        }
        SpringApplication.run(CoreApplication.class, args);
    }
}
