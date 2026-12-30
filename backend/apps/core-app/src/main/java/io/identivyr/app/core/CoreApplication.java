package io.identivyr.app.core;

import io.identivyr.app.core.access.AccessReport;
import io.identivyr.app.core.access.CredentialsReport;
import io.identivyr.app.core.access.PrivilegedReport;
import io.identivyr.app.core.access.TrustReport;
import io.identivyr.app.core.access.WorkloadsReport;
import io.identivyr.app.core.governance.GovernanceEvaluate;
import io.identivyr.app.core.governance.OwnersReport;
import io.identivyr.app.core.identity.IdentityReport;
import io.identivyr.app.core.idp.IdpEventsCollect;
import io.identivyr.app.core.persistence.LedgerVerification;
import io.identivyr.app.core.persistence.PlatformDatabaseMigration;
import io.identivyr.app.core.projection.ProjectionReport;
import io.identivyr.platform.security.DatabaseChannelConfiguration;
import io.identivyr.platform.security.IdentityProviderChannelConfiguration;
import io.identivyr.platform.security.SecurityBaselineConfiguration;
import io.identivyr.platform.security.metrics.MetricsConfiguration;
import io.identivyr.platform.security.requests.RequestLimitsConfiguration;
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
 * migrations with the migration role and exits ({@link PlatformDatabaseMigration}); {@code verify-ledger} checks the
 * whole hash chain, read-only, and exits ({@link LedgerVerification}, H-1); {@code projection-report}
 * writes the current-state projection as JSON, read-only, and exits ({@link ProjectionReport}, M1.4b);
 * {@code identity-report} writes one identity evaluation as JSON, read-only, and exits ({@link IdentityReport}, M1.4c);
 * {@code governance-evaluate} evaluates the governance rules once, records the result and exits ({@link GovernanceEvaluate}, M3-B);
 * {@code owners-report} writes who is declared to answer for every non-human identity, read-only, and exits ({@link OwnersReport}, FR-028);
 * {@code trust-report} writes whom the observed Keycloak realms trust, read-only, and exits ({@link TrustReport}, FR-043);
 * {@code workloads-report} writes which workloads run as each service account and what they cite, read-only, and exits ({@link WorkloadsReport}, FR-027);
 * {@code access-report} answers one Kubernetes RBAC query as JSON, read-only, and exits ({@link AccessReport}, M2-4, experimental);
 * {@code idp-events-collect} copies into the ledger the changes made in the administrative realm, and exits ({@link IdpEventsCollect}, SR-006).
 */
@SpringBootApplication
@Import({SecurityBaselineConfiguration.class, DatabaseChannelConfiguration.class, IdentityProviderChannelConfiguration.class,
        MetricsConfiguration.class, RequestLimitsConfiguration.class})
public class CoreApplication {

    public static void main(String[] args) {
        if (args.length > 0 && "migrate".equals(args[0])) {
            System.exit(PlatformDatabaseMigration.run(System.getenv()));
        }
        if (args.length > 0 && "verify-ledger".equals(args[0])) {
            System.exit(LedgerVerification.run(java.util.Arrays.copyOfRange(args, 1, args.length)));
        }
        if (args.length > 0 && "projection-report".equals(args[0])) {
            System.exit(ProjectionReport.run(java.util.Arrays.copyOfRange(args, 1, args.length)));
        }
        if (args.length > 0 && "identity-report".equals(args[0])) {
            System.exit(IdentityReport.run(java.util.Arrays.copyOfRange(args, 1, args.length)));
        }
        if (args.length > 0 && "governance-evaluate".equals(args[0])) {
            System.exit(GovernanceEvaluate.run(java.util.Arrays.copyOfRange(args, 1, args.length), System.getenv()));
        }
        if (args.length > 0 && "owners-report".equals(args[0])) {
            System.exit(OwnersReport.run(java.util.Arrays.copyOfRange(args, 1, args.length), System.getenv()));
        }
        if (args.length > 0 && "access-report".equals(args[0])) {
            System.exit(AccessReport.run(java.util.Arrays.copyOfRange(args, 1, args.length)));
        }
        if (args.length > 0 && "privileged-report".equals(args[0])) {
            System.exit(PrivilegedReport.run(java.util.Arrays.copyOfRange(args, 1, args.length), System.getenv()));
        }
        if (args.length > 0 && "trust-report".equals(args[0])) {
            System.exit(TrustReport.run(java.util.Arrays.copyOfRange(args, 1, args.length), System.getenv()));
        }
        if (args.length > 0 && "workloads-report".equals(args[0])) {
            System.exit(WorkloadsReport.run(java.util.Arrays.copyOfRange(args, 1, args.length), System.getenv()));
        }
        if (args.length > 0 && "idp-events-collect".equals(args[0])) {
            System.exit(IdpEventsCollect.run(java.util.Arrays.copyOfRange(args, 1, args.length)));
        }
        if (args.length > 0 && "credentials-report".equals(args[0])) {
            System.exit(CredentialsReport.run(java.util.Arrays.copyOfRange(args, 1, args.length), System.getenv()));
        }
        SpringApplication.run(CoreApplication.class, args);
    }
}
