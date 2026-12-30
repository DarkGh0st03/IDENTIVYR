package io.identivyr.app.approvalauthority;

import io.identivyr.app.approvalauthority.persistence.AuthorityDatabaseMigration;
import io.identivyr.app.approvalauthority.persistence.CorePositions;
import io.identivyr.app.approvalauthority.persistence.LedgerVerification;
import io.identivyr.platform.security.DatabaseChannelConfiguration;
import io.identivyr.platform.security.IdentityProviderChannelConfiguration;
import io.identivyr.platform.security.SecurityBaselineConfiguration;
import io.identivyr.platform.security.metrics.MetricsConfiguration;
import io.identivyr.platform.security.requests.RequestLimitsConfiguration;
import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.context.annotation.Import;

/**
 * The isolated Approval Authority (ADR-052). It shows proposed operations to people on its own pages, records their
 * decisions in its own database, and issues short grants to the executor on a mutual-TLS port. It holds no target
 * credential, never calls a target, and trusts nothing the core says about people or approvals. Every request that is
 * neither a page, a service request nor a probe is rejected by the security baseline.
 *
 * <p>Commands: no argument starts the runtime; {@code migrate} applies the migrations of its database and exits;
 * {@code verify-ledger} checks the hash chain of its ledger and exits; {@code core-positions} writes the positions of the
 * core's ledger that it keeps, and exits.
 */
@SpringBootApplication
@Import({SecurityBaselineConfiguration.class, DatabaseChannelConfiguration.class, IdentityProviderChannelConfiguration.class,
        MetricsConfiguration.class, RequestLimitsConfiguration.class})
public class ApprovalAuthorityApplication {

    public static void main(String[] args) {
        if (args.length > 0 && "migrate".equals(args[0])) {
            System.exit(AuthorityDatabaseMigration.run(System.getenv()));
        }
        if (args.length > 0 && "verify-ledger".equals(args[0])) {
            System.exit(LedgerVerification.run(System.getenv()));
        }
        if (args.length > 0 && "core-positions".equals(args[0])) {
            System.exit(CorePositions.run(System.getenv()));
        }
        SpringApplication.run(ApprovalAuthorityApplication.class, args);
    }
}
