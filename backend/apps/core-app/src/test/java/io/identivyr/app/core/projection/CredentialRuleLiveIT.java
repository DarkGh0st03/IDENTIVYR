package io.identivyr.app.core.projection;

import static org.assertj.core.api.Assertions.assertThat;

import io.identivyr.app.core.governance.GovernanceEvaluator;
import io.identivyr.app.core.governance.GovernanceHistory;
import io.identivyr.app.core.governance.GovernanceHistory.Recorded;
import io.identivyr.app.core.persistence.PlatformTestDatabase;
import io.identivyr.app.core.projection.GovernanceEvaluatorIT.Enterprise;
import java.time.Duration;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/**
 * The credentials rule G10 end to end against a REAL PostgreSQL governance store: the real projection, the real
 * credentials-report readers, the core-app translation, the rule and the recorded history, all on the database. It
 * exercises the headline transitions of the live laboratories (an account that is expired and then renewed, a database
 * role whose password has expired, and a role that cannot sign in) in BOTH directions on the same finding keys, so that
 * a mistake in opening, closing or reusing a key would show. The source metadata is seeded exactly as the connectors
 * emit it (an AD account's {@code account_expires_at}/{@code sign_in_key_expires_at}, a PostgreSQL role's
 * {@code valid_until}/{@code can_login}); the connectors' live reading of those very fields is proven separately by the
 * credentials-report real-source laboratories (infra/credentials-report-lab), which this does not repeat. The Samba AD
 * laboratory could not run in this container (its image is built from distribution packages the network does not reach),
 * so the AD path is driven here through the same projection and reader the live command uses.
 */
class CredentialRuleLiveIT {

    /** Long past and before the reading starts, so the expiry test (correction 4) treats it as expired, not read-before-expiry. */
    private static final String EXPIRED = "2020-06-01T00:00:00Z";

    /** Far in the future and observed: the axis is compliant, no not-evaluable, no blind control. */
    private static final String FAR_OFF = "2099-01-01T00:00:00Z";

    private static Recorded evaluate(Enterprise x) throws java.sql.SQLException {
        x.lab.advance(Duration.ofMinutes(1));
        return new GovernanceHistory(x.lab.dataSource).record(() ->
                new GovernanceEvaluator(x.lab.projection(), x.identity(), GovernanceEvaluatorIT.BOUNDS).evaluate(x.declarations()));
    }

    /** Open G10 findings on objects whose id carries the fragment: the view keeps closed findings too, with open = false. */
    private static String openG10On(PlatformTestDatabase db, String objectFragment) throws java.sql.SQLException {
        return db.superuser("SELECT count(*) FROM identivyr.governance_finding WHERE rule = 'G10' AND open AND object_id LIKE '%"
                + objectFragment + "%'");
    }

    @Test
    @DisplayName("an expired AD account opens the account-expiry axis and its renewal closes the same key, on real PostgreSQL")
    void expiredAccountOpensAndRenewalCloses() throws Exception {
        try (PlatformTestDatabase db = PlatformTestDatabase.dedicated()) {
            Enterprise x = GovernanceEvaluatorIT.divergent(db);
            x.user("u-live-exp", "E1", "account_expires_at", EXPIRED, "sign_in_key_expires_at", FAR_OFF);
            x.accountsWithoutPerson = List.of(Map.of("source", x.ad, "allowed", List.of()));
            x.discover();
            x.credentialPolicy = List.of(Map.of("source", x.ad, "type", "ad.user", "expiryRequired", true,
                    "reason", "every account must expire", "approvedBy", "ciso"));

            evaluate(x);
            assertThat(openG10On(db, "u-live-exp")).as("the expired enabled account is an account-expiry violation").isEqualTo("1");

            // Renew: the account's expiry moves far off. The directory is read again and the rule judges the current state.
            x.user("u-live-exp", "E1", "account_expires_at", FAR_OFF, "sign_in_key_expires_at", FAR_OFF);
            x.discover();
            Recorded renewed = evaluate(x);
            assertThat(openG10On(db, "u-live-exp")).as("the renewal closes the finding on the same key").isEqualTo("0");
            assertThat(renewed.changes().getOrDefault("CLOSED_COMPLIANT", 0)).as("the account-expiry finding is recorded closed-compliant")
                    .isGreaterThanOrEqualTo(1);
        }
    }

    @Test
    @DisplayName("an account that is gone from a later complete reading closes its finding as absent, not by judging a stale reading, on real PostgreSQL")
    void aDeletedAccountClosesAsAbsent() throws Exception {
        try (PlatformTestDatabase db = PlatformTestDatabase.dedicated()) {
            Enterprise x = GovernanceEvaluatorIT.divergent(db);
            x.user("u-live-gone", "E1", "account_expires_at", EXPIRED, "sign_in_key_expires_at", FAR_OFF);
            x.accountsWithoutPerson = List.of(Map.of("source", x.ad, "allowed", List.of()));
            x.discover();
            x.credentialPolicy = List.of(Map.of("source", x.ad, "type", "ad.user", "expiryRequired", true,
                    "reason", "every account must expire", "approvedBy", "ciso"));
            evaluate(x);
            assertThat(openG10On(db, "u-live-gone")).as("the expired enabled account is an account-expiry violation").isEqualTo("1");

            // The account is gone from the next complete reading of the directory. The rule does not judge a stale reading:
            // the object is absent from a complete reading, so the finding closes as absent (correction 2), not by disabling.
            x.users.remove("u-live-gone");
            x.discover();
            Recorded gone = evaluate(x);
            assertThat(openG10On(db, "u-live-gone")).as("the account gone from a complete reading closes the finding").isEqualTo("0");
            assertThat(gone.changes().getOrDefault("CLOSED_ABSENT", 0)).as("the finding is recorded closed-absent, not closed-compliant")
                    .isGreaterThanOrEqualTo(1);
        }
    }

    @Test
    @DisplayName("a database role whose password has expired violates, and a role that cannot sign in does not, on real PostgreSQL")
    void databaseRoleOutOfPolicyAndLoginNotAllowed() throws Exception {
        try (PlatformTestDatabase db = PlatformTestDatabase.dedicated()) {
            Enterprise x = GovernanceEvaluatorIT.divergent(db);
            String pg = ProjectionLab.key("pg");
            x.lab.configure(pg, "pg-1", "postgresql", "sys-1",
                    ProjectionLab.grant("cluster", List.of("pg.role"), List.of()));
            x.discover();
            x.lab.run(pg)
                    .object("cluster", "pg.role", "16390", "name", "app", "can_login", "true", "valid_until", EXPIRED)
                    .object("cluster", "pg.role", "16391", "name", "svc", "can_login", "false", "valid_until", EXPIRED)
                    .publish();
            x.databaseServers = List.of(Map.of("source", pg, "personalRoles", List.of()));
            x.credentialPolicy = List.of(Map.of("source", pg, "type", "pg.role", "expiryRequired", true,
                    "reason", "database roles must expire", "approvedBy", "dba"));

            evaluate(x);
            assertThat(openG10On(db, "16390")).as("the login role with a past valid_until is a password-expiry violation").isEqualTo("1");
            assertThat(openG10On(db, "16391")).as("the role that cannot sign in is compliant (login-not-allowed), no finding")
                    .isEqualTo("0");
        }
    }
}
