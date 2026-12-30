package io.identivyr.app.core.projection;

import static io.identivyr.app.core.projection.PublicationCostUpgradeIT.catalog;
import static io.identivyr.app.core.projection.PublicationCostUpgradeIT.rows;
import static io.identivyr.app.core.projection.PublicationCostUpgradeIT.version;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.identivyr.app.core.governance.GovernanceEvaluator;
import io.identivyr.app.core.governance.GovernanceHistory.Recorded;
import io.identivyr.app.core.governance.HistoryOfBefore;
import io.identivyr.app.core.persistence.PlatformTestDatabase;
import io.identivyr.app.core.projection.GovernanceEvaluatorIT.Enterprise;
import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/**
 * The upgrade from V15 (the rule on entrusted groups, G09) to V16 (the credentials rule, G10), with a governance history. V16
 * widens the same two checks as V15 to let the finding of a new rule in, and changes nothing else.
 */
class CredentialRuleUpgradeIT {

    private static final List<String> WIDENED = List.of("governance_finding_event_key_ck", "governance_finding_event_rule_ck");

    /** An account whose expiry is long past, enabled: the account-expiry axis of G10 opens on it once a policy turns it on. */
    private static final String EXPIRED = "2020-06-01T00:00:00Z";

    /** The password expiry is far off and observed, so only the account-expiry axis opens (no not-observed, no blind control). */
    private static final String FAR_OFF = "2099-01-01T00:00:00Z";

    private static List<Object> policy(Enterprise x) {
        return List.of(Map.of("source", x.ad, "type", "ad.user", "expiryRequired", true,
                "reason", "every account must expire", "approvedBy", "ciso"));
    }

    private static Recorded evaluate(Enterprise x) throws java.sql.SQLException {
        x.lab.advance(Duration.ofMinutes(1));
        return HistoryOfBefore.on(x.lab.dataSource).record(() ->
                new GovernanceEvaluator(x.lab.projection(), x.identity(), GovernanceEvaluatorIT.BOUNDS).evaluate(x.declarations()));
    }

    /** A history on V15: the first rules, an orphan and a blind control, with one enabled account whose expiry is past. */
    private static Enterprise history(PlatformTestDatabase db) throws java.sql.SQLException {
        Enterprise x = GovernanceEvaluatorIT.divergent(db);
        x.user("orphan", "-");
        x.user("u-expired", "E1", "account_expires_at", EXPIRED, "sign_in_key_expires_at", FAR_OFF);
        x.accountsWithoutPerson = List.of(Map.of("source", x.ad, "allowed", List.of()));
        x.discover();
        // The credential policy is off: the expired account is read but no G10 finding is made yet.
        assertThat(evaluate(x).open()).as("at least the first rules, the orphan and a blind control").isGreaterThanOrEqualTo(11);
        return x;
    }

    @Test
    @DisplayName("V16 widens two checks and changes nothing else; the history goes on, and only then holds G10")
    void theUpgradeWidensTwoChecks() throws Exception {
        try (PlatformTestDatabase db = PlatformTestDatabase.atVersion("15")) {
            Enterprise x = history(db);
            int baseline = (int) evaluate(x).open(); // steady: no change without the policy
            assertThat(db.superuser("SELECT count(*) FROM identivyr.governance_evaluation")).isEqualTo("2");

            x.credentialPolicy = policy(x); // turns G10 on: the expired account becomes an account-expiry violation
            assertThatThrownBy(() -> evaluate(x)).as("the database of before refuses the G10 finding, whole")
                    .hasMessageContaining("governance_finding_event_");
            assertThat(db.superuser("SELECT count(*) FROM identivyr.governance_evaluation"))
                    .as("the failed evaluation left nothing").isEqualTo("2");
            Map<String, String> rows = rows(db);
            Map<String, String> catalog = catalog(db);

            assertThat(db.migrateTo("16").migrationsExecuted).as("V16 alone").isEqualTo(1);

            assertThat(version(db)).isEqualTo("16");
            assertThat(rows(db)).as("no stored row changes").isEqualTo(rows);
            Map<String, String> after = catalog(db);
            assertThat(after.keySet()).isEqualTo(catalog.keySet());
            Map<String, String> changed = new TreeMap<>(after);
            changed.entrySet().removeAll(catalog.entrySet());
            assertThat(changed.keySet()).as("exactly the two checks are widened").hasSize(2)
                    .allMatch(k -> WIDENED.stream().anyMatch(k::contains));
            assertThat(changed.values()).allMatch(v -> v.startsWith("valid=true"));

            Recorded third = evaluate(x);
            assertThat(third.sequence()).isEqualTo(3);
            // Two open: the account-expiry violation of the one account with dates, and the G05 blind control that groups the
            // other ad.users, whose dates the directory did not collect, so G10 could not judge them (review correction 8).
            assertThat(third.changes()).isEqualTo(Map.of("OPENED", 2, "UNCHANGED", baseline));
            assertThat(db.superuser("SELECT rule FROM identivyr.governance_finding WHERE rule = 'G10'"))
                    .as("exactly one G10 violation").isEqualTo("G10");
            assertThat(db.superuser("SELECT object_id FROM identivyr.governance_finding WHERE rule = 'G10'"))
                    .as("the object is the expired account; the key carries the account-expiry axis").contains("u-expired");
            assertThat(db.superuser("SELECT object_id FROM identivyr.governance_finding WHERE rule = 'G05' AND object_id = 'G10'"))
                    .as("G10's not-evaluable accounts are grouped under one blind control, not one finding each").isEqualTo("G10");

            // G09 is a rule since V15, so what refuses it here is that the key is of another one.
            assertThatThrownBy(() -> db.superuser("SET session_replication_role = replica; UPDATE identivyr.governance_finding_event SET rule = 'G09'"
                    + " WHERE rule = 'G10'")).hasMessageContaining("governance_finding_event_key_ck");
            // Whatever else the two checks refused they still refuse.
            for (String wrong : List.of("rule = 'G07'", "rule = 'G8'", "rule = 'G11'",
                    "finding_key = 'G09' || substr(finding_key, 4)", "finding_key = 'G07' || substr(finding_key, 4)",
                    "finding_key = finding_key || '0'")) {
                assertThatThrownBy(() -> db.superuser("SET session_replication_role = replica; UPDATE identivyr.governance_finding_event SET " + wrong
                        + " WHERE rule = 'G10'")).as(wrong).hasMessageContaining("governance_finding_event_");
            }
        }
    }
}
