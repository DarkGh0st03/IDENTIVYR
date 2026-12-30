package io.identivyr.app.core.projection;

import static org.assertj.core.api.Assertions.assertThat;

import io.identivyr.app.core.governance.GovernanceEvaluator;
import io.identivyr.app.core.governance.GovernanceHistory;
import io.identivyr.app.core.governance.GovernanceHistory.Recorded;
import io.identivyr.app.core.persistence.PlatformTestDatabase;
import io.identivyr.app.core.projection.GovernanceEvaluatorIT.Enterprise;
import java.sql.SQLException;
import java.time.Duration;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/**
 * Review correction 1 (personal data): the date of a credential never reaches the stored governance documents, which are the
 * history that cannot be cleaned (GovernanceDocuments, the {@code document} of governance_finding_event and
 * governance_evaluation). Whoever wants the date reads credentials-report. The proof searches both tables for the date, on the
 * opening and on the closing of the finding; a positive control searches for the state, which must be there, so the search is
 * not empty by mistake.
 */
class CredentialDocumentPrivacyIT {

    /** A distinctive instant that no fixture uses (the fixtures use 2020-01-01), so a match is this credential's date alone. */
    private static final String EXPIRED = "2021-07-15T13:24:00Z";
    private static final String DATE = "2021-07-15";
    private static final String FAR_OFF = "2099-01-01T00:00:00Z";

    private static Recorded evaluate(Enterprise x) throws SQLException {
        x.lab.advance(Duration.ofMinutes(1));
        return new GovernanceHistory(x.lab.dataSource).record(() ->
                new GovernanceEvaluator(x.lab.projection(), x.identity(), GovernanceEvaluatorIT.BOUNDS).evaluate(x.declarations()));
    }

    private static long matches(PlatformTestDatabase db, String table, String needle) throws SQLException {
        return Long.parseLong(db.superuser("SELECT count(*) FROM identivyr." + table + " WHERE document LIKE '%" + needle + "%'"));
    }

    @Test
    @DisplayName("No credential date is in any stored governance document, on opening or on closing; the state is")
    void theDateIsNeverStored() throws Exception {
        try (PlatformTestDatabase db = PlatformTestDatabase.dedicated()) {
            Enterprise x = GovernanceEvaluatorIT.divergent(db);
            x.user("u-expired", "E1", "account_expires_at", EXPIRED, "sign_in_key_expires_at", FAR_OFF);
            x.credentialPolicy = List.of(Map.of("source", x.ad, "type", "ad.user", "expiryRequired", true,
                    "reason", "every account must expire", "approvedBy", "ciso"));
            x.discover();

            Recorded open = evaluate(x);
            assertThat(open.changes().getOrDefault("OPENED", 0)).as("the account-expiry violation opened").isGreaterThanOrEqualTo(1);
            assertThat(db.superuser("SELECT rule FROM identivyr.governance_finding WHERE rule = 'G10'")).isEqualTo("G10");

            // The date is in no stored document, of the finding events or of the evaluations.
            assertThat(matches(db, "governance_finding_event", DATE)).as("no date in any finding-event document").isZero();
            assertThat(matches(db, "governance_evaluation", DATE)).as("no date in any evaluation document").isZero();
            // Positive control: the state the document MUST carry is there, so the search above was not vacuous.
            assertThat(matches(db, "governance_finding_event", "account-expiry")).as("positive control: the axis is stored").isGreaterThanOrEqualTo(1);
            assertThat(db.superuser("SELECT document LIKE '%expired%' FROM identivyr.governance_finding_event WHERE rule = 'G10'"))
                    .as("positive control: the state word, not the date, is in the G10 document").isEqualTo("t");

            // Close it: the account is renewed, the finding closes compliant. The close document must carry no date either.
            x.users.get("u-expired").put("account_expires_at", FAR_OFF);
            x.adRun().publish();
            x.lab.advance(Duration.ofMinutes(5));
            Recorded closed = evaluate(x);
            assertThat(closed.changes().getOrDefault("CLOSED_COMPLIANT", 0)).as("the account-expiry finding closed").isGreaterThanOrEqualTo(1);
            assertThat(matches(db, "governance_finding_event", DATE)).as("still no date after the close event").isZero();
            assertThat(matches(db, "governance_evaluation", DATE)).as("still no date in any evaluation document").isZero();
        }
    }
}
