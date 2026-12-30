package io.identivyr.app.core.projection;

import static org.assertj.core.api.Assertions.assertThat;

import io.identivyr.app.core.governance.CredentialsRead;
import io.identivyr.app.core.governance.GovernanceEvaluator;
import io.identivyr.app.core.governance.GovernanceHistory;
import io.identivyr.app.core.persistence.PlatformTestDatabase;
import io.identivyr.app.core.projection.GovernanceEvaluatorIT.Enterprise;
import io.identivyr.governance.Rule;
import io.identivyr.observation.CoverageStatus;
import java.sql.SQLException;
import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.stream.Stream;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

/** Which accounts of the projection the rule G10 judges, and how what it cannot judge is written. */
class CredentialFactsIT {

    private static final PlatformTestDatabase DB = PlatformTestDatabase.dedicated();
    private static final String PAST = "2020-06-01T00:00:00Z";
    private static final String FAR_OFF = "2099-01-01T00:00:00Z";

    private Enterprise x;

    @AfterAll
    static void stop() {
        DB.close();
    }

    @BeforeEach
    void anEnterprise() {
        x = new Enterprise(DB);
        x.employees.put("E1", "active");
    }

    private void policy(String... types) {
        x.credentialPolicy = List.copyOf(Stream.of(types).map(t -> Map.<String, Object>of("source", x.ad, "type", t, "warnBeforeDays", 14,
                "reason", "r", "approvedBy", "a")).toList());
    }

    /** What G10 says of the accounts of this type, as {@code identifier axis outcome}. */
    private List<String> judged(String type) {
        return x.evaluate().assessments().stream().filter(a -> a.rule() == Rule.G10 && a.object().type().equals(type))
                .map(a -> a.object().nativeId() + " " + a.related().orElseThrow().nativeId() + " " + a.outcome()).sorted().toList();
    }

    private List<String> read() {
        return CredentialsRead.of(new GovernanceEvaluator(x.lab.projection(), x.identity(), GovernanceEvaluatorIT.BOUNDS), x.declarations()).stream()
                .map(c -> c.account().type() + " " + c.account().nativeId()).sorted().toList();
    }

    @Test
    @DisplayName("Two objects of different types with the same identifier are two accounts, each judged by what was read of it")
    void oneIdentifierTwoTypes() {
        x.user("same", "E1", "account_expires_at", PAST, "sign_in_key_expires_at", FAR_OFF);
        x.computer("same", "account_disabled", "false", "account_expires_at", FAR_OFF, "sign_in_key_expires_at", FAR_OFF);
        x.discover();
        policy("ad.user", "ad.computer");
        assertThat(judged("ad.user")).containsExactly("same account-expiry VIOLATION", "same password-expiry COMPLIANT");
        assertThat(judged("ad.computer")).containsExactly("same account-expiry COMPLIANT", "same password-expiry COMPLIANT");
    }

    @Test
    @DisplayName("An object that is gone is an account of G10 only if a policy names its type")
    void goneAndNotCovered() {
        for (String id : List.of("stays", "goes")) {
            x.user("u-" + id, "E1", "account_expires_at", FAR_OFF, "sign_in_key_expires_at", FAR_OFF);
            x.computer("c-" + id, "account_disabled", "false");
        }
        x.discover();
        x.users.remove("u-goes");
        x.computers.remove("c-goes");
        x.discover();
        policy("ad.user");
        assertThat(judged("ad.user")).containsExactly("u-goes account-expiry ABSENT", "u-goes password-expiry ABSENT",
                "u-stays account-expiry COMPLIANT", "u-stays password-expiry COMPLIANT");
        assertThat(judged("ad.computer")).isEmpty();
        // The rule would leave it out too: what is asked here is that it is not even carried there.
        assertThat(read()).contains("ad.user u-goes").doesNotContain("ad.computer c-goes");
    }

    @Test
    @DisplayName("Accounts that are there, of a directory whose dates were not collected, are one gap of the source and nothing for each account")
    void currentWithoutDates() {
        x.user("one", "E1").user("two", "E1");
        x.discover();
        policy("ad.user");
        assertThat(judged("ad.user")).isEmpty();
        assertThat(judged("credential-coverage")).containsExactly(x.ad + " coverage NOT_EVALUABLE");
        assertThat(read()).isEmpty();
    }

    @Test
    @DisplayName("Accounts that cannot be judged for the same reasons are one entry of the document, with their number")
    void notEvaluableIsCounted() throws SQLException {
        for (String id : List.of("a", "b", "c", "stays")) {
            x.user(id, "E1", "account_expires_at", FAR_OFF, "sign_in_key_expires_at", FAR_OFF);
        }
        x.discover();
        List.of("a", "b", "c").forEach(x.users::remove);
        x.adRun().status(GovernanceEvaluatorIT.OU, "ad.user", CoverageStatus.PARTIAL).publish();
        x.lab.advance(Duration.ofMinutes(5));
        policy("ad.user");
        new GovernanceHistory(x.lab.dataSource).record(() -> x.evaluated(x.declarations(), GovernanceEvaluatorIT.BOUNDS));
        JsonNode document = JsonMapper.builder().build()
                .readTree(DB.superuser("SELECT document FROM identivyr.governance_evaluation ORDER BY evaluation_sequence DESC LIMIT 1"));
        List<JsonNode> entries = document.get("notEvaluable").valueStream().filter(n -> n.get("rule").asString().equals("G10")).toList();
        assertThat(entries).allSatisfy(n -> assertThat(n.at("/object/type").asString()).isEqualTo("ad.user"))
                .extracting(n -> n.get("reasons").get(0).get("code").asString() + " " + n.get("related").isNull() + " " + n.get("count").asInt())
                .as("two axes of the three that this reading did not find, their three gaps, two axes of the one that it found")
                .containsExactlyInAnyOrder("absence-not-eligible true 6", "ad-account-not-read true 3", "entry-partial true 2");
    }
}
