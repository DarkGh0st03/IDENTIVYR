package io.identivyr.access.postgresql;

import static org.assertj.core.api.Assertions.assertThat;

import java.time.Instant;
import org.junit.jupiter.api.Test;

/** The closed set of PostgreSQL password-expiry values, with no judgment and told apart by the evaluation time. */
class CredentialsPostgresqlTest {

    private static final Instant NOW = Instant.parse("2026-12-26T00:00:00Z");

    @Test
    void nullValidUntilIsNoExpirySetNotNotObserved() {
        // A read fact: if there is a password it does not expire. Different from "not observed".
        assertThat(CredentialsPostgresql.expiry(null, NOW)).isEqualTo("no-expiry-set");
    }

    @Test
    void infinityIsNoExpiry() {
        assertThat(CredentialsPostgresql.expiry("infinity", NOW)).isEqualTo("no-expiry");
    }

    @Test
    void minusInfinityIsExpiredWithoutADate() {
        assertThat(CredentialsPostgresql.expiry("-infinity", NOW)).isEqualTo("expired-no-date");
    }

    @Test
    void aFutureDateExpires() {
        assertThat(CredentialsPostgresql.expiry("2027-01-01T00:00:00Z", NOW)).isEqualTo("expires:2027-01-01T00:00:00Z");
    }

    @Test
    void aPastDateIsExpired() {
        assertThat(CredentialsPostgresql.expiry("2020-01-01T00:00:00Z", NOW)).isEqualTo("expired:2020-01-01T00:00:00Z");
    }

    @Test
    void anUnparsableValueIsNotObserved() {
        assertThat(CredentialsPostgresql.expiry("whenever", NOW)).isEqualTo("not-observed");
    }

    @Test
    void ofEmitsOneCredentialPerRoleWithItsExpiryLoginAndPredefinedFlag() {
        PgWorld w = PgWorld.cluster().role("20001", "app");
        w.fact("pg.role 20001", "valid_until", "2030-01-01T00:00:00Z");
        CredentialsPostgresql.Report r = new CredentialsPostgresql().of(w.facts(), NOW);
        CredentialsPostgresql.Credential app = r.credentials().stream().filter(c -> c.subject().nativeId().equals("20001")).findFirst().orElseThrow();
        assertThat(app.subjectName()).isEqualTo("app");
        assertThat(app.passwordExpiry()).isEqualTo("expires:2030-01-01T00:00:00Z");
        assertThat(app.canLogin()).isTrue();
        assertThat(app.predefined()).as("oid >= 16384 is not a predefined role").isFalse();
        // A predefined role is still a row, flagged as predefined (a password is unlikely).
        assertThat(r.credentials()).anySatisfy(c -> {
            assertThat(c.subject().nativeId()).isEqualTo("6181"); // pg_read_all_data
            assertThat(c.predefined()).isTrue();
        });
        // Metadata only: existence and persistence are never claimed from a role row (that is the command's not-observed).
        assertThat(app.passwordExpiry()).doesNotContain("password").doesNotContain("hash");
    }

    @Test
    void ofTellsExpiredFromExpiresByTheEvaluationTime() {
        PgWorld w = PgWorld.cluster().role("20002", "old");
        w.fact("pg.role 20002", "valid_until", "2020-01-01T00:00:00Z");
        CredentialsPostgresql.Report r = new CredentialsPostgresql().of(w.facts(), NOW);
        assertThat(r.credentials()).anySatisfy(c -> {
            assertThat(c.subject().nativeId()).isEqualTo("20002");
            assertThat(c.passwordExpiry()).isEqualTo("expired:2020-01-01T00:00:00Z");
        });
    }
}
