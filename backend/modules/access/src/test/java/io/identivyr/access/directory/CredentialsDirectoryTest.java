package io.identivyr.access.directory;

import static org.assertj.core.api.Assertions.assertThat;

import io.identivyr.access.directory.CredentialsDirectory.Report;
import io.identivyr.observation.projection.Projection.Applicability;
import io.identivyr.observation.projection.Projection.IdentityConfidence;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;

/**
 * The credential-date mapping of the Active Directory reader: the closed expiry set with its special tokens, "expired"
 * told apart from "expires" against the evaluation time, persistence (a user is persistent only on a no-expiry computed
 * value, a machine rotates its own), and existence. Every case has its opposite; an absent date is never "no expiry".
 */
class CredentialsDirectoryTest {

    static final Instant ASOF = Instant.parse("2026-01-01T00:00:00Z");

    @Test
    void expirySpecialTokensAreKeptAsSet() {
        assertThat(CredentialsDirectory.expiry("no-expiry", ASOF)).isEqualTo("no-expiry");
        assertThat(CredentialsDirectory.expiry("change-at-next-sign-in", ASOF)).isEqualTo("change-at-next-sign-in");
        assertThat(CredentialsDirectory.expiry("not-observed", ASOF)).isEqualTo("not-observed");
    }

    @Test
    void anAbsentExpiryIsNotObservedNeverNoExpiry() {
        assertThat(CredentialsDirectory.expiry(null, ASOF)).isEqualTo("not-observed");
        assertThat(CredentialsDirectory.expiry("not a time", ASOF)).isEqualTo("not-observed");
    }

    @Test
    void aFutureDateExpiresAndAPastDateIsExpired() {
        assertThat(CredentialsDirectory.expiry("2030-01-01T00:00:00Z", ASOF)).isEqualTo("expires:2030-01-01T00:00:00Z");
        assertThat(CredentialsDirectory.expiry("2020-01-01T00:00:00Z", ASOF)).isEqualTo("expired:2020-01-01T00:00:00Z");
    }

    @Test
    void changedKeepsAnIsoDateOrTheChangeToken() {
        assertThat(CredentialsDirectory.changed("2025-01-01T00:00:00Z")).isEqualTo("2025-01-01T00:00:00Z");
        assertThat(CredentialsDirectory.changed("change-at-next-sign-in")).isEqualTo("change-at-next-sign-in");
        assertThat(CredentialsDirectory.changed(null)).isEqualTo("not-observed");
        assertThat(CredentialsDirectory.changed("garbage")).isEqualTo("not-observed");
    }

    @Test
    void aComputerOrManagedAccountRotatesItsOwnPassword() {
        assertThat(CredentialsDirectory.persistent(true, false, "no-expiry")).isEqualTo("rotation-delegated");
        assertThat(CredentialsDirectory.persistent(false, true, "2030-01-01T00:00:00Z")).isEqualTo("rotation-delegated");
    }

    @Test
    void aUserIsPersistentOnlyWhenTheComputedValueIsNoExpiry() {
        assertThat(CredentialsDirectory.persistent(false, false, "no-expiry")).isEqualTo("yes");
        assertThat(CredentialsDirectory.persistent(false, false, "2030-01-01T00:00:00Z")).isEqualTo("no");
        assertThat(CredentialsDirectory.persistent(false, false, "change-at-next-sign-in")).isEqualTo("no");
        assertThat(CredentialsDirectory.persistent(false, false, null)).isEqualTo("not-observed");
        assertThat(CredentialsDirectory.persistent(false, false, "not-observed")).isEqualTo("not-observed");
    }

    @Test
    void existenceIsYesOnlyForAPasswordSetAtAKnownTime() {
        assertThat(CredentialsDirectory.existence("2025-01-01T00:00:00Z")).isEqualTo("yes");
        assertThat(CredentialsDirectory.existence("change-at-next-sign-in")).isEqualTo("not-observed");
        assertThat(CredentialsDirectory.existence(null)).isEqualTo("not-observed");
    }

    @Test
    void aReadableButAbsentDateIsNotSetButExistenceStaysNotObserved() {
        // not-set: the connector read the attribute and found it absent, told apart from an unread attribute
        // (null -> not-observed). It does NOT prove the password does not exist (AD allows empty passwords), so
        // existence stays not-observed, and a not-set computed expiry leaves persistence not-observed.
        assertThat(CredentialsDirectory.changed("not-set")).isEqualTo("not-set");
        assertThat(CredentialsDirectory.expiry("not-set", ASOF)).isEqualTo("not-set");
        assertThat(CredentialsDirectory.existence("not-set")).isEqualTo("not-observed");
        assertThat(CredentialsDirectory.persistent(false, false, "not-set")).isEqualTo("not-observed");
    }

    private static final String SUB = "OU=People,DC=x";

    private static Report of(DirectoryWorld w) {
        return new CredentialsDirectory().of(DirectoryWorld.source(IdentityConfidence.CONFIRMED, List.of()), w.objects.values(), ASOF);
    }

    @Test
    void ofGivesOnePasswordRowPerUserWithPersistenceAndExistence() {
        DirectoryWorld w = new DirectoryWorld();
        w.object("ad.user", "alice", SUB, Applicability.CONTEMPORARY, Map.of("sam_account_name", "alice",
                "sign_in_key_changed_at", "2025-01-01T00:00:00Z", "sign_in_key_expires_at", "no-expiry", "account_expires_at", "no-expiry"));
        Report r = of(w);
        assertThat(r.credentials()).hasSize(1);
        CredentialsDirectory.Credential c = r.credentials().get(0);
        assertThat(c.subjectName()).isEqualTo("alice");
        assertThat(c.passwordExpiry()).isEqualTo("no-expiry");
        assertThat(c.persistent()).as("no-expiry computed value -> persistent user").isEqualTo("yes");
        assertThat(c.existence()).isEqualTo("yes");
        assertThat(r.missing()).isEmpty();
    }

    @Test
    void aComputerRotatesItsOwnPasswordAndCarriesItsLastSignIn() {
        DirectoryWorld w = new DirectoryWorld();
        w.object("ad.computer", "WS", SUB, Applicability.CONTEMPORARY, Map.of("sam_account_name", "WS$",
                "sign_in_key_changed_at", "2025-01-01T00:00:00Z", "sign_in_key_expires_at", "no-expiry", "last_sign_in_at", "never"));
        CredentialsDirectory.Credential c = of(w).credentials().get(0);
        assertThat(c.persistent()).isEqualTo("rotation-delegated");
        assertThat(c.lastSignIn()).isEqualTo("never");
    }

    @Test
    void aSourceReadWithNoDateOnAnyAccountSaysDatesNotCollectedAndNoRow() {
        DirectoryWorld w = new DirectoryWorld();
        w.object("ad.user", "bob", SUB, Applicability.CONTEMPORARY, Map.of("sam_account_name", "bob"));
        Report r = of(w);
        assertThat(r.credentials()).isEmpty();
        assertThat(r.missing()).anySatisfy(m -> assertThat(m.reason()).isEqualTo("ad-dates-not-collected"));
    }

    @Test
    void anUnreadableAccountIsNamedInMissing() {
        DirectoryWorld w = new DirectoryWorld();
        w.object("ad.user", "carol", SUB, Applicability.UNCERTAIN, Map.of("sign_in_key_expires_at", "no-expiry")); // no sam_account_name
        Report r = of(w);
        assertThat(r.credentials()).isEmpty();
        assertThat(r.missing()).anySatisfy(m -> assertThat(m.reason()).isEqualTo("ad-account-not-read"));
    }
}
