package io.identivyr.app.core.governance;

import static org.assertj.core.api.Assertions.assertThat;

import io.identivyr.governance.CredentialFacts.ChangeState;
import io.identivyr.governance.CredentialFacts.Changed;
import io.identivyr.governance.CredentialFacts.Existence;
import io.identivyr.governance.CredentialFacts.Expiry;
import io.identivyr.governance.CredentialFacts.ExpiryState;
import io.identivyr.governance.CredentialFacts.Persistence;
import java.time.Instant;
import java.util.Optional;
import org.junit.jupiter.api.Test;

/**
 * The closed tokens of the credentials-report readers (FR-005 §4) map to the typed facts of G10. Pure and total: an unknown
 * token, and a malformed date, map to "not observed", never to a conclusion (ADR-051 point 1).
 */
class CredentialTranslationTest {

    private static final Instant WHEN = Instant.parse("2027-03-01T00:00:00Z");

    @Test
    void anExpiryTokenWithADateKeepsTheInstant() {
        assertThat(CredentialTranslation.expiry("expires:2027-03-01T00:00:00Z"))
                .isEqualTo(new Expiry(ExpiryState.EXPIRES, Optional.of(WHEN)));
        assertThat(CredentialTranslation.expiry("expired:2027-03-01T00:00:00Z"))
                .isEqualTo(new Expiry(ExpiryState.EXPIRED, Optional.of(WHEN)));
    }

    @Test
    void theDatelessExpiryTokensKeepNoInstant() {
        assertThat(CredentialTranslation.expiry("expired-no-date"))
                .isEqualTo(new Expiry(ExpiryState.EXPIRED_NO_DATE, Optional.empty()));
        assertThat(CredentialTranslation.expiry("change-at-next-sign-in"))
                .isEqualTo(new Expiry(ExpiryState.CHANGE_AT_NEXT_SIGN_IN, Optional.empty()));
        assertThat(CredentialTranslation.expiry("no-expiry")).isEqualTo(new Expiry(ExpiryState.NO_EXPIRY, Optional.empty()));
        assertThat(CredentialTranslation.expiry("no-expiry-set")).isEqualTo(new Expiry(ExpiryState.NO_EXPIRY_SET, Optional.empty()));
        assertThat(CredentialTranslation.expiry("not-set")).isEqualTo(new Expiry(ExpiryState.NOT_SET, Optional.empty()));
    }

    @Test
    void anUnknownOrMalformedExpiryIsNotObserved() {
        assertThat(CredentialTranslation.expiry(null)).isEqualTo(Expiry.NOT_OBSERVED);
        assertThat(CredentialTranslation.expiry("not-observed")).isEqualTo(Expiry.NOT_OBSERVED);
        assertThat(CredentialTranslation.expiry("whatever")).isEqualTo(Expiry.NOT_OBSERVED);
        // A prefixed token whose date does not parse must not become a conclusion.
        assertThat(CredentialTranslation.expiry("expires:not-a-date")).isEqualTo(Expiry.NOT_OBSERVED);
        assertThat(CredentialTranslation.expiry("expired:")).isEqualTo(Expiry.NOT_OBSERVED);
    }

    @Test
    void aBareIsoChangedTokenParsesToChanged() {
        assertThat(CredentialTranslation.changed("2027-03-01T00:00:00Z"))
                .isEqualTo(new Changed(ChangeState.CHANGED, Optional.of(WHEN)));
    }

    @Test
    void theKeywordChangedTokensKeepNoInstant() {
        assertThat(CredentialTranslation.changed("change-at-next-sign-in"))
                .isEqualTo(new Changed(ChangeState.CHANGE_AT_NEXT_SIGN_IN, Optional.empty()));
        assertThat(CredentialTranslation.changed("not-set")).isEqualTo(new Changed(ChangeState.NOT_SET, Optional.empty()));
    }

    @Test
    void anUnknownOrMalformedChangedIsNotObserved() {
        assertThat(CredentialTranslation.changed(null)).isEqualTo(Changed.NOT_OBSERVED);
        assertThat(CredentialTranslation.changed("not-observed")).isEqualTo(Changed.NOT_OBSERVED);
        assertThat(CredentialTranslation.changed("not-a-date")).isEqualTo(Changed.NOT_OBSERVED);
    }

    @Test
    void persistenceMapsTheThreeWordsAndNothingElse() {
        assertThat(CredentialTranslation.persistence("yes")).isEqualTo(Persistence.YES);
        assertThat(CredentialTranslation.persistence("no")).isEqualTo(Persistence.NO);
        assertThat(CredentialTranslation.persistence("rotation-delegated")).isEqualTo(Persistence.ROTATION_DELEGATED);
        assertThat(CredentialTranslation.persistence(null)).isEqualTo(Persistence.NOT_OBSERVED);
        assertThat(CredentialTranslation.persistence("not-observed")).isEqualTo(Persistence.NOT_OBSERVED);
        assertThat(CredentialTranslation.persistence("maybe")).isEqualTo(Persistence.NOT_OBSERVED);
    }

    @Test
    void existenceIsYesOnlyForTheExactWord() {
        assertThat(CredentialTranslation.existence("yes")).isEqualTo(Existence.YES);
        assertThat(CredentialTranslation.existence("not-observed")).isEqualTo(Existence.NOT_OBSERVED);
        assertThat(CredentialTranslation.existence(null)).isEqualTo(Existence.NOT_OBSERVED);
    }
}
