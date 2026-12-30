package io.identivyr.app.core.governance;

import io.identivyr.governance.CredentialFacts.Changed;
import io.identivyr.governance.CredentialFacts.ChangeState;
import io.identivyr.governance.CredentialFacts.Existence;
import io.identivyr.governance.CredentialFacts.Expiry;
import io.identivyr.governance.CredentialFacts.ExpiryState;
import io.identivyr.governance.CredentialFacts.Persistence;
import java.time.Instant;
import java.util.Optional;

/**
 * Turns the closed string tokens of the credentials-report readers (FR-005 §4) into the typed facts that G10 judges
 * (ADR-051 point 1: governance does not read the projection, so core-app translates). Pure and total: an unknown token maps
 * to "not observed", never to a conclusion.
 */
final class CredentialTranslation {

    private CredentialTranslation() {
    }

    static Expiry expiry(String token) {
        if (token == null) {
            return Expiry.NOT_OBSERVED;
        }
        if (token.startsWith("expires:")) {
            return instant(token, "expires:").map(at -> new Expiry(ExpiryState.EXPIRES, Optional.of(at))).orElse(Expiry.NOT_OBSERVED);
        }
        if (token.startsWith("expired:")) {
            return instant(token, "expired:").map(at -> new Expiry(ExpiryState.EXPIRED, Optional.of(at))).orElse(Expiry.NOT_OBSERVED);
        }
        return switch (token) {
            case "expired-no-date" -> new Expiry(ExpiryState.EXPIRED_NO_DATE, Optional.empty());
            case "change-at-next-sign-in" -> new Expiry(ExpiryState.CHANGE_AT_NEXT_SIGN_IN, Optional.empty());
            case "no-expiry" -> new Expiry(ExpiryState.NO_EXPIRY, Optional.empty());
            case "no-expiry-set" -> new Expiry(ExpiryState.NO_EXPIRY_SET, Optional.empty());
            case "not-set" -> new Expiry(ExpiryState.NOT_SET, Optional.empty());
            default -> Expiry.NOT_OBSERVED;
        };
    }

    static Changed changed(String token) {
        if (token == null) {
            return Changed.NOT_OBSERVED;
        }
        return switch (token) {
            case "change-at-next-sign-in" -> new Changed(ChangeState.CHANGE_AT_NEXT_SIGN_IN, Optional.empty());
            case "not-set" -> new Changed(ChangeState.NOT_SET, Optional.empty());
            case "not-observed" -> Changed.NOT_OBSERVED;
            default -> instant(token, "").map(at -> new Changed(ChangeState.CHANGED, Optional.of(at))).orElse(Changed.NOT_OBSERVED);
        };
    }

    static Persistence persistence(String token) {
        if (token == null) {
            return Persistence.NOT_OBSERVED;
        }
        return switch (token) {
            case "yes" -> Persistence.YES;
            case "no" -> Persistence.NO;
            case "rotation-delegated" -> Persistence.ROTATION_DELEGATED;
            default -> Persistence.NOT_OBSERVED;
        };
    }

    static Existence existence(String token) {
        return "yes".equals(token) ? Existence.YES : Existence.NOT_OBSERVED;
    }

    private static Optional<Instant> instant(String token, String prefix) {
        try {
            return Optional.of(Instant.parse(token.substring(prefix.length())));
        } catch (RuntimeException e) {
            return Optional.empty();
        }
    }
}
