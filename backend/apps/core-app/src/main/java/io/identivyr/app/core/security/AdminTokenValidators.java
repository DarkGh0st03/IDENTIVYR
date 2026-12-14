package io.identivyr.app.core.security;

import java.time.Clock;
import java.time.Instant;
import java.util.List;
import java.util.Set;
import java.util.function.Predicate;
import org.springframework.security.oauth2.core.DelegatingOAuth2TokenValidator;
import org.springframework.security.oauth2.core.OAuth2Error;
import org.springframework.security.oauth2.core.OAuth2ErrorCodes;
import org.springframework.security.oauth2.core.OAuth2TokenValidator;
import org.springframework.security.oauth2.core.OAuth2TokenValidatorResult;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.JwtClaimNames;
import org.springframework.security.oauth2.jwt.JwtIssuerValidator;
import org.springframework.security.oauth2.jwt.JwtTimestampValidator;

/**
 * Claim validation for administrative access tokens. The signature (RS256, keys from the issuer's
 * key set only) is verified by the decoder before these validators run.
 *
 * <p>A token is accepted only if every check passes:
 *
 * <ul>
 *   <li>{@code exp}, {@code iat} and {@code sub} are present;
 *   <li>{@code exp} and {@code nbf} hold, and {@code iat} is not in the future, within the clock skew;
 *   <li>{@code iss} equals the configured issuer exactly;
 *   <li>{@code aud} contains the core API audience;
 *   <li>{@code typ} is {@code Bearer}, which rejects ID tokens and other Keycloak token types;
 *   <li>{@code azp} is an authorized client;
 *   <li>{@code acr} equals the required authentication level, which proves MFA server-side.
 * </ul>
 *
 * <p>Failure details stay inside the server: the HTTP response is a bare 401.
 */
public final class AdminTokenValidators {

    static final String TYP = "typ";
    static final String AZP = "azp";
    static final String ACR = "acr";
    static final String ACCESS_TOKEN_TYPE = "Bearer";

    private AdminTokenValidators() {
    }

    public static OAuth2TokenValidator<Jwt> create(AdminOidcProperties properties, Clock clock) {
        var timestamps = new JwtTimestampValidator(properties.clockSkew());
        timestamps.setClock(clock);
        Set<String> parties = properties.authorizedParties();
        return new DelegatingOAuth2TokenValidator<>(List.of(
                present(JwtClaimNames.EXP),
                present(JwtClaimNames.IAT),
                present(JwtClaimNames.SUB),
                timestamps,
                issuedAtNotInFuture(properties, clock),
                new JwtIssuerValidator(properties.issuerUri().toString()),
                check("aud", jwt -> jwt.getAudience() != null && jwt.getAudience().contains(properties.audience())),
                check(TYP, jwt -> ACCESS_TOKEN_TYPE.equals(jwt.getClaimAsString(TYP))),
                check(AZP, jwt -> parties.contains(jwt.getClaimAsString(AZP))),
                check(ACR, jwt -> properties.requiredAcr().equals(jwt.getClaimAsString(ACR)))));
    }

    private static OAuth2TokenValidator<Jwt> present(String claim) {
        return check(claim, jwt -> jwt.hasClaim(claim));
    }

    private static OAuth2TokenValidator<Jwt> issuedAtNotInFuture(AdminOidcProperties properties, Clock clock) {
        return check(JwtClaimNames.IAT, jwt -> {
            Instant issuedAt = jwt.getIssuedAt();
            return issuedAt != null && !issuedAt.isAfter(Instant.now(clock).plus(properties.clockSkew()));
        });
    }

    private static OAuth2TokenValidator<Jwt> check(String claim, Predicate<Jwt> test) {
        var failure = OAuth2TokenValidatorResult.failure(
                new OAuth2Error(OAuth2ErrorCodes.INVALID_TOKEN, "The " + claim + " claim is not valid", null));
        return jwt -> {
            try {
                return test.test(jwt) ? OAuth2TokenValidatorResult.success() : failure;
            } catch (RuntimeException malformedClaim) {
                return failure;
            }
        };
    }
}
