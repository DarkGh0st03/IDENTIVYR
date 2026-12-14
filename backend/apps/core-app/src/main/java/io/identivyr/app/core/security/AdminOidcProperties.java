package io.identivyr.app.core.security;

import java.net.URI;
import java.time.Duration;
import java.util.Locale;
import java.util.Set;
import org.springframework.boot.context.properties.ConfigurationProperties;

/**
 * Trust configuration for administrative access tokens issued by the admin Keycloak realm.
 *
 * <p>Every value is required except the durations, which have bounded defaults. The constructor
 * fails fast on a missing or unsafe value, so the runtime never starts with partial trust settings.
 * Plain HTTP is accepted only for loopback hosts (local development); any other host must use HTTPS.
 *
 * @param issuerUri exact expected {@code iss} claim
 * @param jwkSetUri where the issuer's signing keys are fetched; the only key source
 * @param audience required entry of the {@code aud} claim, and the client whose roles are read
 * @param authorizedParties accepted values of the {@code azp} claim (the clients allowed to call)
 * @param requiredAcr required {@code acr} claim, proving the authentication level (MFA)
 * @param clockSkew tolerance for {@code exp}, {@code nbf} and {@code iat}; at most 60 seconds
 * @param jwksTimeout connect and read timeout for fetching the key set
 */
@ConfigurationProperties("identivyr.security.admin-oidc")
public record AdminOidcProperties(
        URI issuerUri,
        URI jwkSetUri,
        String audience,
        Set<String> authorizedParties,
        String requiredAcr,
        Duration clockSkew,
        Duration jwksTimeout) {

    private static final Duration DEFAULT_CLOCK_SKEW = Duration.ofSeconds(30);
    private static final Duration MAX_CLOCK_SKEW = Duration.ofSeconds(60);
    private static final Duration DEFAULT_JWKS_TIMEOUT = Duration.ofSeconds(5);
    private static final Set<String> LOOPBACK_HOSTS = Set.of("localhost", "127.0.0.1", "[::1]", "::1");

    public AdminOidcProperties {
        requireTrustedEndpoint(issuerUri, "issuer-uri");
        requireTrustedEndpoint(jwkSetUri, "jwk-set-uri");
        audience = requireText(audience, "audience");
        requiredAcr = requireText(requiredAcr, "required-acr");
        if (authorizedParties == null || authorizedParties.isEmpty()
                || authorizedParties.stream().anyMatch(party -> party == null || party.isBlank())) {
            throw invalid("authorized-parties", "must list at least one client id");
        }
        authorizedParties = Set.copyOf(authorizedParties);
        clockSkew = clockSkew == null ? DEFAULT_CLOCK_SKEW : clockSkew;
        if (clockSkew.isNegative() || clockSkew.compareTo(MAX_CLOCK_SKEW) > 0) {
            throw invalid("clock-skew", "must be between 0 and " + MAX_CLOCK_SKEW.toSeconds() + " seconds");
        }
        jwksTimeout = jwksTimeout == null ? DEFAULT_JWKS_TIMEOUT : jwksTimeout;
        if (jwksTimeout.isNegative() || jwksTimeout.isZero()) {
            throw invalid("jwks-timeout", "must be positive");
        }
    }

    private static void requireTrustedEndpoint(URI uri, String name) {
        if (uri == null || !uri.isAbsolute() || uri.getHost() == null) {
            throw invalid(name, "must be an absolute URI");
        }
        if (uri.getRawUserInfo() != null || uri.getRawQuery() != null || uri.getRawFragment() != null) {
            throw invalid(name, "must not contain user info, a query or a fragment");
        }
        String scheme = uri.getScheme().toLowerCase(Locale.ROOT);
        boolean loopback = LOOPBACK_HOSTS.contains(uri.getHost().toLowerCase(Locale.ROOT));
        if (!scheme.equals("https") && !(scheme.equals("http") && loopback)) {
            throw invalid(name, "must use https (plain http is allowed for loopback hosts only)");
        }
    }

    private static String requireText(String value, String name) {
        if (value == null || value.isBlank()) {
            throw invalid(name, "is required");
        }
        return value.strip();
    }

    private static IllegalArgumentException invalid(String name, String reason) {
        return new IllegalArgumentException("identivyr.security.admin-oidc." + name + " " + reason);
    }
}
