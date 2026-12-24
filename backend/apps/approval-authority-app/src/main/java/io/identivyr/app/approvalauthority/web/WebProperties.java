package io.identivyr.app.approvalauthority.web;

import java.net.URI;
import java.time.Duration;
import java.util.Locale;
import java.util.Set;
import org.springframework.boot.context.properties.ConfigurationProperties;

/**
 * The authority's pages and its client at the administrative identity provider (ADR-052 §2, §3).
 *
 * @param publicOrigin the only origin the pages are served on. Its host must not be the console's: cookies do not tell
 *     ports apart
 * @param issuer the admin realm; every endpoint is derived from it, nothing is discovered at run time
 * @param clientId the authority's confidential client
 * @param clientSecret from the authority's secrets directory
 * @param requiredAcr the level that proves MFA
 * @param decisionMaxAge how recent the last authentication must be for a decision
 * @param decisionLifetime how long a confirmed session may be relied on before the decision is committed (as ADR-041)
 * @param sessionMaxAge how long after the authentication the pages can be read at all
 * @param timeout connect and read timeout of every call to the identity provider
 */
@ConfigurationProperties("identivyr.authority.web")
public record WebProperties(URI publicOrigin, URI issuer, String clientId, String clientSecret, String requiredAcr,
        Duration decisionMaxAge, Duration decisionLifetime, Duration sessionMaxAge, Duration timeout) {

    public WebProperties {
        requireTrusted(publicOrigin, "public-origin");
        if (!publicOrigin.getRawPath().isEmpty()) {
            throw invalid("public-origin", "must be an origin without a path");
        }
        requireTrusted(issuer, "issuer");
        requireText(clientId, "client-id");
        requireText(clientSecret, "client-secret");
        requireText(requiredAcr, "required-acr");
        decisionMaxAge = within(decisionMaxAge, Duration.ofMinutes(5), Duration.ofMinutes(15), "decision-max-age");
        decisionLifetime = within(decisionLifetime, Duration.ofSeconds(10), Duration.ofSeconds(60), "decision-lifetime");
        sessionMaxAge = within(sessionMaxAge, Duration.ofMinutes(30), Duration.ofHours(8), "session-max-age");
        timeout = within(timeout, Duration.ofSeconds(5), Duration.ofSeconds(30), "timeout");
    }

    String endpoint(String name) {
        return issuer + "/protocol/openid-connect/" + name;
    }

    private static void requireTrusted(URI uri, String name) {
        if (uri == null || !uri.isAbsolute() || uri.getHost() == null || uri.getRawUserInfo() != null || uri.getRawQuery() != null
                || uri.getRawFragment() != null) {
            throw invalid(name, "must be an absolute URI without user info, query or fragment");
        }
        String host = uri.getHost().toLowerCase(Locale.ROOT);
        boolean loopback = Set.of("localhost", "127.0.0.1", "[::1]").contains(host) || host.endsWith(".localhost");
        if (!uri.getScheme().equals("https") && !(uri.getScheme().equals("http") && loopback)) {
            throw invalid(name, "must use https (plain http is allowed for loopback hosts only)");
        }
    }

    private static void requireText(String value, String name) {
        if (value == null || value.isBlank()) {
            throw invalid(name, "is required");
        }
    }

    private static Duration within(Duration value, Duration byDefault, Duration max, String name) {
        Duration v = value == null ? byDefault : value;
        if (v.compareTo(Duration.ofMillis(100)) < 0 || v.compareTo(max) > 0) {
            throw invalid(name, "must be positive and at most " + max);
        }
        return v;
    }

    private static IllegalArgumentException invalid(String name, String reason) {
        return new IllegalArgumentException("identivyr.authority.web." + name + " " + reason);
    }

    /** Never the secret. */
    @Override
    public String toString() {
        return "WebProperties[" + publicOrigin + ", " + issuer + ", " + clientId + "]";
    }
}
