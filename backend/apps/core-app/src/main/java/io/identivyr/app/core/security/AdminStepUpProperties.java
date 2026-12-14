package io.identivyr.app.core.security;

import java.net.URI;
import java.time.Duration;
import java.util.Locale;
import java.util.Set;
import org.springframework.boot.context.properties.ConfigurationProperties;

/**
 * Step-up authentication and session liveness for administrative mutations (M1.4a, ADR-041; ADR-034
 * §3, requirements 1 and 2).
 *
 * @param maxAge how recent the administrator's last interactive authentication (password and TOTP, or
 *     TOTP again within the session, both proven by the IdP-signed {@code auth_time}) must be; 5 minutes
 *     by default, between 1 second and 15 minutes
 * @param userinfoUri the IdP's userinfo endpoint, called with the caller's own access token before each
 *     mutation to confirm that the session and the account are still active and the role still granted
 * @param timeout connect and read timeout of that call; on timeout or any failure the mutation is refused
 * @param decisionLifetime how long the mutation may rely on the authorization decision, counted from just
 *     before the IdP is asked (M1.4a review, R02): 10 seconds by default, between 1 and 60 seconds; the
 *     decision also ends with the step-up window and with the token. A mutation that has not reached its
 *     commit by then is rolled back and answered {@code 503}, and its lock waits and statements are
 *     bounded by what remains of it
 */
@ConfigurationProperties("identivyr.security.admin-step-up")
public record AdminStepUpProperties(Duration maxAge, URI userinfoUri, Duration timeout, Duration decisionLifetime) {

    static final Duration DEFAULT_MAX_AGE = Duration.ofMinutes(5);
    static final Duration MAX_MAX_AGE = Duration.ofMinutes(15);
    static final Duration DEFAULT_TIMEOUT = Duration.ofSeconds(5);
    static final Duration DEFAULT_DECISION_LIFETIME = Duration.ofSeconds(10);
    static final Duration MAX_DECISION_LIFETIME = Duration.ofSeconds(60);
    private static final Set<String> LOOPBACK_HOSTS = Set.of("localhost", "127.0.0.1", "[::1]", "::1");

    public AdminStepUpProperties {
        maxAge = maxAge == null ? DEFAULT_MAX_AGE : maxAge;
        if (maxAge.compareTo(Duration.ofSeconds(1)) < 0 || maxAge.compareTo(MAX_MAX_AGE) > 0) {
            throw new IllegalArgumentException("identivyr.security.admin-step-up.max-age must be between 1 second and "
                    + MAX_MAX_AGE.toMinutes() + " minutes");
        }
        if (userinfoUri == null || !userinfoUri.isAbsolute() || userinfoUri.getHost() == null
                || userinfoUri.getRawUserInfo() != null || userinfoUri.getRawQuery() != null || userinfoUri.getRawFragment() != null) {
            throw new IllegalArgumentException("identivyr.security.admin-step-up.userinfo-uri must be an absolute URI"
                    + " without user info, query or fragment");
        }
        String scheme = userinfoUri.getScheme().toLowerCase(Locale.ROOT);
        boolean loopback = LOOPBACK_HOSTS.contains(userinfoUri.getHost().toLowerCase(Locale.ROOT));
        if (!scheme.equals("https") && !(scheme.equals("http") && loopback)) {
            throw new IllegalArgumentException("identivyr.security.admin-step-up.userinfo-uri must use https"
                    + " (plain http is allowed for loopback hosts only)");
        }
        timeout = timeout == null ? DEFAULT_TIMEOUT : timeout;
        if (timeout.isNegative() || timeout.isZero() || timeout.compareTo(Duration.ofSeconds(30)) > 0) {
            throw new IllegalArgumentException("identivyr.security.admin-step-up.timeout must be between 1 ms and 30 seconds");
        }
        decisionLifetime = decisionLifetime == null ? DEFAULT_DECISION_LIFETIME : decisionLifetime;
        if (decisionLifetime.compareTo(Duration.ofSeconds(1)) < 0 || decisionLifetime.compareTo(MAX_DECISION_LIFETIME) > 0) {
            throw new IllegalArgumentException("identivyr.security.admin-step-up.decision-lifetime must be between 1 and "
                    + MAX_DECISION_LIFETIME.toSeconds() + " seconds");
        }
    }
}
