package io.identivyr.app.core.remediation;

import io.identivyr.platform.security.ServiceIdentity;
import java.net.URI;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.HashSet;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import org.springframework.boot.context.properties.ConfigurationProperties;

/**
 * Remediation in the core (M4-C, ADR-054). Disabled by default; when enabled, the core does not start with a partial
 * configuration.
 *
 * @param enabled whether proposals are accepted and open remediations are followed
 * @param authority the Approval Authority's service channel
 * @param authorityPage where a person approves, shown as a link; the core never sends anything there
 * @param sources the clusters on which a remediation may be proposed
 * @param verifier the service identity of the access verifier; absent if no source uses it
 * @param operationLifetime how long a proposal can be approved and carried out (1 minute to 24 hours)
 * @param clockMargin how far the clocks of the authority, the read plane and the core may be apart: only what was observed
 *     this long after the outcome counts (0 to 5 minutes)
 * @param verificationTimeout after which the verification concludes with what it has (1 minute to 7 days)
 * @param pollInterval how often open remediations are looked at (100 ms to 5 minutes)
 */
@ConfigurationProperties("identivyr.remediation")
public record RemediationProperties(boolean enabled, Authority authority, URI authorityPage, List<Source> sources, String verifier,
        Duration operationLifetime, Duration clockMargin, Duration verificationTimeout, Duration pollInterval) {

    /**
     * @param identity the authority's service identity, pinned
     * @param keystore the core's client key and certificate (PKCS#12)
     */
    public record Authority(URI endpoint, String identity, Path keystore, String keystorePassword, Path truststore,
            String truststorePassword, Duration timeout) {
        public Authority {
            timeout = timeout == null ? Duration.ofSeconds(10) : timeout;
        }

        @Override
        public String toString() {
            return "Authority[" + endpoint + ", " + identity + "]";
        }
    }

    /**
     * @param source the source system that observes the cluster
     * @param executor the service identity of the executor of that cluster
     * @param accessReview whether the verifier asks this cluster. Without it no remediation can be {@code VERIFIED}
     */
    public record Source(String source, String executor, boolean accessReview) {
    }

    public RemediationProperties {
        sources = sources == null ? List.of() : List.copyOf(sources);
        verifier = verifier == null || verifier.isBlank() ? null : verifier;
        operationLifetime = within(operationLifetime, Duration.ofHours(8), Duration.ofMinutes(1), Duration.ofHours(24), "operation-lifetime");
        clockMargin = within(clockMargin, Duration.ofSeconds(10), Duration.ZERO, Duration.ofMinutes(5), "clock-margin");
        verificationTimeout = within(verificationTimeout, Duration.ofHours(24), Duration.ofMinutes(1), Duration.ofDays(7),
                "verification-timeout");
        pollInterval = within(pollInterval, Duration.ofSeconds(5), Duration.ofMillis(100), Duration.ofMinutes(5), "poll-interval");
        if (enabled) {
            validate(authority, authorityPage, sources, verifier);
        }
    }

    private static void validate(Authority authority, URI page, List<Source> sources, String verifier) {
        if (authority == null || authority.endpoint() == null || !"https".equals(authority.endpoint().getScheme())
                || authority.endpoint().getHost() == null || authority.endpoint().getRawQuery() != null
                || authority.endpoint().getRawFragment() != null || authority.endpoint().getRawUserInfo() != null) {
            throw invalid("authority.endpoint", "must be an https URL without user, query or fragment");
        }
        identity(authority.identity(), "authority.identity");
        for (Path store : new Path[] {authority.keystore(), authority.truststore()}) {
            if (store == null || !Files.isRegularFile(store)) {
                throw invalid("authority.keystore/truststore", "must be existing files");
            }
        }
        for (String password : new String[] {authority.keystorePassword(), authority.truststorePassword()}) {
            if (password == null || password.isBlank()) {
                throw invalid("authority.keystore-password/truststore-password", "are required (secret files)");
            }
        }
        if (authority.timeout().isNegative() || authority.timeout().isZero() || authority.timeout().compareTo(Duration.ofMinutes(1)) > 0) {
            throw invalid("authority.timeout", "must be at most one minute");
        }
        if (page == null || page.getHost() == null || !("https".equals(page.getScheme()) || "http".equals(page.getScheme())
                && (Set.of("localhost", "127.0.0.1").contains(page.getHost()) || page.getHost().endsWith(".localhost")))) {
            throw invalid("authority-page", "must be an https URL (http only on this machine)");
        }
        if (sources.isEmpty()) {
            throw invalid("sources", "must name at least one cluster");
        }
        Set<String> names = new HashSet<>();
        for (Source source : sources) {
            if (source == null || source.source() == null || !source.source().matches("[a-z][a-z0-9-]{0,62}") || !names.add(source.source())) {
                throw invalid("sources.source", "must be distinct source keys");
            }
            identity(source.executor(), "sources.executor");
            if (source.executor().equals(authority.identity()) || source.executor().equals(verifier)) {
                throw invalid("sources.executor", "must not be the authority or the verifier");
            }
            if (source.accessReview() && verifier == null) {
                throw invalid("verifier", "is required by a source with access-review");
            }
        }
        if (verifier != null) {
            identity(verifier, "verifier");
            if (verifier.equals(authority.identity())) {
                throw invalid("verifier", "must not be the authority");
            }
        }
    }

    Optional<Source> source(String name) {
        return sources.stream().filter(s -> s.source().equals(name)).findFirst();
    }

    /** Whether the peer of the service listener is the verifier. */
    public boolean isVerifier(String identity) {
        return enabled && verifier != null && verifier.equals(identity);
    }

    private static void identity(String value, String property) {
        try {
            ServiceIdentity.require(value);
        } catch (IllegalArgumentException e) {
            throw invalid(property, e.getMessage());
        }
    }

    private static Duration within(Duration value, Duration otherwise, Duration min, Duration max, String property) {
        Duration v = value == null ? otherwise : value;
        if (v.compareTo(min) < 0 || v.compareTo(max) > 0) {
            throw invalid(property, "must be between " + min + " and " + max);
        }
        return v;
    }

    private static IllegalArgumentException invalid(String property, String problem) {
        return new IllegalArgumentException("identivyr.remediation." + property + " " + problem);
    }
}
