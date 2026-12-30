package io.identivyr.app.core.idp;

import java.net.URI;
import java.time.Duration;
import org.springframework.boot.context.properties.ConfigurationProperties;

/**
 * How {@code idp-events-collect} reads the events of the administrative realm (ADR-062). The realm is the issuer of the
 * administrative tokens. Only that command reads these values.
 *
 * @param clientId the client that may read events and nothing else
 * @param clientSecret its secret, from a file
 * @param adminEventsLifetime how long the realm keeps an administrative event ({@code adminEventsExpiration}, which a reader
 *     of events cannot ask for): an event older than this may be gone. Zero if it keeps them for ever
 * @param timeout of each request
 */
@ConfigurationProperties("identivyr.idp-events")
public record IdpEventsProperties(String clientId, String clientSecret, Duration adminEventsLifetime, Duration timeout) {

    static final Duration DEFAULT_LIFETIME = Duration.ofDays(30);
    static final Duration LEAST_LIFETIME = Duration.ofHours(1);

    public IdpEventsProperties {
        clientId = clientId == null || clientId.isBlank() ? "identivyr-event-reader" : clientId.strip();
        clientSecret = clientSecret == null ? "" : clientSecret.strip();
        adminEventsLifetime = adminEventsLifetime == null ? DEFAULT_LIFETIME : adminEventsLifetime;
        if (!adminEventsLifetime.isZero() && adminEventsLifetime.compareTo(LEAST_LIFETIME) < 0) {
            throw new IllegalArgumentException("identivyr.idp-events.admin-events-lifetime must be 0 or at least 1 hour");
        }
        timeout = timeout == null ? Duration.ofSeconds(10) : timeout;
        if (timeout.isNegative() || timeout.isZero() || timeout.compareTo(Duration.ofMinutes(1)) > 0) {
            throw new IllegalArgumentException("identivyr.idp-events.timeout must be between 1 ms and 1 minute");
        }
    }

    /** The administration of the realm: {@code …/realms/NAME} is administered at {@code …/admin/realms/NAME}. */
    static URI administration(URI issuer) {
        String text = issuer.toString();
        int at = text.lastIndexOf("/realms/");
        if (at < 0 || text.indexOf('/', at + "/realms/".length()) >= 0) {
            throw new IllegalArgumentException("identivyr.security.admin-oidc.issuer-uri does not end with /realms/NAME");
        }
        return URI.create(text.substring(0, at) + "/admin" + text.substring(at));
    }

    /** Not the secret. */
    @Override
    public String toString() {
        return "IdpEventsProperties[clientId=" + clientId + "]";
    }
}
