package io.identivyr.app.core.access;

import java.time.Duration;
import org.springframework.boot.context.properties.ConfigurationProperties;

/**
 * The line in front of the only place for access evaluations (ADR-056 §10), under {@code identivyr.access.api}.
 *
 * @param maxWaiting requests that can wait; 0 refuses at once whoever finds the place taken
 * @param maxWait how long a request waits for its turn before it is refused
 */
@ConfigurationProperties("identivyr.access.api")
public record AccessApiProperties(Integer maxWaiting, Duration maxWait) {

    public AccessApiProperties {
        maxWaiting = maxWaiting == null ? 8 : maxWaiting;
        maxWait = maxWait == null ? Duration.ofSeconds(30) : maxWait;
        // A waiting request holds a thread of the listener, which has 200: the limit keeps most of them for the other pages.
        check("max-waiting", maxWaiting >= 0 && maxWaiting <= 50, "between 0 and 50");
        check("max-wait", maxWait.compareTo(Duration.ofMillis(100)) >= 0 && maxWait.compareTo(Duration.ofMinutes(1)) <= 0,
                "between 100 milliseconds and 1 minute");
    }

    private static void check(String name, boolean valid, String range) {
        if (!valid) {
            throw new IllegalArgumentException("identivyr.access.api." + name + " must be " + range);
        }
    }
}
