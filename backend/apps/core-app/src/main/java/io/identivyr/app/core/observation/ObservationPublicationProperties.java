package io.identivyr.app.core.observation;

import java.time.Duration;
import org.springframework.boot.context.properties.ConfigurationProperties;

/**
 * How received runs are published (ADR-047). The defaults suit one source at a time; they are not measured
 * service levels.
 *
 * @param workers publications at the same time in this process. Each holds one connection of the platform
 *     pool for as long as it takes, so at most 2 of the pool's 5
 * @param pollInterval how often an idle worker looks for work another process or an earlier life of this one
 *     left. A completion received here wakes it at once
 * @param retryPause the pause after an attempt, times the attempt's number; until then no other attempt begins
 * @param maxAttempts attempts before the run is closed {@code REJECTED}, {@code PUBLICATION_FAILED}
 */
@ConfigurationProperties("identivyr.observation-publication")
public record ObservationPublicationProperties(Integer workers, Duration pollInterval, Duration retryPause,
        Integer maxAttempts) {

    public ObservationPublicationProperties {
        workers = workers == null ? 1 : workers;
        pollInterval = pollInterval == null ? Duration.ofSeconds(2) : pollInterval;
        retryPause = retryPause == null ? Duration.ofSeconds(10) : retryPause;
        maxAttempts = maxAttempts == null ? 3 : maxAttempts;
        check("workers", workers >= 1 && workers <= 2, "between 1 and 2");
        check("poll-interval", between(pollInterval, 100, 60_000), "between 100 ms and 1 minute");
        check("retry-pause", between(retryPause, 100, 600_000), "between 100 ms and 10 minutes");
        check("max-attempts", maxAttempts >= 1 && maxAttempts <= 10, "between 1 and 10");
    }

    private static boolean between(Duration d, long minMillis, long maxMillis) {
        return d.compareTo(Duration.ofMillis(minMillis)) >= 0 && d.compareTo(Duration.ofMillis(maxMillis)) <= 0;
    }

    private static void check(String property, boolean ok, String range) {
        if (!ok) {
            throw new IllegalArgumentException("identivyr.observation-publication." + property + " must be " + range);
        }
    }
}
