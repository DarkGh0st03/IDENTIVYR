package io.identivyr.observation;

import java.time.Duration;
import java.time.Instant;

/**
 * Whether what is known about an object is recent enough to rely on: judged from the time it was
 * last observed, never from the time it was stored.
 */
public enum Freshness {

    /** Last observed within the maximum age. */
    FRESH,

    /** Last observed longer ago than the maximum age. Still the latest knowledge, but not current. */
    STALE;

    public static Freshness of(Instant lastObservedAt, Instant now, Duration maxAge) {
        return Duration.between(lastObservedAt, now).compareTo(maxAge) <= 0 ? FRESH : STALE;
    }
}
