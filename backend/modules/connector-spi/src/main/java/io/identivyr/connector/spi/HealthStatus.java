package io.identivyr.connector.spi;

/** Result of a connector health check. */
public enum HealthStatus {
    /** The source is reachable and readable with the configured identity. */
    UP,
    /** The source answers, but not fully (for example some files are missing). */
    DEGRADED,
    /** The source cannot be read. */
    DOWN
}
