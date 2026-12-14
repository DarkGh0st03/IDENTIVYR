package io.identivyr.connector.spi;

import io.identivyr.observation.RunId;
import java.time.Instant;

/**
 * A request to discover: the run the observations belong to, and the deadline by which the
 * connector must stop reading (a run that hits its deadline reports partial coverage).
 */
public record DiscoveryRequest(RunId run, Instant deadline) {

    public DiscoveryRequest {
        if (run == null || deadline == null) {
            throw new IllegalArgumentException("run and deadline are required");
        }
    }
}
