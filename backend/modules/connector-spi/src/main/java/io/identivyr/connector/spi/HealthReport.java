package io.identivyr.connector.spi;

import io.identivyr.observation.ErrorClass;
import java.time.Instant;
import java.util.Optional;

/** A health check result: status, the classified problem if any, and when it was checked. */
public record HealthReport(HealthStatus status, Optional<ErrorClass> problem, Instant checkedAt) {

    public HealthReport {
        if (status == null || problem == null || checkedAt == null) {
            throw new IllegalArgumentException("status, problem and checked-at are required");
        }
        if ((status == HealthStatus.UP) == problem.isPresent()) {
            throw new IllegalArgumentException("a problem is reported exactly when the status is not UP");
        }
    }

    public static HealthReport up(Instant at) {
        return new HealthReport(HealthStatus.UP, Optional.empty(), at);
    }

    public static HealthReport of(HealthStatus status, ErrorClass problem, Instant at) {
        return new HealthReport(status, Optional.of(problem), at);
    }
}
