package io.identivyr.app.core.identity;

import io.identivyr.app.core.projection.JdbcCurrentStateProjection;
import io.identivyr.identity.IdentityConfiguration;
import io.identivyr.identity.IdentityCorrelation;
import io.identivyr.identity.Results.CorrelationResult;
import io.identivyr.observation.projection.CurrentStateProjection.ProjectionSession;
import java.util.concurrent.Semaphore;
import java.util.function.Supplier;

/**
 * Evaluates the identity derivation over one read-only projection session (M1.4c, ADR-043 §8). Nothing is
 * written or cached. API evaluations are limited in number ({@code max-concurrent-evaluations}); an
 * excess request is refused at once, never queued.
 */
public final class IdentityService {

    private final JdbcCurrentStateProjection projection;
    private final IdentityConfiguration configuration;
    private final IdentityProperties properties;
    private final Semaphore capacity;

    public IdentityService(JdbcCurrentStateProjection projection, IdentityProperties properties) {
        this.projection = projection;
        this.properties = properties;
        this.configuration = properties.apiConfiguration(); // validated here: an invalid configuration stops the core
        this.capacity = new Semaphore(properties.api().maxConcurrentEvaluations());
    }

    /** Thrown when {@code max-concurrent-evaluations} evaluations are already running. */
    public static final class CapacityExhaustedException extends RuntimeException {

        CapacityExhaustedException() {
            super("identity evaluation capacity exhausted");
        }
    }

    public IdentityProperties properties() {
        return properties;
    }

    public IdentityConfiguration configuration() {
        return configuration;
    }

    /** One evaluation at the core's current time, in one read-only snapshot. */
    public CorrelationResult evaluate() {
        return withCapacity(() -> projection.read(this::evaluate));
    }

    /** One evaluation in a session that the caller opened for more than this. The caller holds the capacity. */
    public CorrelationResult evaluate(ProjectionSession session) {
        return IdentityCorrelation.evaluate(session, configuration);
    }

    /** Runs {@code work} holding one unit of the evaluation capacity, or refuses at once when none is free. */
    public <T> T withCapacity(Supplier<T> work) {
        if (!capacity.tryAcquire()) {
            throw new CapacityExhaustedException();
        }
        try {
            return work.get();
        } finally {
            capacity.release();
        }
    }
}
