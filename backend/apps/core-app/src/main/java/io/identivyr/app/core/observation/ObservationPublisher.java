package io.identivyr.app.core.observation;

import io.identivyr.app.core.observation.JdbcObservationStore.Attempt;
import io.identivyr.app.core.observation.JdbcObservationStore.Attempted;
import io.identivyr.platform.security.metrics.Metrics;
import io.identivyr.platform.security.metrics.Metrics.Label;
import java.time.Clock;
import java.time.Duration;
import java.util.Optional;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Semaphore;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.context.SmartLifecycle;

/**
 * Publishes received runs (ADR-047): a fixed number of threads that take due runs from the database, one at a
 * time. The database is the only coordination between threads and between processes, and the only record of
 * what is to be done, so nothing is lost with this process and nothing has to be handed over.
 *
 * <p>The publisher acts for the core. It publishes what an authorized peer delivered, if that peer is still
 * authorized; nobody can ask it for a publication. It logs run ids, counts, durations and SQL states only.
 *
 * <p>It runs only while the ingest listener is enabled: without it this process has no policy, and would take
 * every received run for a revoked one. Processes that share a database need the same policy.
 */
public final class ObservationPublisher implements SmartLifecycle {

    private static final Logger LOG = LoggerFactory.getLogger(ObservationPublisher.class);
    /** Below Spring's limit for a shutdown phase (30 s). A publication cut off after it is rolled back and retried. */
    private static final Duration STOP_WAIT = Duration.ofSeconds(20);

    private final JdbcObservationStore store;
    private final ConnectorAuthorization authorization;
    private final ObservationPublicationProperties properties;
    private final Clock clock;
    private final boolean enabled;
    private final Metrics.Timer attempts;
    private final Semaphore work = new Semaphore(0);
    private volatile boolean running;
    private ExecutorService threads;

    public ObservationPublisher(JdbcObservationStore store, ConnectorAuthorization authorization,
            ObservationPublicationProperties properties, Clock clock, boolean enabled, Metrics metrics) {
        this.store = store;
        this.authorization = authorization;
        this.properties = properties;
        this.clock = clock;
        this.enabled = enabled;
        this.attempts = metrics.timer("identivyr_publication_seconds", "Attempts to publish an observation run.",
                new double[] {0.1, 0.5, 1, 5, 15, 60, 300, 900}, Label.of("result", "published", "rejected", "superseded", "failed"));
    }

    /** A completion was received: an idle worker looks now instead of at its next poll. Never blocks. */
    public void wake() {
        work.release();
    }

    @Override
    public synchronized void start() {
        if (!enabled || running) {
            return;
        }
        running = true;
        AtomicInteger number = new AtomicInteger();
        threads = Executors.newFixedThreadPool(properties.workers(), task -> {
            Thread thread = new Thread(task, "observation-publisher-" + number.incrementAndGet());
            thread.setDaemon(true);
            return thread;
        });
        for (int i = 0; i < properties.workers(); i++) {
            threads.execute(this::loop);
        }
    }

    @Override
    public synchronized void stop() {
        if (!running) {
            return;
        }
        running = false;
        threads.shutdown();
        work.release(properties.workers());
        try {
            if (!threads.awaitTermination(STOP_WAIT.toMillis(), TimeUnit.MILLISECONDS)) {
                LOG.warn("A publication was still running at shutdown; it is rolled back and tried again");
                threads.shutdownNow();
            }
        } catch (InterruptedException e) {
            threads.shutdownNow();
            Thread.currentThread().interrupt();
        }
    }

    @Override
    public boolean isRunning() {
        return running;
    }

    private void loop() {
        while (running) {
            boolean worked;
            try {
                worked = publishNext();
            } catch (Throwable e) {
                // Not even an Error ends the worker: a run would stay received, with nobody to publish it.
                LOG.warn("Received runs cannot be taken: {}", reason(e));
                worked = false;
            }
            if (!worked) {
                try {
                    if (work.tryAcquire(properties.pollInterval().toMillis(), TimeUnit.MILLISECONDS)) {
                        work.drainPermits();
                    }
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                    return;
                }
            }
        }
    }

    /**
     * Closes a run without attempts left, or makes one attempt on a due run; {@code false} if there is
     * neither. An attempt that fails is not repeated here: it is due again after its pause, behind the others.
     */
    public boolean publishNext() {
        Optional<io.identivyr.observation.RunId> exhausted = store.rejectExhausted(clock.instant(), properties.maxAttempts());
        if (exhausted.isPresent()) {
            LOG.warn("Observation run {} rejected (PUBLICATION_FAILED): no publication attempt succeeded; nothing published",
                    exhausted.get());
            return true;
        }
        Optional<Attempt> next = store.beginAttempt(clock.instant(), properties.retryPause(), properties.maxAttempts());
        if (next.isEmpty()) {
            return false;
        }
        Attempt attempt = next.get();
        long start = System.nanoTime();
        try {
            Attempted result = store.publish(attempt, clock, authorization::authorizeCompletionClaims);
            Duration took = Duration.ofNanos(System.nanoTime() - start);
            attempts.record(took, switch (result) {
                case Attempted.Published p -> "published";
                case Attempted.Rejected r -> "rejected";
                case Attempted.Superseded s -> "superseded";
            });
            log(attempt, result, took);
        } catch (Exception | StackOverflowError | OutOfMemoryError e) {
            attempts.record(Duration.ofNanos(System.nanoTime() - start), "failed");
            LOG.warn("Observation run {} was not published by attempt {} of {} after {} ms: {}", attempt.run(), attempt.number(),
                    properties.maxAttempts(), Duration.ofNanos(System.nanoTime() - start).toMillis(), reason(e));
            try {
                store.postpone(attempt, clock.instant(), properties.retryPause());
            } catch (RuntimeException e2) {
                // What ended the attempt often ends this too. The time recorded at its beginning stays.
                LOG.warn("The pause of observation run {} counts from the beginning of attempt {}: {}", attempt.run(),
                        attempt.number(), reason(e2));
            }
        }
        return true;
    }

    private void log(Attempt attempt, Attempted result, Duration took) {
        switch (result) {
            case Attempted.Published p -> LOG.info("Observation run {} PUBLISHED by attempt {} in {} ms, {} ms after its receipt "
                    + "(outcome {}): objects new {}, changed {}, unchanged {}, not observed {}; relationships new {}, "
                    + "not observed {}; negative observations {} ({} of {} entries eligible); {} problem(s)", attempt.run(),
                    attempt.number(), took.toMillis(), Duration.between(attempt.receivedAt(), clock.instant()).toMillis(),
                    p.outcome(), p.publication().newObjects(), p.publication().changedObjects(),
                    p.publication().unchangedObjects(), p.publication().objectsNotObserved(),
                    p.publication().newRelationships(), p.publication().relationshipsNotObserved(),
                    p.publication().negativeObservations().code(), p.publication().eligibleEntries(), p.entries(), p.problems());
            case Attempted.Rejected r -> LOG.warn("Observation run {} rejected ({}) before its publication; nothing published",
                    attempt.run(), r.reason());
            case Attempted.Superseded s -> LOG.info("Attempt {} on observation run {} is obsolete; it changed nothing",
                    attempt.number(), attempt.run());
        }
    }

    /** What may be logged: an SQL state or the kind of the failure, never a message that could hold content. */
    private static String reason(Throwable e) {
        return e instanceof JdbcObservationStore.ObservationStoreUnavailableException ? e.getMessage()
                : e instanceof IngestRejection r ? r.code() : e.getClass().getSimpleName();
    }
}
