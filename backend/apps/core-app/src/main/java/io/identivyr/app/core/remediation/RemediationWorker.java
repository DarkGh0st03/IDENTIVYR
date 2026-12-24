package io.identivyr.app.core.remediation;

import java.time.Duration;
import java.util.concurrent.Semaphore;
import java.util.concurrent.TimeUnit;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.context.SmartLifecycle;

/** One thread that takes every open remediation forward, at each poll or as soon as there is a new one. */
public final class RemediationWorker implements SmartLifecycle {

    private static final Logger LOG = LoggerFactory.getLogger(RemediationWorker.class);

    private final RemediationService service;
    private final Duration poll;
    private final Semaphore work = new Semaphore(0);
    private volatile boolean running;
    private Thread thread;

    RemediationWorker(RemediationService service, Duration poll) {
        this.service = service;
        this.poll = poll;
    }

    /** Looks now instead of at the next poll. Never blocks. */
    public void wake() {
        work.release();
    }

    @Override
    public synchronized void start() {
        if (!running) {
            running = true;
            thread = Thread.ofPlatform().daemon().name("remediation").start(this::loop);
        }
    }

    @Override
    public synchronized void stop() {
        running = false;
        if (thread != null) {
            // A step cut off is rolled back; a request cut off is sent again.
            thread.interrupt();
            try {
                thread.join(TimeUnit.SECONDS.toMillis(20));
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
            thread = null;
        }
    }

    @Override
    public boolean isRunning() {
        return running;
    }

    private void loop() {
        while (running) {
            boolean moved = false;
            try {
                moved = service.advance();
            } catch (RuntimeException e) {
                LOG.warn("Open remediations cannot be followed now: {}", e.getClass().getSimpleName());
            }
            try {
                // After a step the next one may be due already.
                if (!moved && work.tryAcquire(poll.toMillis(), TimeUnit.MILLISECONDS)) {
                    work.drainPermits();
                }
            } catch (InterruptedException e) {
                return;
            }
        }
    }
}
