package io.identivyr.app.core.access;

import java.time.Duration;
import java.util.ArrayDeque;
import java.util.Deque;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.locks.Condition;
import java.util.concurrent.locks.ReentrantLock;

/**
 * One place, and a short line in front of it, in order of arrival (ADR-056 §10).
 *
 * <p>Whoever leaves the place hands it to the first in the line. It is never free while somebody waits, so nobody who comes
 * later can take it in between. Line and wait are limited, and an account has one place in the line: while one of its
 * questions runs, one more can wait. Who waits holds the thread of its request and nothing else.
 *
 * <p>A request whose caller is gone leaves the line, within {@link #CHECK} or when its turn comes. The turn is then the
 * next one's.
 */
final class EvaluationTurns {

    /** How often a waiting request looks whether its caller is still there. */
    static final Duration CHECK = Duration.ofMillis(250);

    private static final class Waiting {
        private final String account;
        private final Condition changed;
        private boolean turn;

        Waiting(String account, Condition changed) {
            this.account = account;
            this.changed = changed;
        }
    }

    private final ReentrantLock lock = new ReentrantLock();
    private final Deque<Waiting> line = new ArrayDeque<>();
    private final int maxWaiting;
    private final long maxWaitNanos;
    private boolean taken;
    private boolean closed;

    EvaluationTurns(int maxWaiting, Duration maxWait) {
        this.maxWaiting = maxWaiting;
        this.maxWaitNanos = maxWait.toNanos();
    }

    /** Takes the place if it is free, and never waits. */
    boolean tryEnter() {
        lock.lock();
        try {
            if (taken) {
                return false;
            }
            taken = true;
            return true;
        } finally {
            lock.unlock();
        }
    }

    /** Takes the place, now or when the turn comes; {@code false} if it does not come. Whoever gets {@code true} must {@link #leave()}. */
    boolean enter(Asker asker) {
        Waiting waiting;
        lock.lock();
        try {
            if (!taken) {
                taken = true;
                return true;
            }
            if (line.size() >= maxWaiting || line.stream().anyMatch(w -> w.account.equals(asker.account()))) {
                return false;
            }
            waiting = new Waiting(asker.account(), lock.newCondition());
            line.addLast(waiting);
        } finally {
            lock.unlock();
        }
        boolean entered = false;
        try {
            entered = await(waiting, asker);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        } finally {
            if (!entered) {
                giveUp(waiting);
            }
        }
        return entered;
    }

    private boolean await(Waiting waiting, Asker asker) throws InterruptedException {
        long end = System.nanoTime() + maxWaitNanos;
        while (true) {
            boolean present = asker.present().getAsBoolean(); // it reads from the connection, so not under the lock
            lock.lockInterruptibly();
            try {
                long left = end - System.nanoTime();
                if (!present || closed) {
                    return false;
                }
                if (waiting.turn) {
                    return true;
                }
                if (left <= 0) {
                    return false;
                }
                waiting.changed.awaitNanos(Math.min(left, CHECK.toNanos()));
            } finally {
                lock.unlock();
            }
        }
    }

    private void giveUp(Waiting waiting) {
        lock.lock();
        try {
            if (!line.remove(waiting)) {
                next(); // its turn had come
            }
        } finally {
            lock.unlock();
        }
    }

    void leave() {
        lock.lock();
        try {
            next();
        } finally {
            lock.unlock();
        }
    }

    private void next() {
        Waiting first = line.pollFirst();
        if (first == null) {
            taken = false;
        } else {
            first.turn = true;
            first.changed.signal();
        }
    }

    /** Nobody waits any more, now or later: the core is stopping. What runs goes on. */
    void close() {
        lock.lock();
        try {
            closed = true;
            line.forEach(w -> w.changed.signal());
        } finally {
            lock.unlock();
        }
    }

    /** How many wait. */
    int waiting() {
        lock.lock();
        try {
            return line.size();
        } finally {
            lock.unlock();
        }
    }
}
