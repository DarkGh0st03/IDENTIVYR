package io.identivyr.app.readplane.connector;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.List;

/**
 * The attempts of one discovery run at a source that refuses for the moment only: it has no free connection, is busy, or
 * is starting or stopping. They are few, each waits longer than the one before, and none begins after the run's deadline.
 *
 * <p>What is temporary is for the caller to say. A wrong credential, a denied permission or another system than the
 * expected one is never asked for again: the answer would be the same, and repeated logins can lock an account.
 *
 * <p>An answer that is not a refusal starts the count again. Once every attempt was refused the source is taken as
 * overloaded for the rest of the run: nothing more waits for it, so that many databases do not wait one after the other.
 */
public final class Attempts {

    /** The waits between the attempts: four attempts at most, over about 14 seconds. */
    public static final List<Duration> WAITS = List.of(Duration.ofSeconds(1), Duration.ofSeconds(4), Duration.ofSeconds(9));

    private final Clock clock;
    private final Instant deadline;
    private final List<Duration> waits;
    private int refused;
    private boolean givenUp;

    public Attempts(Clock clock, Instant deadline, List<Duration> waits) {
        this.clock = clock;
        this.deadline = deadline;
        this.waits = List.copyOf(waits);
    }

    /** One attempt only: every refusal is final. */
    public static Attempts one() {
        return new Attempts(Clock.systemUTC(), Instant.MAX, List.of());
    }

    /** After a temporary refusal: waits and returns true if the source may be asked again, or returns false at once. */
    public boolean again() {
        if (givenUp || refused >= waits.size()) {
            givenUp = true;
            return false;
        }
        Duration wait = waits.get(refused);
        if (!clock.instant().plus(wait).isBefore(deadline)) {
            return false;
        }
        refused++;
        try {
            Thread.sleep(wait);
            return true;
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return false;
        }
    }

    /** The source answered. */
    public void answered() {
        if (!givenUp) {
            refused = 0;
        }
    }
}
