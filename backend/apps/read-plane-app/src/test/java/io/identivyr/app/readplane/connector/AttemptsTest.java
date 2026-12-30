package io.identivyr.app.readplane.connector;

import static org.assertj.core.api.Assertions.assertThat;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.List;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

@Timeout(30)
class AttemptsTest {

    private static final Instant NOW = Instant.parse("2026-12-24T06:00:00Z");
    private static final Clock CLOCK = Clock.fixed(NOW, ZoneOffset.UTC);
    private static final List<Duration> SHORT = List.of(Duration.ofMillis(20), Duration.ofMillis(60));

    @Test
    @DisplayName("Few attempts, each after its own wait; then none for the rest of the run, whatever is answered in between")
    void fewAndSpaced() {
        Attempts attempts = new Attempts(CLOCK, Instant.MAX, SHORT);
        assertThat(millis(attempts, true)).isGreaterThanOrEqualTo(20);
        assertThat(millis(attempts, true)).isGreaterThanOrEqualTo(60);
        assertThat(attempts.again()).isFalse();
        attempts.answered();
        assertThat(attempts.again()).as("the source was given up").isFalse();
        assertThat(Attempts.one().again()).isFalse();
    }

    @Test
    @DisplayName("An answer starts the count again")
    void anAnswerStartsAgain() {
        Attempts attempts = new Attempts(CLOCK, Instant.MAX, SHORT);
        for (int i = 0; i < 5; i++) {
            assertThat(attempts.again()).isTrue();
            attempts.answered();
        }
        // Also an answer to the last attempt that was left.
        for (int i = 0; i < 3; i++) {
            assertThat(attempts.again()).isTrue();
            assertThat(attempts.again()).isTrue();
            attempts.answered();
        }
    }

    @Test
    @DisplayName("No wait goes past the deadline of the run: it is not even begun")
    void theDeadlineIsKept() {
        List<Duration> hour = List.of(Duration.ofHours(1));
        assertThat(millis(new Attempts(CLOCK, NOW.plus(Duration.ofHours(1)), hour), false)).isLessThan(5_000);
        assertThat(millis(new Attempts(CLOCK, NOW.minusSeconds(1), SHORT), false)).isLessThan(5_000);
        assertThat(new Attempts(CLOCK, NOW.plusSeconds(1), SHORT).again()).isTrue();
    }

    @Test
    @DisplayName("An interruption ends the wait, and is not lost")
    void interrupted() {
        Thread.currentThread().interrupt();
        assertThat(new Attempts(CLOCK, Instant.MAX, List.of(Duration.ofHours(1))).again()).isFalse();
        assertThat(Thread.interrupted()).isTrue();
    }

    @Test
    @DisplayName("The waits of the product: three, growing, under a minute together")
    void theWaitsOfTheProduct() {
        assertThat(Attempts.WAITS).hasSize(3).isSorted().allMatch(Duration::isPositive);
        assertThat(Attempts.WAITS.stream().reduce(Duration.ZERO, Duration::plus)).isLessThan(Duration.ofMinutes(1));
    }

    private static long millis(Attempts attempts, boolean expected) {
        long start = System.nanoTime();
        assertThat(attempts.again()).isEqualTo(expected);
        return Duration.ofNanos(System.nanoTime() - start).toMillis();
    }
}
