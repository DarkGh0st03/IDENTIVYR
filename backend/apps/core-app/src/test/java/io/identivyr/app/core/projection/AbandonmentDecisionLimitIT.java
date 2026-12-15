package io.identivyr.app.core.projection;

import static io.identivyr.app.core.projection.ProjectionLab.grant;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.identivyr.app.core.observation.JdbcObservationStore.AbandonmentRefused;
import io.identivyr.app.core.observation.JdbcObservationStore.ObservationStoreUnavailableException;
import io.identivyr.app.core.persistence.PlatformTestDatabase;
import io.identivyr.app.core.projection.ProjectionLab.Run;
import java.sql.Connection;
import java.sql.Statement;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/**
 * The classification of an interrupted administrative abandonment against the real database (M1.4b
 * review, R04, a follow-up to the accepted M1.4a lifecycle). Uses the projection laboratory only to open
 * a run through the store. The core's clock is made to run slower than the database's timers
 * deterministically, which reproduces F-1: the database's timer enforces the decision's lifetime while
 * the core's clock still reads a moment before the deadline.
 */
class AbandonmentDecisionLimitIT {

    static final PlatformTestDatabase DB = PlatformTestDatabase.shared();
    static final String EMP = "hr.employee";

    private static Run openRun(ProjectionLab lab, String source) {
        Run run = lab.run(source).object("source", EMP, "e1");
        run.open();
        return run;
    }

    private static String status(Run run) {
        return DB.superuser("SELECT status FROM identivyr.observation_run WHERE run_id = '" + run.id.value() + "'").trim();
    }

    @Test
    @DisplayName("F-1 reproduced: a lock wait cut by the decision's limit while the core's clock lags is an expired decision")
    void lockWaitCutByTheDecisionsLimitWithALaggingClock() throws Exception {
        String s = ProjectionLab.key("abandon-lag");
        ProjectionLab lab = new ProjectionLab(DB).configure(s, "hr-1", "hr-csv", null, grant("source", List.of(EMP), List.of()));
        Run run = openRun(lab, s);
        // The core's clock at 3/4 speed: when the database's 1.5 s lock limit fires, it reads about 375 ms before
        // the deadline (before R04: a generic store failure, 503 without the refusal record).
        Clock lagging = new SlowClock(Clock.systemUTC().instant(), 0.75);
        Instant deadline = lagging.instant().plusMillis(1500);
        AtomicInteger recorded = new AtomicInteger();
        try (Connection holder = DB.app(); Statement hold = holder.createStatement()) {
            holder.setAutoCommit(false);
            hold.execute("SELECT 1 FROM identivyr.observation_run WHERE run_id = '" + run.id.value() + "' FOR UPDATE");
            long started = System.nanoTime();
            assertThatThrownBy(() -> lab.store.abandon(run.id, "admin-it", lagging.instant(), deadline, lagging,
                    (c, open, at) -> {
                        recorded.incrementAndGet();
                        return UUID.randomUUID();
                    }))
                    .isInstanceOfSatisfying(AbandonmentRefused.class, refused -> {
                        assertThat(refused.status()).isEqualTo(503);
                        assertThat(refused.code()).isEqualTo("authorization-decision-expired");
                    });
            long waited = Duration.ofNanos(System.nanoTime() - started).toMillis();
            holder.rollback();
            // Bounded by the decision (1.5 s), not by the role's lock_timeout (5 s).
            assertThat(waited).isBetween(1200L, 4500L);
        }
        assertThat(recorded.get()).isZero();
        assertThat(status(run)).isEqualTo("OPEN");
    }

    @Test
    @DisplayName("A lock wait cut by the role's own lock_timeout, well within the decision, stays a store failure")
    void rolesOwnLockTimeoutIsAStoreFailure() throws Exception {
        String s = ProjectionLab.key("abandon-role");
        ProjectionLab lab = new ProjectionLab(DB).configure(s, "hr-1", "hr-csv", null, grant("source", List.of(EMP), List.of()));
        Run run = openRun(lab, s);
        Clock clock = Clock.systemUTC();
        Instant deadline = clock.instant().plusSeconds(60); // the role's 5 s lock_timeout is the smaller limit
        try (Connection holder = DB.app(); Statement hold = holder.createStatement()) {
            holder.setAutoCommit(false);
            hold.execute("SELECT 1 FROM identivyr.observation_run WHERE run_id = '" + run.id.value() + "' FOR UPDATE");
            assertThatThrownBy(() -> lab.store.abandon(run.id, "admin-it", clock.instant(), deadline, clock,
                    (c, open, at) -> UUID.randomUUID()))
                    .isInstanceOf(ObservationStoreUnavailableException.class);
            holder.rollback();
        }
        assertThat(status(run)).isEqualTo("OPEN");
    }

    /** A clock that runs at {@code rate} of real time from {@code base}: the core's clock lagging the database's timers. */
    static final class SlowClock extends Clock {

        private final Instant base;
        private final long baseNanos = System.nanoTime();
        private final double rate;

        SlowClock(Instant base, double rate) {
            this.base = base;
            this.rate = rate;
        }

        @Override
        public java.time.ZoneId getZone() {
            return java.time.ZoneOffset.UTC;
        }

        @Override
        public Clock withZone(java.time.ZoneId zone) {
            throw new UnsupportedOperationException();
        }

        @Override
        public Instant instant() {
            return base.plusNanos((long) ((System.nanoTime() - baseNanos) * rate));
        }
    }
}
