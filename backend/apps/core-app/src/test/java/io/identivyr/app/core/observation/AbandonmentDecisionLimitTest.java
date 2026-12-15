package io.identivyr.app.core.observation;

import static io.identivyr.app.core.observation.JdbcObservationStore.interruptedByDecisionLimit;
import static org.assertj.core.api.Assertions.assertThat;

import io.identivyr.app.core.observation.JdbcObservationStore.DecisionBound;
import java.time.Duration;
import java.time.Instant;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/**
 * The classification of a database failure during an administrative abandonment (M1.4b review, R04,
 * a follow-up to the accepted M1.4a lifecycle): deterministic, without a database or a real clock.
 */
class AbandonmentDecisionLimitTest {

    static final Instant DEADLINE = Instant.parse("2026-12-14T10:00:02Z");
    static final long SET_AT = 1_000_000_000L;
    static final long MS = 1_000_000L;

    /** Limits set 2 s before the deadline; which of them is the decision's is given. */
    static DecisionBound bound(boolean lock, boolean statement) {
        return new DecisionBound(SET_AT, 2000, lock, statement);
    }

    @Test
    @DisplayName("F-1: the database's lock timer fires a few ms before the core's clock reaches the deadline: decision expired")
    void decisionsLockLimitFiringEarlyByTheCoreClockIsTheDecision() {
        Instant now = DEADLINE.minusMillis(3);
        assertThat(interruptedByDecisionLimit("55P03", bound(true, true), now, DEADLINE, SET_AT + 1997 * MS)).isTrue();
        assertThat(interruptedByDecisionLimit("57014", bound(true, true), now, DEADLINE, SET_AT + 1997 * MS)).isTrue();
    }

    @Test
    @DisplayName("Past the deadline by the core's clock, any lock or statement timeout is the decision (unchanged)")
    void pastTheDeadlineAnyTimeoutIsTheDecision() {
        assertThat(interruptedByDecisionLimit("55P03", bound(false, false), DEADLINE, DEADLINE, SET_AT + 10 * MS)).isTrue();
        assertThat(interruptedByDecisionLimit("57014", null, DEADLINE.plusSeconds(1), DEADLINE, SET_AT)).isTrue();
    }

    @Test
    @DisplayName("A timeout of the role's own, smaller limit before the deadline is a store failure, not an expired decision")
    void rolesOwnLimitIsNotTheDecision() {
        Instant now = DEADLINE.minusMillis(3);
        assertThat(interruptedByDecisionLimit("55P03", bound(false, true), now, DEADLINE, SET_AT + 1997 * MS)).isFalse();
        assertThat(interruptedByDecisionLimit("57014", bound(true, false), now, DEADLINE, SET_AT + 1997 * MS)).isFalse();
    }

    @Test
    @DisplayName("A cancellation well before the decision's limit (for example by an operator) is a store failure")
    void earlyCancellationIsNotTheDecision() {
        Instant now = DEADLINE.minusMillis(1500);
        assertThat(interruptedByDecisionLimit("57014", bound(true, true), now, DEADLINE, SET_AT + 500 * MS)).isFalse();
        // At the edge of the allowance: 250 ms early still counts, 251 ms early does not.
        long allowance = JdbcObservationStore.TIMER_SKEW_ALLOWANCE.toMillis();
        assertThat(interruptedByDecisionLimit("57014", bound(true, true), DEADLINE.minusMillis(allowance), DEADLINE,
                SET_AT + (2000 - allowance) * MS)).isTrue();
        assertThat(interruptedByDecisionLimit("57014", bound(true, true), DEADLINE.minusMillis(allowance + 1), DEADLINE,
                SET_AT + (2000 - allowance - 1) * MS)).isFalse();
    }

    @Test
    @DisplayName("Any other database failure is never an expired decision, even past the deadline")
    void otherFailuresAreNeverTheDecision() {
        for (String state : new String[] {"40001", "40P01", "08006", "53300", "23505", "", null}) {
            assertThat(interruptedByDecisionLimit(state, bound(true, true), DEADLINE.plusSeconds(5), DEADLINE,
                    SET_AT + Duration.ofSeconds(7).toNanos())).as(String.valueOf(state)).isFalse();
        }
    }

    @Test
    @DisplayName("Without recorded limits (the failure came before they were set), only the core's clock decides")
    void withoutLimitsOnlyTheClockDecides() {
        assertThat(interruptedByDecisionLimit("55P03", null, DEADLINE.minusMillis(1), DEADLINE, SET_AT)).isFalse();
        assertThat(interruptedByDecisionLimit("55P03", null, DEADLINE, DEADLINE, SET_AT)).isTrue();
    }
}
