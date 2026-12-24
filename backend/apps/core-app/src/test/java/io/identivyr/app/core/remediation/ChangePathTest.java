package io.identivyr.app.core.remediation;

import static org.assertj.core.api.Assertions.assertThat;

import io.identivyr.app.core.remediation.ChangePath.Answer;
import io.identivyr.app.core.remediation.ChangePath.Before;
import io.identivyr.app.core.remediation.ChangePath.Operation;
import io.identivyr.app.core.remediation.ChangePath.Previous;
import io.identivyr.app.core.remediation.ChangePath.Seen;
import io.identivyr.app.core.remediation.Remediation.Conclusion;
import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.TreeSet;
import java.util.UUID;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.EnumSource;

class ChangePathTest {

    private static final Seen NOW = seen("view", "a", "b");
    private static final Instant SEEN = Instant.parse("2026-12-23T10:00:00Z");
    private static final Instant PROPOSED = SEEN.plusSeconds(600);
    private static final Instant APPLIED = SEEN.plusSeconds(1200);
    private static final Instant EVALUATED = SEEN.plusSeconds(1800);

    private static Seen seen(String role, String... subjects) {
        return new Seen(false, role, new TreeSet<>(List.of(subjects)));
    }

    private static Answer absent(List<Operation> operations) {
        return ChangePath.absent(operations, SEEN, EVALUATED);
    }

    private static String said(Answer a) {
        return a.verdict() + " " + a.reason();
    }

    private static Operation operation(int id, boolean attempted, boolean applied, Conclusion conclusion) {
        return new Operation(new UUID(0, id), PROPOSED, attempted, applied ? APPLIED : null, false, conclusion);
    }

    @Test
    @DisplayName("A binding that is there: only a difference between two readings is a change, and the path never makes one")
    void present() {
        assertThat(said(ChangePath.present(Optional.of(new Before(seen("view", "b", "a"), false)), NOW, Optional.empty()))).isEqualTo("NO_CHANGE_OBSERVED same-role-and-subjects");
        for (Seen other : List.of(seen("edit", "a", "b"), seen("view", "a"), seen("view", "a", "b", "c"))) {
            assertThat(said(ChangePath.present(Optional.of(new Before(other, true)), NOW, Optional.empty()))).isEqualTo("OUTSIDE_REMEDIATION role-or-subjects-changed");
        }
        assertThat(said(ChangePath.present(Optional.of(new Before(new Seen(true, null, new TreeSet<>()), true)), NOW, Optional.empty())))
                .isEqualTo("OUTSIDE_REMEDIATION created");
    }

    @Test
    @DisplayName("As it was when it was approved, but nothing says that it stayed so: only the evaluation just before can")
    void afterASilence() {
        Optional<Before> before = Optional.of(new Before(NOW, true));
        assertThat(said(ChangePath.present(before, NOW, Optional.of(new Previous(true, true))))).isEqualTo("OUTSIDE_REMEDIATION created-or-changed");
        assertThat(said(ChangePath.present(before, NOW, Optional.of(new Previous(false, true)))))
                .isEqualTo("NOT_DETERMINABLE declarations-or-configuration-changed");
    }

    @Test
    @DisplayName("Never a finding before: only a complete and comparable evaluation says that it was not so")
    void never() {
        assertThat(said(ChangePath.present(Optional.empty(), NOW, Optional.empty()))).isEqualTo("NOT_DETERMINABLE first-evaluation");
        assertThat(said(ChangePath.present(Optional.empty(), NOW, Optional.of(new Previous(false, true)))))
                .isEqualTo("NOT_DETERMINABLE declarations-or-configuration-changed");
        assertThat(said(ChangePath.present(Optional.empty(), NOW, Optional.of(new Previous(true, false)))))
                .isEqualTo("NOT_DETERMINABLE previous-evaluation-incomplete");
        assertThat(said(ChangePath.present(Optional.empty(), NOW, Optional.of(new Previous(true, true)))))
                .isEqualTo("OUTSIDE_REMEDIATION created-or-changed");
    }

    @Test
    void deletedWithoutAnOperation() {
        assertThat(absent(List.of())).isEqualTo(new Answer(ChangePath.Verdict.OUTSIDE_REMEDIATION, "deleted-without-an-operation", Optional.empty()));
    }

    @Test
    @DisplayName("One accepted deletion proves the path, whatever other operations there were")
    void applied() {
        Operation done = operation(2, true, true, Conclusion.NOT_SATISFIED);
        for (Operation other : List.of(operation(1, false, false, Conclusion.NOT_CHANGED), operation(1, true, false, null), operation(1, false, false, null))) {
            for (List<Operation> order : List.of(List.of(done, other), List.of(other, done))) {
                assertThat(absent(order)).isEqualTo(new Answer(ChangePath.Verdict.THROUGH_REMEDIATION, "deleted-by-the-executor", Optional.of(done.id())));
            }
        }
        assertThat(said(absent(List.of(new Operation(new UUID(0, 1), PROPOSED, true, APPLIED, true, Conclusion.NOT_SATISFIED)))))
                .isEqualTo("NOT_DETERMINABLE seen-again-after-the-deletion");
    }

    @ParameterizedTest
    @CsvSource({"600, 1200, 0, THROUGH_REMEDIATION deleted-by-the-executor", // between the two evaluations
            "600, 1200, 1190, THROUGH_REMEDIATION deleted-by-the-executor", "600, 1200, 1191, NOT_DETERMINABLE seen-again-after-the-deletion",
            "-900, -600, 0, NOT_DETERMINABLE seen-again-after-the-deletion",
            "1800, 1790, 0, THROUGH_REMEDIATION deleted-by-the-executor", "600, 1791, 0, NOT_DETERMINABLE deletion-reported-after-the-absence",
            "1801, 2400, 0, OUTSIDE_REMEDIATION deleted-without-an-operation"})
    @DisplayName("The same UID can come back with a restored cluster: a deletion explains an absence only if it falls before it and after the last sight")
    void times(long proposed, long applied, long seen, String expected) {
        Operation o = new Operation(new UUID(0, 1), SEEN.plusSeconds(proposed), true, SEEN.plusSeconds(applied), false, Conclusion.VERIFIED);
        assertThat(said(ChangePath.absent(List.of(o), SEEN.plusSeconds(seen), EVALUATED))).isEqualTo(expected);
    }

    @Test
    @DisplayName("Of two accepted deletions, the one that falls between the evaluations is named")
    void twoDeletions() {
        Operation old = new Operation(new UUID(0, 1), SEEN.minusSeconds(900), true, SEEN.minusSeconds(600), false, Conclusion.VERIFIED);
        Operation done = operation(2, true, true, null);
        assertThat(absent(List.of(old, done))).isEqualTo(new Answer(ChangePath.Verdict.THROUGH_REMEDIATION, "deleted-by-the-executor", Optional.of(done.id())));
    }

    @ParameterizedTest
    @CsvSource({"true, , attempt-without-proof", "true, NOT_CHANGED, attempt-without-proof", "true, VERIFIED, attempt-without-proof",
            "false, , operation-in-progress", "false, NOT_ACCEPTED, operation-not-followed", "false, UNKNOWN, operation-not-followed"})
    @DisplayName("Any operation that may have done it leaves it open, also beside one that did not")
    void doubt(boolean attempted, Conclusion conclusion, String reason) {
        Operation doubtful = operation(2, attempted, false, conclusion);
        Operation harmless = operation(1, false, false, Conclusion.NOT_CHANGED);
        for (List<Operation> all : List.of(List.of(doubtful), List.of(harmless, doubtful), List.of(doubtful, harmless))) {
            assertThat(absent(all)).isEqualTo(new Answer(ChangePath.Verdict.NOT_DETERMINABLE, reason, Optional.of(doubtful.id())));
        }
    }

    @ParameterizedTest
    @EnumSource(Conclusion.class)
    void onlyAnOperationThatEndedWithoutAnAttemptIsNoDoubt(Conclusion conclusion) {
        assertThat(absent(List.of(operation(1, false, false, conclusion))).verdict() == ChangePath.Verdict.OUTSIDE_REMEDIATION)
                .isEqualTo(conclusion == Conclusion.NOT_CHANGED);
    }
}
