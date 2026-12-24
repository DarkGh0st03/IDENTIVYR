package io.identivyr.app.core.remediation;

import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Objects;
import java.util.Optional;
import java.util.SortedSet;
import java.util.UUID;

/**
 * Whether an observed change of a RoleBinding came from the correction path of IDENTIVYR (FR-097). Two evaluations say what
 * changed; the operations of M4-C say what the path did. The path can do one thing only, delete a RoleBinding that it
 * names by UID, and that is what makes the answer possible.
 *
 * <p>Nothing here is a guess: what the two records do not prove is {@link Verdict#NOT_DETERMINABLE}, with the reason. Who
 * made a change outside the path is never known, because nobody observes it.
 */
final class ChangePath {

    /** Times of different clocks that are closer than this do not say what came first. */
    private static final Duration CLOCK_MARGIN = Duration.ofSeconds(10);

    enum Verdict {
        /** The executor deleted this very binding: the API server accepted its deletion, by UID, between the two evaluations. */
        THROUGH_REMEDIATION,
        /** The binding changed in the cluster, and no operation of the path did it. */
        OUTSIDE_REMEDIATION,
        /** The binding is the same as before: what changed is what was declared about it. */
        NO_CHANGE_OBSERVED,
        NOT_DETERMINABLE
    }

    /** @param operation the one that the reason is about, if there is one */
    record Answer(Verdict verdict, String reason, Optional<UUID> operation) {

        private static Answer of(Verdict verdict, String reason) {
            return new Answer(verdict, reason, Optional.empty());
        }
    }

    /** What a binding gave, and to whom, as an evaluation judged it. Absent: a complete reading did not have it. */
    record Seen(boolean absent, String role, SortedSet<String> subjects) {
    }

    /**
     * What was last known of a binding.
     *
     * @param silence whether evaluations followed that recorded nothing of it, because it was as approved then
     */
    record Before(Seen seen, boolean silence) {
    }

    /** @param comparable the same rules, declarations and configuration as now
     *  @param complete every binding of the cluster could be judged */
    record Previous(boolean comparable, boolean complete) {
    }

    /**
     * What the path did about one binding.
     *
     * @param proposedAt by the clock of the core
     * @param attempted whether an attempt was ever reported
     * @param appliedAt when the authority was told that the API server accepted the deletion; null if it was not
     * @param contradicted whether the binding was still there afterwards
     * @param conclusion null while it is open
     */
    record Operation(UUID id, Instant proposedAt, boolean attempted, Instant appliedAt, boolean contradicted, Remediation.Conclusion conclusion) {
        Operation {
            Objects.requireNonNull(id, "id");
            Objects.requireNonNull(proposedAt, "time of the proposal");
        }
    }

    private ChangePath() {
    }

    /**
     * A binding that is there, now with a divergence, with another one, or as approved again.
     *
     * @param before what an earlier evaluation saw of it, if one did
     * @param previous the evaluation just before; empty if there was none
     */
    static Answer present(Optional<Before> before, Seen now, Optional<Previous> previous) {
        if (before.isPresent()) {
            Seen seen = before.get().seen();
            if (!seen.equals(now)) {
                return Answer.of(Verdict.OUTSIDE_REMEDIATION, seen.absent() ? "created" : "role-or-subjects-changed");
            }
            if (!before.get().silence()) {
                return Answer.of(Verdict.NO_CHANGE_OBSERVED, "same-role-and-subjects");
            }
        }
        // No record of how it was. The evaluation before says that it was absent or as approved, if it could judge them all.
        if (previous.isEmpty()) {
            return Answer.of(Verdict.NOT_DETERMINABLE, "first-evaluation");
        }
        if (!previous.get().comparable()) {
            return Answer.of(Verdict.NOT_DETERMINABLE, "declarations-or-configuration-changed");
        }
        return previous.get().complete() ? Answer.of(Verdict.OUTSIDE_REMEDIATION, "created-or-changed")
                : Answer.of(Verdict.NOT_DETERMINABLE, "previous-evaluation-incomplete");
    }

    /**
     * A binding that a complete reading no longer has. Kubernetes gives a UID once, but a cluster restored from a backup
     * brings it back, so the same binding can be gone more than once: only a deletion between the two evaluations counts.
     *
     * @param all what the path ever did about its UID, oldest first
     * @param seenAt the start of the last discovery that is known to have seen it
     * @param evaluatedAt when it was found absent
     */
    static Answer absent(List<Operation> all, Instant seenAt, Instant evaluatedAt) {
        // An operation is proposed on what is there, so a later one is about the binding that came back.
        List<Operation> operations = all.stream().filter(o -> !o.proposedAt().isAfter(evaluatedAt)).toList();
        Answer unclear = null;
        for (Operation o : operations) {
            if (o.appliedAt() == null) {
                continue;
            }
            if (o.contradicted() || seenAt.isAfter(o.appliedAt().minus(CLOCK_MARGIN))) {
                unclear = new Answer(Verdict.NOT_DETERMINABLE, "seen-again-after-the-deletion", Optional.of(o.id()));
            } else if (o.appliedAt().plus(CLOCK_MARGIN).isAfter(evaluatedAt)) {
                unclear = new Answer(Verdict.NOT_DETERMINABLE, "deletion-reported-after-the-absence", Optional.of(o.id()));
            } else {
                return new Answer(Verdict.THROUGH_REMEDIATION, "deleted-by-the-executor", Optional.of(o.id()));
            }
        }
        if (unclear != null) {
            return unclear;
        }
        for (Operation o : operations) {
            if (o.attempted()) {
                // Also one that found the binding gone: it may have deleted it before, or somebody else did.
                return new Answer(Verdict.NOT_DETERMINABLE, "attempt-without-proof", Optional.of(o.id()));
            }
            if (o.conclusion() == null) {
                return new Answer(Verdict.NOT_DETERMINABLE, "operation-in-progress", Optional.of(o.id()));
            }
            if (o.conclusion() != Remediation.Conclusion.NOT_CHANGED) {
                return new Answer(Verdict.NOT_DETERMINABLE, "operation-not-followed", Optional.of(o.id()));
            }
        }
        return operations.isEmpty() ? Answer.of(Verdict.OUTSIDE_REMEDIATION, "deleted-without-an-operation")
                : new Answer(Verdict.OUTSIDE_REMEDIATION, "deleted-and-the-operation-was-never-attempted", Optional.of(operations.getLast().id()));
    }
}
