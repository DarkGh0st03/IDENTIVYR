package io.identivyr.app.core.remediation;

import io.identivyr.approval.RoleBindingDeletion;
import io.identivyr.remediation.RolePermissions;
import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

/**
 * One stored remediation with its whole history.
 *
 * @param rulesDigest of the role's rules as observed before the change; null if they were not known
 * @param closedAt null while it is open
 * @param events at least one, in order
 * @param review the cluster's answers; null until the verifier gives them
 */
public record Remediation(RoleBindingDeletion document, String digest, String findingCondition, String impact,
        RolePermissions permissions, String rulesDigest, UUID observationRun, Instant proposedAt, Instant closedAt, List<Event> events,
        AccessReview review) {

    public enum State { PROPOSED, SUBMITTED, VERIFYING, CLOSED }

    /** How a remediation ended. The last four are the outcomes of a verification. */
    public enum Conclusion {
        /** The authority did not take the proposal. */
        NOT_ACCEPTED,
        /** Not approved, not carried out, or refused by the executor: nobody says that anything was changed. */
        NOT_CHANGED,
        VERIFIED, NOT_SATISFIED, PARTIALLY_VERIFIED, UNKNOWN
    }

    /** The authority's own words about the operation and its latest attempt; every part after the first may be null. */
    public record Reported(String authorityState, Integer attempt, String outcome, Instant reportedAt) {
        static final Reported NOTHING = new Reported(null, null, null, null);
    }

    /**
     * @param detail a code, or null
     * @param evidence canonical JSON; only on the conclusion of a verification
     */
    public record Event(int number, State state, Conclusion conclusion, Reported reported, String detail, String evidence,
            Instant occurredAt, UUID ledgerEventId) {
    }

    /** One answer for each question, in the same order. {@code askedAt} and {@code finishedAt} are the verifier's claims. */
    public record AccessReview(List<Answered> answers, Instant askedAt, Instant finishedAt, Instant receivedAt, String deliveredBy) {
        public AccessReview {
            answers = List.copyOf(answers);
        }
    }

    /** {@code times}: how often the cluster was asked. A "yes" is asked again for a while: the change needs time to be effective. */
    public record Answered(RolePermissions.Answer answer, int times) {
        public Answered {
            java.util.Objects.requireNonNull(answer, "answer");
            if (times < 1 || times > 1000) {
                throw new IllegalArgumentException("a question is asked between 1 and 1000 times");
            }
        }
    }

    public Remediation {
        events = List.copyOf(events);
    }

    public UUID id() {
        return document.operationId();
    }

    public Event last() {
        return events.getLast();
    }

    public State state() {
        return last().state();
    }

    /** The outcome that the verification is about: when the executor's report was recorded. */
    public Optional<Instant> settledAt() {
        return events.stream().filter(e -> e.state() == State.VERIFYING).findFirst().map(e -> e.reported().reportedAt());
    }
}
