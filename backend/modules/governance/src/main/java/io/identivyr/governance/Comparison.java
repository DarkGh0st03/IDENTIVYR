package io.identivyr.governance;

import io.identivyr.governance.Assessment.Outcome;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.TreeMap;

/**
 * What became of the findings an earlier evaluation left open (ADR-051 §7). A finding closes only on positive
 * evidence: its object is now as desired, or a complete and fresh reading no longer contains it. A finding that
 * is merely not reported again stays open.
 */
public final class Comparison {

    private Comparison() {
    }

    /** A finding left open by an earlier evaluation, as it has to be stored. */
    public record Open(FindingKey key, String condition) {
        public Open {
            Objects.requireNonNull(key, "key");
            Objects.requireNonNull(condition, "condition");
        }

        public static Open of(Finding f) {
            return new Open(f.key(), f.condition());
        }
    }

    public enum Change {
        NEW,
        UNCHANGED,
        /** Still a divergence, and another one: an acceptance of the old one does not cover it. */
        CHANGED,
        /** Closed: the object is as desired. */
        CLOSED_COMPLIANT,
        /**
         * Closed: a complete and fresh reading of where the object was no longer contains it. It left the perimeter
         * that is read; it may still exist outside it.
         */
        CLOSED_ABSENT,
        /** Still open: this evaluation cannot tell. */
        NOT_VERIFIABLE
    }

    public record Transition(FindingKey key, Change change) {
    }

    /**
     * One transition for every finding that was open or is now, ordered by key.
     *
     * @throws IllegalArgumentException if the earlier evaluation is not earlier, or repeats a finding
     */
    public static List<Transition> compare(Instant previousEvaluation, List<Open> open, Evaluation now) {
        if (previousEvaluation.isAfter(now.evaluatedAt())) {
            throw new IllegalArgumentException("the previous evaluation is later than this one");
        }
        Map<FindingKey, String> before = new TreeMap<>();
        for (Open o : open) {
            if (before.put(o.key(), o.condition()) != null) {
                throw new IllegalArgumentException("a finding is open twice");
            }
        }
        Map<FindingKey, Outcome> outcomes = new HashMap<>();
        now.assessments().forEach(a -> outcomes.put(a.key(), a.outcome()));
        List<Transition> out = new ArrayList<>();
        Map<FindingKey, String> current = new HashMap<>();
        for (Finding f : now.findings()) {
            current.put(f.key(), f.condition());
            if (!before.containsKey(f.key())) {
                out.add(new Transition(f.key(), Change.NEW));
            }
        }
        before.forEach((key, condition) -> {
            Outcome outcome = outcomes.getOrDefault(key, Outcome.NOT_EVALUABLE);
            out.add(new Transition(key, switch (outcome) {
                case VIOLATION -> condition.equals(current.get(key)) ? Change.UNCHANGED : Change.CHANGED;
                case COMPLIANT -> Change.CLOSED_COMPLIANT;
                case ABSENT -> Change.CLOSED_ABSENT;
                case NOT_APPLICABLE, NOT_EVALUABLE -> Change.NOT_VERIFIABLE;
            }));
        });
        out.sort(Comparator.comparing(Transition::key));
        return List.copyOf(out);
    }
}
