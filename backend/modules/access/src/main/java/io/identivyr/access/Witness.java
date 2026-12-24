package io.identivyr.access;

import static io.identivyr.access.InvalidAccessResultException.require;

import io.identivyr.observation.projection.Projection.Applicability;
import java.util.ArrayList;
import java.util.EnumSet;
import java.util.List;
import java.util.Objects;
import java.util.Set;
import java.util.TreeSet;
import java.util.UUID;

/**
 * An ordered derivation of one query: it starts at the subject, every step starts where the previous one ended,
 * and it ends at the resource. The order is part of the evidence and of the content digest.
 *
 * <p>The type guarantees the shape, the usability of the premises, and that a derivation made for one query is
 * not evidence for another. It <b>cannot</b> guarantee that a step is true, that a rule of the target was applied
 * correctly, or that the steps allow the <i>action</i> of the query: every evaluator has to demonstrate that.
 */
public record Witness(AccessQuery query, List<Step> steps) {

    public enum StepKind {
        /** An observed grant, binding or ownership. */
        DECLARATION,
        /** An observed membership. */
        MEMBERSHIP,
        /** An observed ability to act as another principal. */
        IDENTITY_SWITCH,
        /** A named rule of the target, known to the evaluator and not observed. */
        RULE,
        /** Something taken as true because the evaluation context declares it. */
        ASSUMPTION
    }

    /**
     * One step. {@code name} is the relationship type, the rule or the assumption key. An observed step
     * carries the applicability the projection gave the fact, the codes of its findings and the run and
     * observation it rests on; a rule and an assumption carry none of them.
     */
    public record Step(StepKind kind, String name, EntityRef from, EntityRef to, Applicability applicability,
            Set<String> findings, UUID runId, UUID observationId) {

        private static final Set<StepKind> OBSERVED =
                EnumSet.of(StepKind.DECLARATION, StepKind.MEMBERSHIP, StepKind.IDENTITY_SWITCH);

        /** ADR-042 §12: no other state is evidence that a fact holds. An allow-list. */
        private static final Set<Applicability> PREMISE = EnumSet.of(Applicability.CONTEMPORARY, Applicability.UNCERTAIN);

        public Step {
            Objects.requireNonNull(kind, "kind");
            require(name != null && !name.isBlank(), "a step needs a name");
            Objects.requireNonNull(from, "from");
            Objects.requireNonNull(to, "to");
            findings = java.util.Collections.unmodifiableSortedSet(new TreeSet<>(findings));
            if (OBSERVED.contains(kind)) {
                require(applicability != null && PREMISE.contains(applicability), applicability + " is not usable as a premise");
                require(runId != null && observationId != null, "an observed step names its run and observation");
            } else {
                require(applicability == null && runId == null && observationId == null && findings.isEmpty(),
                        "a " + kind + " is not observed and carries no evidence");
            }
        }

        public static Step observed(StepKind kind, String name, EntityRef from, EntityRef to, Applicability applicability,
                Set<String> findings, UUID runId, UUID observationId) {
            return new Step(kind, name, from, to, applicability, findings, runId, observationId);
        }

        public static Step rule(String name, EntityRef from, EntityRef to) {
            return new Step(StepKind.RULE, name, from, to, null, Set.of(), null, null);
        }

        public static Step assumption(String key, EntityRef from, EntityRef to) {
            return new Step(StepKind.ASSUMPTION, key, from, to, null, Set.of(), null, null);
        }

        /** A rule never weakens a derivation; an assumption was not observed, so it does. */
        private boolean contemporary() {
            return kind == StepKind.RULE || applicability == Applicability.CONTEMPORARY;
        }

        private List<Object> parts() {
            List<Object> parts = new ArrayList<>(List.of(kind, name));
            parts.addAll(from.parts());
            parts.addAll(to.parts());
            parts.add(applicability);
            parts.add(runId);
            parts.add(observationId);
            parts.addAll(findings);
            return parts;
        }
    }

    public Witness {
        Objects.requireNonNull(query, "query");
        steps = List.copyOf(steps);
        require(!steps.isEmpty(), "a witness has at least one step");
        require(steps.stream().anyMatch(s -> s.kind() != StepKind.RULE), "a rule alone derives nothing");
        require(steps.getFirst().from().equals(query.subject().ref()), "a derivation starts at the subject of its query");
        require(steps.getLast().to().equals(query.resource().ref()), "a derivation ends at the resource of its query");
        for (int i = 1; i < steps.size(); i++) {
            require(steps.get(i).from().equals(steps.get(i - 1).to()), "step " + i + " does not start where the previous one ends");
        }
    }

    /** The sources of everything the derivation names. */
    Set<String> sources() {
        Set<String> out = new TreeSet<>();
        steps.forEach(s -> {
            out.add(s.from().source());
            out.add(s.to().source());
        });
        return out;
    }

    /** As weak as the weakest step. */
    AccessResult.Currency currency() {
        return steps.stream().allMatch(Step::contemporary) ? AccessResult.Currency.CONTEMPORARY : AccessResult.Currency.UNCERTAIN;
    }

    /** The findings of the steps that are not contemporary, and the assumptions used. */
    Set<Reason> qualifications() {
        Set<Reason> out = new TreeSet<>();
        for (Step s : steps) {
            if (s.kind() == StepKind.ASSUMPTION) {
                out.add(new Reason("assumption", s.name()));
            }
            s.findings().forEach(f -> out.add(new Reason(f, String.join("/", s.from().parts()) + ">" + String.join("/", s.to().parts()))));
        }
        return out;
    }

    Set<String> assumptions() {
        Set<String> out = new TreeSet<>();
        steps.stream().filter(s -> s.kind() == StepKind.ASSUMPTION).forEach(s -> out.add(s.name()));
        return out;
    }

    List<List<Object>> parts() {
        return steps.stream().map(Step::parts).toList();
    }
}
