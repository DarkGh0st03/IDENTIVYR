package io.identivyr.governance;

import io.identivyr.access.AccessResult;
import io.identivyr.access.EntityRef;
import io.identivyr.access.Reason;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.SortedMap;
import java.util.TreeMap;
import java.util.TreeSet;

/**
 * A divergence between the desired and the observed state, or a control that cannot see, with everything needed to
 * check it (ADR-051 §5). It authorizes nothing: whoever acts on it verifies the target again (ADR-043).
 *
 * @param object what it is about; {@code detail} says what is wrong with it
 * @param condition a digest of what is wrong, without runs or times: it changes when the divergence changes
 * @param evidence the observations it rests on, each with its run, age and partition
 * @param coverage the coverage entries the rule depends on for this source, as they were
 * @param qualifications reservations that travel with the finding
 * @param acceptance the exception that covers it now, if any: an accepted finding is still a finding
 */
public record Finding(FindingKey key, Rule rule, Severity severity, EntityRef object, Detail detail, String condition,
        List<Evidence> evidence, List<Facts.Coverage> coverage, Set<Reason> qualifications,
        Optional<Declarations.Acceptance> acceptance) {

    /** What is wrong: the observed side and the desired side, never merged. */
    public sealed interface Detail {
    }

    /** G01. */
    public record LeaverAccount(EntityRef person) implements Detail {
    }

    public enum OwnerProblem { NOT_DECLARED, OWNER_TERMINATED }

    /** G02. {@code declaredOwner} is empty when none is declared. */
    public record NoValidOwner(OwnerProblem problem, Optional<EntityRef> declaredOwner) implements Detail {
    }

    public enum BindingProblem {
        /** No approval has this source, namespace and name. */
        NOT_APPROVED,
        /** The binding grants another role than the approved one. */
        ROLE_DIFFERS,
        /** Same role, and at least one subject that is not approved. */
        SUBJECT_ADDED,
        /** Same role, and only fewer subjects than approved. */
        SUBJECT_MISSING
    }

    /** G03. {@code observed} has every subject of the binding: it is what a correction (M4) would be about. */
    public record BindingDivergence(BindingProblem problem, Facts.Binding observed,
            Optional<Declarations.ApprovedBinding> approved) implements Detail {
    }

    /** G04. The object is the member. {@code answer} is the evaluator's, with its derivation. */
    public record MemberNotAdmitted(EntityRef group, AccessResult answer) implements Detail {
    }

    /**
     * G05. The object is the control on the source, see {@link GovernanceRules#control}.
     *
     * @param coverageProblems what is wrong with the coverage the control depends on, or with the evaluator it needs
     * @param objects how many objects could not be evaluated, by reason code; an object counts once per reason
     */
    public record ControlNotEvaluable(Rule control, Set<Reason> coverageProblems, SortedMap<String, Integer> objects)
            implements Detail {
        public ControlNotEvaluable {
            coverageProblems = Collections.unmodifiableSet(new TreeSet<>(coverageProblems));
            objects = Collections.unmodifiableSortedMap(new TreeMap<>(objects));
        }
    }

    /**
     * One observation of the evidence, with the values the rule used and no others.
     *
     * @param role what it is in the argument, for example {@code account} or {@code person}
     */
    public record Evidence(String role, EntityRef object, Observed observed, SortedMap<String, String> values) {
        public Evidence {
            values = Collections.unmodifiableSortedMap(new TreeMap<>(values));
        }

        static Evidence of(String role, EntityRef object, Observed observed, Map<String, String> values) {
            return new Evidence(role, object, observed, new TreeMap<>(values));
        }
    }

    public Finding {
        Objects.requireNonNull(key, "key");
        Objects.requireNonNull(severity, "severity");
        Objects.requireNonNull(detail, "detail");
        Objects.requireNonNull(condition, "condition");
        evidence = List.copyOf(evidence);
        coverage = List.copyOf(coverage);
        qualifications = Collections.unmodifiableSet(new TreeSet<>(qualifications));
        Objects.requireNonNull(acceptance, "acceptance");
        if (rule != Rule.G05 && evidence.isEmpty()) {
            throw new IllegalArgumentException("a finding about an object needs evidence");
        }
    }
}
