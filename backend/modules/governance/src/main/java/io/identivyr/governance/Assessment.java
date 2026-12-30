package io.identivyr.governance;

import io.identivyr.access.EntityRef;
import io.identivyr.access.Reason;
import java.util.Collections;
import java.util.List;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.TreeSet;

/**
 * What one rule says about one object. Every object a rule looks at has one, so that nothing disappears without a
 * trace; only {@link Outcome#VIOLATION} becomes a finding about the object.
 *
 * @param evidence what shows that the object is as desired or, for {@link Outcome#ABSENT}, when it was last seen;
 *     empty for the other outcomes: a finding has its own
 *     and for {@link GovernanceRules#WITHDRAWN}, {@link GovernanceRules#PAIR_WITHDRAWN} and
 *     {@link GovernanceRules#ENTRUSTMENT_WITHDRAWN}, whose proof is the declarations themselves
 * @param coverage the readings the answer depends on; for {@link Outcome#ABSENT}, the one that no longer has the object
 */
public record Assessment(FindingKey key, Rule rule, EntityRef object, Optional<EntityRef> related, Outcome outcome,
        Set<Reason> reasons, List<Finding.Evidence> evidence, List<Facts.Coverage> coverage) {

    public enum Outcome {
        VIOLATION,
        /** Current evidence shows that the object is as desired. Never the answer to missing evidence. */
        COMPLIANT,
        /**
         * A complete, eligible and fresh reading of its own partition no longer contains the object. It does not say
         * that the object no longer exists: it may have moved to where nobody reads. With the reason
         * {@link GovernanceRules#WITHDRAWN} the object was an approval, and the declarations no longer contain it;
         * with {@link GovernanceRules#PAIR_WITHDRAWN} they no longer contain the pair of groups, with
         * {@link GovernanceRules#ENTRUSTMENT_WITHDRAWN} the group of a midPoint, and nothing is said of the person or account.
         */
        ABSENT,
        /** The rule is not about this object. It proves nothing: it never closes a finding. */
        NOT_APPLICABLE,
        /** The evidence does not allow an answer, and {@code reasons} say why. */
        NOT_EVALUABLE
    }

    public Assessment {
        Objects.requireNonNull(key, "key");
        Objects.requireNonNull(rule, "rule");
        Objects.requireNonNull(object, "object");
        Objects.requireNonNull(related, "related");
        Objects.requireNonNull(outcome, "outcome");
        // There is one for every account and group: a set of one has no order to keep, and takes a sixth of the memory.
        reasons = reasons.size() == 1 ? Set.copyOf(reasons) : Collections.unmodifiableSet(new TreeSet<>(reasons));
        evidence = List.copyOf(evidence);
        coverage = List.copyOf(coverage);
        if (outcome == Outcome.NOT_EVALUABLE && reasons.isEmpty()) {
            throw new IllegalArgumentException("an assessment that says nothing says why");
        }
        boolean withdrawn = outcome == Outcome.ABSENT && (reasons.equals(Set.of(Reason.of(GovernanceRules.WITHDRAWN)))
                || reasons.equals(Set.of(Reason.of(GovernanceRules.PAIR_WITHDRAWN)))
                || reasons.equals(Set.of(Reason.of(GovernanceRules.ENTRUSTMENT_WITHDRAWN))));
        if ((outcome == Outcome.COMPLIANT || outcome == Outcome.ABSENT) && !withdrawn && evidence.isEmpty() && coverage.isEmpty()) {
            throw new IllegalArgumentException("an assessment that can close a finding has its proof");
        }
    }
}
