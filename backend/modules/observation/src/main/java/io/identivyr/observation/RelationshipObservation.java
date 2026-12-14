package io.identivyr.observation;

import java.time.Instant;
import java.util.Collections;
import java.util.EnumSet;
import java.util.Set;

/**
 * One directed relationship as a source asserted it, seen once, in one run: for example an employee
 * reporting to a manager. Both ends belong to the same source system; links between source systems
 * are derived, never observed. The partition is the one of the run's boundary whose coverage the
 * relationship counts towards (for Kubernetes, the partition of the object that asserts it).
 */
public record RelationshipObservation(ObservationId id, RelationshipType type, SourceObjectRef from, SourceObjectRef to,
        SourceLocator locator, Instant observedAt, Set<Uncertainty> uncertainties, Partition partition) {

    /** An observation of a whole-source partition (the HR case). */
    public RelationshipObservation(ObservationId id, RelationshipType type, SourceObjectRef from, SourceObjectRef to,
            SourceLocator locator, Instant observedAt, Set<Uncertainty> uncertainties) {
        this(id, type, from, to, locator, observedAt, uncertainties, Partition.SOURCE);
    }

    public RelationshipObservation {
        Checks.present(partition, "partition");
        Checks.present(id, "observation id");
        Checks.present(type, "relationship type");
        Checks.present(from, "relationship source object");
        Checks.present(to, "relationship target object");
        Checks.present(locator, "source locator");
        Checks.present(observedAt, "observed at");
        Checks.present(uncertainties, "uncertainties");
        if (!from.source().equals(to.source())) {
            throw new InvalidObservationException("an observed relationship must stay within one source system");
        }
        if (from.equals(to)) {
            throw new InvalidObservationException("an observed relationship must link two different objects");
        }
        uncertainties = uncertainties.isEmpty() ? Set.of() : Collections.unmodifiableSet(EnumSet.copyOf(uncertainties));
    }

    /** The relationship's identity: type and both ends. */
    public String key() {
        return type + " " + from + " -> " + to;
    }
}
