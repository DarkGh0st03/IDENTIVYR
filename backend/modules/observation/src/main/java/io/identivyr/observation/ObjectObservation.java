package io.identivyr.observation;

import java.time.Instant;
import java.util.Collections;
import java.util.EnumSet;
import java.util.Set;

/**
 * One source object as seen once, in one run: what the source asserted, where, and when. An
 * observation is evidence about a source record. It is neither a derived identity (correlation
 * across sources happens later and is stored apart) nor desired state.
 *
 * @param id unique per observation; a re-delivered batch carries the same ids
 * @param object the object's stable identity in its source
 * @param facts the asserted attribute values
 * @param locator where in the source the record was read
 * @param observedAt when the connector read the record
 * @param uncertainties reasons this observation is less certain than the source record; often empty
 * @param partition the partition of the run's boundary the object was observed in
 */
public record ObjectObservation(ObservationId id, SourceObjectRef object, Facts facts, SourceLocator locator,
        Instant observedAt, Set<Uncertainty> uncertainties, Partition partition) {

    /** An observation of a whole-source partition (the HR case). */
    public ObjectObservation(ObservationId id, SourceObjectRef object, Facts facts, SourceLocator locator,
            Instant observedAt, Set<Uncertainty> uncertainties) {
        this(id, object, facts, locator, observedAt, uncertainties, Partition.SOURCE);
    }

    public ObjectObservation {
        Checks.present(partition, "partition");
        Checks.present(id, "observation id");
        Checks.present(object, "object");
        Checks.present(facts, "facts");
        Checks.present(locator, "source locator");
        Checks.present(observedAt, "observed at");
        Checks.present(uncertainties, "uncertainties");
        uncertainties = uncertainties.isEmpty() ? Set.of() : Collections.unmodifiableSet(EnumSet.copyOf(uncertainties));
    }
}
