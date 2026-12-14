package io.identivyr.observation;

import java.util.HashSet;
import java.util.List;
import java.util.Set;

/**
 * One delivery unit of a run: up to {@value #MAX_ITEMS} observations, numbered from 0 without gaps.
 * A batch is delivered idempotently: re-delivering the same sequence with the same content is a
 * no-op, with different content a conflict. Within a batch an object or relationship appears at
 * most once.
 */
public record ObservationBatch(RunId run, int sequence, List<ObjectObservation> objects,
        List<RelationshipObservation> relationships) {

    public static final int MAX_ITEMS = 1000;
    public static final int MAX_SEQUENCE = 99_999;

    public ObservationBatch {
        Checks.present(run, "run id");
        Checks.present(objects, "objects");
        Checks.present(relationships, "relationships");
        if (sequence < 0 || sequence > MAX_SEQUENCE) {
            throw new InvalidObservationException("batch sequence must be between 0 and " + MAX_SEQUENCE);
        }
        objects = List.copyOf(objects);
        relationships = List.copyOf(relationships);
        int items = objects.size() + relationships.size();
        if (items == 0 || items > MAX_ITEMS) {
            throw new InvalidObservationException("a batch holds between 1 and " + MAX_ITEMS + " observations");
        }
        Set<ObservationId> ids = new HashSet<>();
        Set<SourceObjectRef> seenObjects = new HashSet<>();
        for (ObjectObservation o : objects) {
            if (!ids.add(o.id())) {
                throw new InvalidObservationException("observation ids must be unique within a batch");
            }
            if (!seenObjects.add(o.object())) {
                throw new InvalidObservationException("an object appears more than once in a batch");
            }
        }
        Set<String> seenRelationships = new HashSet<>();
        for (RelationshipObservation r : relationships) {
            if (!ids.add(r.id())) {
                throw new InvalidObservationException("observation ids must be unique within a batch");
            }
            if (!seenRelationships.add(r.key())) {
                throw new InvalidObservationException("a relationship appears more than once in a batch");
            }
        }
    }

    public int size() {
        return objects.size() + relationships.size();
    }
}
