package io.identivyr.connector.spi;

import io.identivyr.observation.CoverageBoundary;
import io.identivyr.observation.ObjectObservation;
import io.identivyr.observation.ObjectType;
import io.identivyr.observation.ObservationBatch;
import io.identivyr.observation.ObservedType;
import io.identivyr.observation.Partition;
import io.identivyr.observation.RelationshipObservation;
import io.identivyr.observation.RunId;
import io.identivyr.observation.SourceSystemKey;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Cuts a connector's observations into numbered batches of at most {@code batchSize} and hands
 * each full batch to a {@link Delivery}. It also enforces, at run time, the part of the connector
 * contract that concerns emissions: only the configured source system, only partitions and types of
 * the boundary, and only declared attributes. A violation is a connector defect and stops the run.
 */
public final class BatchingSink implements ObservationSink {

    private final RunId run;
    private final SourceSystemKey source;
    private final CoverageBoundary boundary;
    private final Map<ObjectType, Set<String>> attributes;
    private final int batchSize;
    private final Delivery delivery;
    private final Map<CoverageBoundary.Entry, Long> counts = new HashMap<>();
    private List<ObjectObservation> objects = new ArrayList<>();
    private List<RelationshipObservation> relationships = new ArrayList<>();
    private int nextSequence;
    private long objectCount;
    private long relationshipCount;

    public BatchingSink(RunId run, SourceSystemKey source, CoverageBoundary boundary,
            Map<ObjectType, Set<String>> attributes, int batchSize, Delivery delivery) {
        if (batchSize < 1 || batchSize > ObservationBatch.MAX_ITEMS) {
            throw new IllegalArgumentException("batch size must be between 1 and " + ObservationBatch.MAX_ITEMS);
        }
        this.run = run;
        this.source = source;
        this.boundary = boundary;
        this.attributes = Map.copyOf(attributes);
        this.batchSize = batchSize;
        this.delivery = delivery;
    }

    @Override
    public void object(ObjectObservation o) {
        if (!o.object().source().equals(source)) {
            throw new IllegalStateException("connector emitted an object of another source system");
        }
        if (!boundary.covers(o.partition(), o.object().type())) {
            throw new IllegalStateException("connector emitted an object outside its boundary");
        }
        Set<String> allowed = attributes.getOrDefault(o.object().type(), Set.of());
        for (String name : o.facts().values().keySet()) {
            if (!allowed.contains(name)) {
                throw new IllegalStateException("connector emitted an undeclared attribute");
            }
        }
        objects.add(o);
        objectCount++;
        counts.merge(new CoverageBoundary.Entry(o.partition(), o.object().type()), 1L, Long::sum);
        flushIfFull();
    }

    @Override
    public void relationship(RelationshipObservation r) {
        if (!r.from().source().equals(source)) {
            throw new IllegalStateException("connector emitted a relationship of another source system");
        }
        if (!boundary.covers(r.partition(), r.type())) {
            throw new IllegalStateException("connector emitted a relationship outside its boundary");
        }
        relationships.add(r);
        relationshipCount++;
        counts.merge(new CoverageBoundary.Entry(r.partition(), r.type()), 1L, Long::sum);
        flushIfFull();
    }

    private void flushIfFull() {
        if (objects.size() + relationships.size() >= batchSize) {
            try {
                flush();
            } catch (DeliveryException e) {
                throw new DeliveryInterruptedException(e);
            }
        }
    }

    /** Delivers the observations still buffered, if any. */
    public void flush() throws DeliveryException {
        if (objects.isEmpty() && relationships.isEmpty()) {
            return;
        }
        ObservationBatch batch = new ObservationBatch(run, nextSequence, objects, relationships);
        delivery.batch(batch);
        nextSequence++;
        objects = new ArrayList<>();
        relationships = new ArrayList<>();
    }

    public int batchesDelivered() {
        return nextSequence;
    }

    public long objectCount() {
        return objectCount;
    }

    public long relationshipCount() {
        return relationshipCount;
    }

    /** Observations emitted for one partition and type. */
    public long count(CoverageBoundary.Entry entry) {
        return counts.getOrDefault(entry, 0L);
    }

    /** Observations emitted for one partition and type. */
    public long count(Partition partition, ObservedType type) {
        return count(new CoverageBoundary.Entry(partition, type));
    }
}
