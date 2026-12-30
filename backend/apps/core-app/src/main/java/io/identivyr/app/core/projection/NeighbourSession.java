package io.identivyr.app.core.projection;

import io.identivyr.observation.projection.CurrentStateProjection.ObjectKey;
import io.identivyr.observation.projection.CurrentStateProjection.ProjectionSession;
import io.identivyr.observation.projection.Projection.EndpointState;
import io.identivyr.observation.projection.Projection.ObjectState;
import io.identivyr.observation.projection.Projection.RelationshipState;
import java.util.List;
import java.util.Optional;

/**
 * A projection session that can also start from one object and read the relationships that name it, in both
 * directions (UIR-005). Only the core's own graph view needs it, so it is not part of the consumption
 * boundary: whoever concludes something from relationships reads all of them.
 */
public interface NeighbourSession extends ProjectionSession {

    /** Which end the object is. A relationship always links two different objects, so it has one direction from each. */
    enum Direction { OUT, IN }

    /** Which relationships of the object; an empty part admits every one. */
    record Filter(Optional<Direction> direction, Optional<String> relationshipType) {

        public static final Filter ALL = new Filter(Optional.empty(), Optional.empty());

        public boolean admits(Count count) {
            return direction.map(count.direction()::equals).orElse(true)
                    && relationshipType.map(count.relationshipType()::equals).orElse(true);
        }
    }

    /** The place of a relationship among those of one object: by direction, relationship type, and the other end. */
    record NeighbourKey(Direction direction, String relationshipType, String otherType, String otherNativeId) {
    }

    /** One relationship of the object, seen from it. */
    record Neighbour(Direction direction, RelationshipState relationship) {

        public EndpointState other() {
            return direction == Direction.IN ? relationship.from() : relationship.to();
        }

        public NeighbourKey key() {
            return new NeighbourKey(direction, relationship.type(), other().type(), other().nativeId());
        }
    }

    /**
     * The published relationships of one direction and type. {@code notObserved} of them were not observed
     * again in a complete run; they are in {@code total} too.
     */
    record Count(Direction direction, String relationshipType, long total, long notObserved) {
    }

    /** The published object, if there is one with this name. */
    Optional<ObjectState> object(String source, ObjectKey key);

    /** Every direction and type that the object has, in the order of its neighbours. */
    List<Count> neighbourCounts(String source, ObjectKey object);

    /** The relationships of the object that {@code filter} admits, after {@code after} (exclusive), at most {@code limit}. */
    List<Neighbour> neighbours(String source, ObjectKey object, Filter filter, Optional<NeighbourKey> after, int limit);
}
