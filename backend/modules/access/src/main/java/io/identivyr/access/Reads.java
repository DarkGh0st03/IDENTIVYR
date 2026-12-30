package io.identivyr.access;

import io.identivyr.observation.projection.Projection.ObjectState;
import io.identivyr.observation.projection.Projection.RelationshipState;
import java.util.Objects;
import java.util.Optional;
import java.util.function.Supplier;

/**
 * What an evaluator reads of a source.
 *
 * @param types the types of items it reads
 * @param reader takes the items one by one and keeps only what the evaluator needs of them, a new one for each load; if empty,
 *     the items are kept as they are
 */
public record Reads(ItemTypes types, Optional<Supplier<? extends Reader>> reader) {

    /** Takes the items of a source, each once, in no order that could be relied on. */
    public interface Reader {

        void object(ObjectState object);

        void relationship(RelationshipState relationship);
    }

    public Reads {
        Objects.requireNonNull(types, "types");
        Objects.requireNonNull(reader, "reader");
    }

    /** The items of these types, kept as they are. */
    public static Reads of(ItemTypes types) {
        return new Reads(types, Optional.empty());
    }
}
