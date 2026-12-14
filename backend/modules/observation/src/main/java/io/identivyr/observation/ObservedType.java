package io.identivyr.observation;

/** A type of observed object or relationship; the unit of coverage. */
public sealed interface ObservedType permits ObjectType, RelationshipType {

    /** Qualified name, for example {@code hr.employee}: source kind, a dot, then the type. */
    String value();
}
