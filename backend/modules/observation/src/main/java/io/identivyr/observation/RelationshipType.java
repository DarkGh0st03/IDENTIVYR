package io.identivyr.observation;

/**
 * Type of an observed, directed relationship between two objects of the same source system, for
 * example {@code hr.reports-to}. Links across source systems are derived, never observed.
 */
public record RelationshipType(String value) implements ObservedType {

    public RelationshipType {
        Checks.match(value, ObjectType.PATTERN, "relationship type");
    }

    @Override
    public String toString() {
        return value;
    }
}
