package io.identivyr.observation;

import java.util.regex.Pattern;

/** Type of an observed source object, qualified by the kind of source: {@code hr.employee}. */
public record ObjectType(String value) implements ObservedType {

    static final Pattern PATTERN = Pattern.compile("[a-z][a-z0-9-]{0,30}(\\.[a-z][a-z0-9-]{0,30}){1,2}");

    public ObjectType {
        Checks.match(value, PATTERN, "object type");
    }

    @Override
    public String toString() {
        return value;
    }
}
