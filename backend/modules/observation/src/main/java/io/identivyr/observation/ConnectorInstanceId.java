package io.identivyr.observation;

import java.util.regex.Pattern;

/**
 * One configured connector instance: the observer, as opposed to the source system it observes. It
 * is recorded as provenance; it is not part of an object's identity, so replacing a connector
 * instance does not create new objects.
 */
public record ConnectorInstanceId(String value) {

    static final Pattern PATTERN = Pattern.compile("[a-z][a-z0-9-]{0,62}");

    public ConnectorInstanceId {
        Checks.match(value, PATTERN, "connector instance id");
    }

    @Override
    public String toString() {
        return value;
    }
}
