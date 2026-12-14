package io.identivyr.observation;

import java.util.regex.Pattern;

/**
 * A source system: the authority that holds the observed records, for example the HR system
 * ({@code hr}) or one directory ({@code ad}). Native identifiers are unique only within their source
 * system and object type, never across source systems.
 */
public record SourceSystemKey(String value) {

    static final Pattern PATTERN = Pattern.compile("[a-z][a-z0-9-]{0,62}");

    public SourceSystemKey {
        Checks.match(value, PATTERN, "source system key");
    }

    @Override
    public String toString() {
        return value;
    }
}
