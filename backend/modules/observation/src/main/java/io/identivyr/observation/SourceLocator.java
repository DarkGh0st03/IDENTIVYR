package io.identivyr.observation;

/**
 * Where in the source an observation was read, for provenance: a file and line, a page and entry,
 * an API path. It locates the record; it never contains the record's values.
 */
public record SourceLocator(String value) {

    public SourceLocator {
        Checks.text(value, "source locator", 256);
    }

    @Override
    public String toString() {
        return value;
    }
}
