package io.identivyr.observation;

/**
 * An opaque position in a source's change stream, issued by a connector that genuinely supports
 * incremental discovery, and handed back to the same connector instance only. The core stores it
 * and never interprets it. A cursor is meaningful only together with what the source binds it to
 * (E-02a: a directory USN is per domain controller, so the connector embeds the DC's identity).
 */
public record Cursor(String value) {

    public static final int MAX_LENGTH = 1024;

    public Cursor {
        Checks.text(value, "cursor", MAX_LENGTH);
    }

    @Override
    public String toString() {
        return "Cursor[" + value.length() + " chars]";
    }
}
