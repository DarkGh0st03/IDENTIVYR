package io.identivyr.observation;

/**
 * The identifier a source system itself gives an object, kept verbatim and never interpreted: an
 * employee number, an AD {@code objectGUID}, a Kubernetes UID. It must be the source's stable
 * identifier, not a mutable name (E-02a: a directory DN changes on rename, the GUID does not).
 */
public record NativeId(String value) {

    public static final int MAX_LENGTH = 256;

    public NativeId {
        Checks.text(value, "native id", MAX_LENGTH);
        if (!value.equals(value.strip())) {
            throw new InvalidObservationException("native id has leading or trailing white space");
        }
    }

    @Override
    public String toString() {
        return value;
    }
}
