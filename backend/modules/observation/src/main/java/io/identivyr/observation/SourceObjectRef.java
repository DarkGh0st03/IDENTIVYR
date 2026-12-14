package io.identivyr.observation;

/**
 * The stable identity of an observed object: source system, object type and native id. Two
 * references are the same object only if all three are equal. Objects of different source systems
 * are never the same object, whatever their native ids (correlation is derived, later, and kept
 * apart from observations).
 */
public record SourceObjectRef(SourceSystemKey source, ObjectType type, NativeId nativeId) {

    public SourceObjectRef {
        Checks.present(source, "source system");
        Checks.present(type, "object type");
        Checks.present(nativeId, "native id");
    }

    public static SourceObjectRef of(String source, String type, String nativeId) {
        return new SourceObjectRef(new SourceSystemKey(source), new ObjectType(type), new NativeId(nativeId));
    }

    @Override
    public String toString() {
        return source + "/" + type + "/" + nativeId;
    }
}
