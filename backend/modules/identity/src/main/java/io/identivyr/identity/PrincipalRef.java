package io.identivyr.identity;

import java.util.Comparator;
import java.util.Objects;

/**
 * A projected object, as source, type and native id (the same three parts as a {@code SourceObjectRef}).
 * The native id is never interpreted.
 */
public record PrincipalRef(String source, String type, String nativeId) implements Comparable<PrincipalRef> {

    private static final Comparator<PrincipalRef> ORDER = Comparator.comparing(PrincipalRef::source)
            .thenComparing(PrincipalRef::type).thenComparing(PrincipalRef::nativeId);

    public PrincipalRef {
        Objects.requireNonNull(source, "source");
        Objects.requireNonNull(type, "type");
        Objects.requireNonNull(nativeId, "native id");
    }

    @Override
    public int compareTo(PrincipalRef o) {
        return ORDER.compare(this, o);
    }
}
