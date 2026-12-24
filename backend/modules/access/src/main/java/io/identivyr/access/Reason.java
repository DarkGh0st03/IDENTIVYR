package io.identivyr.access;

import static io.identivyr.access.InvalidAccessResultException.require;

import java.util.Comparator;
import java.util.List;
import java.util.Objects;
import java.util.regex.Pattern;

/**
 * Why a result is what it is. {@code code} is stable and kebab-case; {@code detail} names what it is about (a
 * coverage entry, an entity key) and is never a secret, a display name or text read from a source.
 */
public record Reason(String code, String detail) implements Comparable<Reason> {

    private static final Pattern CODE = Pattern.compile("[a-z0-9]+(-[a-z0-9]+)*");
    private static final Comparator<Reason> ORDER = Comparator.comparing(Reason::code).thenComparing(Reason::detail);

    public Reason {
        require(code != null && CODE.matcher(code).matches(), "a reason needs a kebab-case code");
        Objects.requireNonNull(detail, "detail");
    }

    public static Reason of(String code) {
        return new Reason(code, "");
    }

    List<String> parts() {
        return List.of(code, detail);
    }

    @Override
    public int compareTo(Reason other) {
        return ORDER.compare(this, other);
    }
}
