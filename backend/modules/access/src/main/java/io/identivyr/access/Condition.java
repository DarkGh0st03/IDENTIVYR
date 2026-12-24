package io.identivyr.access;

import java.util.List;
import java.util.Objects;

/**
 * Something not established on which an answer depends: the residual condition of an UNKNOWN, or an open
 * precondition of a POTENTIAL. A separate type from {@link Reason}: a reason explains, a condition is open.
 */
public record Condition(Reason about) implements Comparable<Condition> {

    public Condition {
        Objects.requireNonNull(about, "condition");
    }

    public static Condition of(String code, String detail) {
        return new Condition(new Reason(code, detail));
    }

    List<String> parts() {
        return about.parts();
    }

    @Override
    public int compareTo(Condition other) {
        return about.compareTo(other.about);
    }
}
