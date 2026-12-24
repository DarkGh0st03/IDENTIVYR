package io.identivyr.app.core.access;

import java.util.Objects;
import java.util.function.BooleanSupplier;

/**
 * Who asks, as far as the turn needs to know.
 *
 * @param account the authenticated account: one account has one place in the line, however many requests it sends
 * @param present whether the caller still waits for the answer; asked by the thread of the request only
 */
public record Asker(String account, BooleanSupplier present) {

    public Asker {
        Objects.requireNonNull(account, "account");
        Objects.requireNonNull(present, "present");
    }

    /** The account alone, never a request: it may be written in a log. */
    @Override
    public String toString() {
        return "Asker[" + account + "]";
    }
}
