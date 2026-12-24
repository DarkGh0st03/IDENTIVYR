package io.identivyr.access;

/** A value of the access model that would say more than its evidence. The model refuses it; it never corrects it. */
public final class InvalidAccessResultException extends IllegalArgumentException {

    InvalidAccessResultException(String message) {
        super(message);
    }

    static void require(boolean condition, String message) {
        if (!condition) {
            throw new InvalidAccessResultException(message);
        }
    }
}
