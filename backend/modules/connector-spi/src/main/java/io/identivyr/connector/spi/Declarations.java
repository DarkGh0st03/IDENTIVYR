package io.identivyr.connector.spi;

/** Validation helpers for connector declarations. */
final class Declarations {

    private Declarations() {
    }

    static String text(String value, String name) {
        if (value == null || value.isBlank() || value.length() > 300) {
            throw new IllegalArgumentException(name + " must be 1 to 300 characters");
        }
        return value;
    }
}
