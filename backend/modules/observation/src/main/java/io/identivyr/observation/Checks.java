package io.identivyr.observation;

import java.util.Collection;
import java.util.regex.Pattern;

/** Validation helpers of the observation contract. Messages never contain the checked value. */
final class Checks {

    private Checks() {
    }

    static <T> T present(T value, String name) {
        if (value == null) {
            throw new InvalidObservationException(name + " is required");
        }
        return value;
    }

    /** Requires 1 to {@code maxLength} characters of well-formed Unicode without control characters. */
    static String text(String value, String name, int maxLength) {
        if (value == null || value.isEmpty()) {
            throw new InvalidObservationException(name + " is required");
        }
        if (value.length() > maxLength) {
            throw new InvalidObservationException(name + " exceeds " + maxLength + " characters");
        }
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            if (c < 0x20 || c == 0x7f || (c >= 0x80 && c < 0xa0)) {
                throw new InvalidObservationException(name + " contains a control character");
            }
            if (Character.isHighSurrogate(c)) {
                if (i + 1 >= value.length() || !Character.isLowSurrogate(value.charAt(i + 1))) {
                    throw new InvalidObservationException(name + " contains an unpaired surrogate");
                }
                i++;
            } else if (Character.isLowSurrogate(c)) {
                throw new InvalidObservationException(name + " contains an unpaired surrogate");
            }
        }
        return value;
    }

    static String match(String value, Pattern pattern, String name) {
        if (value == null || !pattern.matcher(value).matches()) {
            throw new InvalidObservationException(name + " must match " + pattern.pattern());
        }
        return value;
    }

    static long count(long value, String name) {
        if (value < 0) {
            throw new InvalidObservationException(name + " must not be negative");
        }
        return value;
    }

    static void atMost(Collection<?> values, int max, String name) {
        if (values.size() > max) {
            throw new InvalidObservationException(name + " exceeds " + max + " entries");
        }
    }
}
