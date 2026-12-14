package io.identivyr.evidence;

import java.util.regex.Pattern;

/** Validation of the text fields of ledger events. */
final class Text {

    private Text() {
    }

    /** Requires 1 to {@code maxLength} characters, well-formed Unicode, and no control characters. */
    static String require(String value, String name, int maxLength) {
        if (value == null || value.isEmpty()) {
            throw new IllegalArgumentException(name + " is required");
        }
        if (value.length() > maxLength) {
            throw new IllegalArgumentException(name + " exceeds " + maxLength + " characters");
        }
        requireWellFormed(value, name);
        return value;
    }

    static String requireMatch(String value, Pattern pattern, String name) {
        if (value == null || !pattern.matcher(value).matches()) {
            throw new IllegalArgumentException(name + " must match " + pattern.pattern());
        }
        return value;
    }

    /** Rejects C0 controls, DEL and unpaired surrogates, so that text is unambiguous in logs and JSON. */
    static void requireWellFormed(String value, String name) {
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            if (c < 0x20 || c == 0x7f) {
                throw new IllegalArgumentException(name + " contains a control character");
            }
            if (Character.isHighSurrogate(c)) {
                if (i + 1 >= value.length() || !Character.isLowSurrogate(value.charAt(i + 1))) {
                    throw new IllegalArgumentException(name + " contains an unpaired surrogate");
                }
                i++;
            } else if (Character.isLowSurrogate(c)) {
                throw new IllegalArgumentException(name + " contains an unpaired surrogate");
            }
        }
    }
}
