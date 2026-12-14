package io.identivyr.observation;

import java.util.Optional;
import java.util.regex.Pattern;

/**
 * A classified problem met during a run, reported without free text: a class, a stable code, where
 * (if one record is concerned) and how often. Never the offending values.
 */
public record Problem(ErrorClass errorClass, String code, Optional<SourceLocator> locator, long occurrences) {

    static final Pattern CODE = Pattern.compile("[a-z][a-z0-9-]{0,30}(\\.[a-z][a-z0-9-]{0,30}){1,3}");

    public Problem {
        Checks.present(errorClass, "error class");
        Checks.match(code, CODE, "problem code");
        Checks.present(locator, "problem locator");
        if (occurrences < 1) {
            throw new InvalidObservationException("problem occurrences must be at least 1");
        }
    }

    public static Problem at(ErrorClass errorClass, String code, SourceLocator locator) {
        return new Problem(errorClass, code, Optional.of(locator), 1);
    }

    public static Problem general(ErrorClass errorClass, String code) {
        return new Problem(errorClass, code, Optional.empty(), 1);
    }
}
