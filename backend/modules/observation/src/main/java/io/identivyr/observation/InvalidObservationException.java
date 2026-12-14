package io.identivyr.observation;

/**
 * An observation, run or batch violates the observation contract.
 *
 * <p>Messages name the offending field and the rule; they never repeat the offending value, which
 * may hold personal data or, if a source misbehaves, secret material.
 */
public final class InvalidObservationException extends IllegalArgumentException {

    private static final long serialVersionUID = 1L;

    public InvalidObservationException(String message) {
        super(message);
    }
}
