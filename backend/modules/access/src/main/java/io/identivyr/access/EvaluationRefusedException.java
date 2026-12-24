package io.identivyr.access;

/** An evaluation stopped at a bound (ADR-045 §4). It says nothing about access: not UNKNOWN, not DENIED. */
public final class EvaluationRefusedException extends RuntimeException {

    private final String bound;

    public EvaluationRefusedException(String bound) {
        super("the access evaluation was refused: " + bound);
        this.bound = bound;
    }

    /** The configured bound that was exceeded. */
    public String bound() {
        return bound;
    }
}
