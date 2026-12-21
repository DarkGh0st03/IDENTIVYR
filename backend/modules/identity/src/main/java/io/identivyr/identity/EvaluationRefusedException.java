package io.identivyr.identity;

/**
 * An evaluation refused as a whole (review R06): a bound would be exceeded, or the configuration does not
 * match the sources the projection knows. No partial result is ever returned as authoritative.
 */
public final class EvaluationRefusedException extends RuntimeException {

    private final String code;

    public EvaluationRefusedException(String code, String detail) {
        super(code + ": " + detail);
        this.code = code;
    }

    /** {@code bound:<name>} or {@code configuration:<condition>}. */
    public String code() {
        return code;
    }

    public boolean boundExceeded() {
        return code.startsWith("bound:");
    }
}
