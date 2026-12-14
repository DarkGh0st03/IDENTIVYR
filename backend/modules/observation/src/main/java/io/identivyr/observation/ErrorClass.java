package io.identivyr.observation;

/** Classification of discovery problems, shared by connectors, the read plane and the core. */
public enum ErrorClass {

    /** The source could not be reached (connection refused, DNS, file missing). Retryable. */
    UNAVAILABLE(true),
    /** The source did not answer in time. Retryable. */
    TIMEOUT(true),
    /** The source rejected the connector's credentials. */
    AUTHENTICATION(false),
    /** The source refused an operation to the connector's identity. */
    AUTHORIZATION(false),
    /** The connector instance is misconfigured. */
    CONFIGURATION(false),
    /** A source record is malformed or conflicts with another record; the record is rejected. */
    INVALID_SOURCE_DATA(false),
    /** The capability needed is not supported by the connector. */
    UNSUPPORTED(false),
    /** A size or count limit was reached. */
    LIMIT_EXCEEDED(false),
    /** An unexpected connector failure. */
    INTERNAL(false);

    private final boolean retryable;

    ErrorClass(boolean retryable) {
        this.retryable = retryable;
    }

    public boolean retryable() {
        return retryable;
    }
}
