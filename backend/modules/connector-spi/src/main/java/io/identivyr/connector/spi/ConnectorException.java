package io.identivyr.connector.spi;

import io.identivyr.observation.ErrorClass;

/**
 * A classified connector failure. The message is a stable code (for example
 * {@code source.unavailable}); it never carries source values or credentials.
 */
public final class ConnectorException extends Exception {

    private static final long serialVersionUID = 1L;

    private final ErrorClass errorClass;
    private final String code;

    public ConnectorException(ErrorClass errorClass, String code) {
        super(errorClass + ": " + code);
        this.errorClass = errorClass;
        this.code = code;
    }

    public static ConnectorException unsupported(Capability capability) {
        return new ConnectorException(ErrorClass.UNSUPPORTED, "capability." + capability.name().toLowerCase().replace('_', '-'));
    }

    public static ConnectorException configuration(String code) {
        return new ConnectorException(ErrorClass.CONFIGURATION, code);
    }

    public ErrorClass errorClass() {
        return errorClass;
    }

    public String code() {
        return code;
    }

    public boolean retryable() {
        return errorClass.retryable();
    }
}
