package io.identivyr.connector.spi;

/**
 * Delivery of a run to the core failed. The code is stable and carries no content. A run whose
 * delivery failed is left open at the core and is never published; it may be retried with the same
 * content, or abandoned.
 */
public final class DeliveryException extends Exception {

    private static final long serialVersionUID = 1L;

    private final String code;
    private final boolean retryable;

    public DeliveryException(String code, boolean retryable) {
        super(code);
        this.code = code;
        this.retryable = retryable;
    }

    public DeliveryException(String code, boolean retryable, Throwable cause) {
        super(code, cause);
        this.code = code;
        this.retryable = retryable;
    }

    public String code() {
        return code;
    }

    public boolean retryable() {
        return retryable;
    }
}
