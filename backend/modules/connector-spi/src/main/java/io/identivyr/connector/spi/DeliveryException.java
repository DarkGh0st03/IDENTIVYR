package io.identivyr.connector.spi;

/**
 * Delivery of a run to the core failed, or its outcome is not known. The code is stable and carries no
 * content. It never means that the run is published. A run that the core has not received completely is
 * never published; one that it has may still be, if the code is {@code delivery.completion-pending}
 * (ADR-047) or if the core's answer to the completion was lost.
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
