package io.identivyr.connector.spi;

/**
 * Unchecked carrier of a {@link DeliveryException} through a connector's discovery loop: thrown by
 * {@link BatchingSink} when a full batch cannot be delivered. Connectors must let it propagate
 * (they catch only the exceptions of their own source); {@link DiscoveryRunner} unwraps it.
 */
public final class DeliveryInterruptedException extends RuntimeException {

    private static final long serialVersionUID = 1L;

    DeliveryInterruptedException(DeliveryException cause) {
        super(cause.code(), cause);
    }

    public DeliveryException delivery() {
        return (DeliveryException) getCause();
    }
}
