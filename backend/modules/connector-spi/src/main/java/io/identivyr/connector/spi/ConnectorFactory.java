package io.identivyr.connector.spi;

/** Creates connector instances of one type from their configuration. */
public interface ConnectorFactory {

    /** The connector type this factory creates, as in {@link ConnectorDescriptor#type()}. */
    String type();

    Connector create(ConnectorConfiguration configuration) throws ConnectorException;
}
