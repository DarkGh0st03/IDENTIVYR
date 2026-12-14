package io.identivyr.connector.spi;

/**
 * Module anchor for the connector-spi module.
 *
 * <p>Gives the module a compiled type so that build tooling and architecture tests can identify it.
 * It carries no behaviour.
 */
public final class ConnectorSpiModule {

    /** Stable module name, matching the Maven artifactId. */
    public static final String NAME = "connector-spi";

    private ConnectorSpiModule() {
    }
}
