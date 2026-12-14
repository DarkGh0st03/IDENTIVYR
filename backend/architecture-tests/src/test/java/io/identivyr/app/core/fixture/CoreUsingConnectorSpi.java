package io.identivyr.app.core.fixture;

import io.identivyr.connector.spi.ConnectorSpiModule;

/** Test fixture: core code that illegally uses connector contracts (the core never talks to targets). */
public final class CoreUsingConnectorSpi {

    public String illegal() {
        return ConnectorSpiModule.NAME + ConnectorSpiModule.class.getName();
    }
}
