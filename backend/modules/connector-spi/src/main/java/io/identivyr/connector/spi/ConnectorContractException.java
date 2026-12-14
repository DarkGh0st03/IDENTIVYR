package io.identivyr.connector.spi;

import io.identivyr.observation.RunId;

/**
 * A connector broke the SPI contract during a run. The run was left unclosed, so the core never
 * publishes it. This is a defect of the connector, not of the source.
 */
public final class ConnectorContractException extends RuntimeException {

    private static final long serialVersionUID = 1L;

    private final transient RunId run;

    public ConnectorContractException(RunId run, RuntimeException cause) {
        super("connector.contract-violation in run " + run, cause);
        this.run = run;
    }

    public RunId run() {
        return run;
    }
}
