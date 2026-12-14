package io.identivyr.observation;

/** How a run enumerates its scope. */
public enum DiscoveryMode {

    /**
     * Every object in scope is enumerated. Only a full run can support negative observations, and only
     * when it is also complete and sufficiently consistent ({@link NegativeObservationPolicy}).
     */
    FULL,

    /**
     * Only changes after a cursor are read. Available only where the connector declares the
     * capability. Absence from an incremental run means "not changed", never "gone".
     */
    INCREMENTAL
}
