package io.identivyr.connector.spi;

import io.identivyr.observation.ObjectObservation;
import io.identivyr.observation.RelationshipObservation;

/**
 * Receives a connector's observations as they are read, so that a connector never has to hold its
 * whole result. The sink cuts them into bounded batches for delivery ({@link BatchingSink}).
 */
public interface ObservationSink {

    void object(ObjectObservation observation) throws ConnectorException;

    void relationship(RelationshipObservation observation) throws ConnectorException;
}
