package io.identivyr.connector.spi;

import io.identivyr.observation.ObservationBatch;
import io.identivyr.observation.RunCompletion;
import io.identivyr.observation.RunStart;

/**
 * Where a run's observations go: in the read plane, the authenticated channel to the core. Every
 * call is idempotent at the receiver, so a call that failed in transit may be repeated with the
 * same content.
 */
public interface Delivery {

    void start(RunStart start) throws DeliveryException;

    void batch(ObservationBatch batch) throws DeliveryException;

    void complete(RunCompletion completion) throws DeliveryException;
}
