package io.identivyr.access.fixture;

import io.identivyr.observation.projection.CurrentStateProjection;

/** Allowed: access reads the projection contract (ADR-046). */
public class AccessUsingObservation {

    public CurrentStateProjection projection;
}
