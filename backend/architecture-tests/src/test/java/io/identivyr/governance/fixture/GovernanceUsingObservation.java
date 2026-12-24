package io.identivyr.governance.fixture;

import io.identivyr.observation.projection.CurrentStateProjection;

/** Violates the boundary on purpose: governance only receives observation through access (ADR-046). */
public class GovernanceUsingObservation {

    public CurrentStateProjection projection;
}
