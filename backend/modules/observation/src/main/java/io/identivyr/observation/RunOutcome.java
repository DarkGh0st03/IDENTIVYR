package io.identivyr.observation;

import java.util.List;

/** The overall result of a run, derived from its coverage (never asserted independently). */
public enum RunOutcome {

    /** Every type in scope is complete or explicitly unsupported, and at least one is complete. */
    COMPLETE,

    /** Some observations are usable (a complete type, or a partial one with observations), but not all types are complete. */
    PARTIAL,

    /** No type in scope produced usable observations. Nothing of the run is published. */
    FAILED;

    public static RunOutcome of(List<Coverage> coverage) {
        boolean usable = coverage.stream().anyMatch(c -> c.status() == CoverageStatus.COMPLETE
                || (c.status() == CoverageStatus.PARTIAL && c.observed() > 0));
        if (!usable) {
            return FAILED;
        }
        boolean allComplete = coverage.stream().allMatch(c -> c.status() == CoverageStatus.COMPLETE
                || c.status() == CoverageStatus.UNSUPPORTED);
        return allComplete ? COMPLETE : PARTIAL;
    }
}
