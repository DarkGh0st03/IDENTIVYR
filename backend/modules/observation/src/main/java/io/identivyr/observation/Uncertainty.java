package io.identivyr.observation;

/** Why an individual observation is less certain than the source's own record. */
public enum Uncertainty {

    /**
     * Read during a {@link ConsistencyClass#FUZZY} run: the source may have changed while it was
     * read, so this observation may not be consistent with the run's other observations.
     */
    CONCURRENT_CHANGE_POSSIBLE,

    /**
     * A relationship whose target object was not observed in the same run (for example a manager
     * number that is not in the HR export). The relationship is recorded as the source asserted it;
     * whether the target exists is unknown.
     */
    UNRESOLVED_REFERENCE
}
