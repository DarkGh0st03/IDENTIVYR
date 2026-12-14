package io.identivyr.observation;

/**
 * Coverage of one observed type in one partition of a run, and how consistent the observations of
 * that entry are. Coverage, not the number of observations, decides what may be concluded from
 * absence. {@link CoverageStatus#COMPLETE} coverage is necessary for a negative observation ("not
 * observed in a complete run") but not sufficient: the run must also be full and complete for every
 * entry, the entry's consistency point-in-time or bracketed, and the run's boundary equivalent
 * ({@link NegativeObservationPolicy}). Missing from anything else, nothing may be concluded.
 *
 * <p>The consistency is per entry (M1.2): a source may read each collection from its own snapshot
 * (a paginated Kubernetes list at one resource version) without a snapshot across collections. A
 * failed or unsupported entry observed nothing, so it claims nothing: its consistency is
 * {@link ConsistencyClass#FUZZY}.
 */
public record Coverage(Partition partition, ObservedType type, CoverageStatus status, ConsistencyClass consistency,
        long observed, long rejected) {

    public Coverage {
        Checks.present(partition, "coverage partition");
        Checks.present(type, "coverage type");
        Checks.present(status, "coverage status");
        Checks.present(consistency, "coverage consistency");
        Checks.count(observed, "observed count");
        Checks.count(rejected, "rejected count");
        switch (status) {
            case COMPLETE -> {
                if (rejected != 0) {
                    throw new InvalidObservationException("complete coverage cannot have rejected records");
                }
            }
            case FAILED -> {
                if (observed != 0) {
                    throw new InvalidObservationException("failed coverage cannot have observed records");
                }
            }
            case UNSUPPORTED -> {
                if (observed != 0 || rejected != 0) {
                    throw new InvalidObservationException("unsupported coverage cannot have records");
                }
            }
            case PARTIAL -> {
                // Any counts: a partial scope may even have observed nothing before it stopped.
            }
        }
        if ((status == CoverageStatus.FAILED || status == CoverageStatus.UNSUPPORTED)
                && consistency != ConsistencyClass.FUZZY) {
            throw new InvalidObservationException("failed or unsupported coverage claims no consistency");
        }
    }

    /** Whole-source coverage (the HR case). */
    public static Coverage of(ObservedType type, CoverageStatus status, ConsistencyClass consistency, long observed,
            long rejected) {
        return new Coverage(Partition.SOURCE, type, status, consistency, observed, rejected);
    }

    public CoverageBoundary.Entry entry() {
        return new CoverageBoundary.Entry(partition, type);
    }
}
