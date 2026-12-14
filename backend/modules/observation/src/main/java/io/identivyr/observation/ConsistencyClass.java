package io.identivyr.observation;

import java.util.Collection;

/**
 * How consistent observations are with one another: whether together they describe the source at a
 * single moment. Declared per coverage entry (partition and type) since M1.2; a run's consistency is
 * the weakest of its entries that observed anything.
 */
public enum ConsistencyClass {

    /**
     * The source provided one snapshot for the whole entry (a database transaction snapshot, an
     * immutable export, a paginated Kubernetes list served from one resource version). All
     * observations of the entry describe the same instant. It says nothing about other entries.
     */
    POINT_IN_TIME,

    /**
     * The source offers a change marker, read before and after the scan, and the marker did not move
     * (E-02a: {@code highestCommittedUSN} for a directory; size, modification time and digest for
     * files). No change was committed during the read as far as the marker can tell: at its
     * granularity and over the scope it covers. This is <em>not</em> an atomic point-in-time snapshot
     * (a change made and undone between the two readings, or one outside the marker's coverage, is
     * not excluded); the connector declares it only for entries its marker covers entirely.
     * Sufficient for negative observations under {@link NegativeObservationPolicy}.
     */
    BRACKETED,

    /**
     * The read spanned time and the source may have changed during it: the marker moved, the source
     * offers none, or the entry combines reads of different collections (a reference resolved against
     * another list). Each observation is valid as of its own observation time, but the set is not a
     * snapshot. Its observations carry {@link Uncertainty#CONCURRENT_CHANGE_POSSIBLE}, and nothing may
     * be concluded from what it did not observe ({@link NegativeObservationPolicy}).
     */
    FUZZY;

    /** The weaker of two classes. */
    public ConsistencyClass weakest(ConsistencyClass other) {
        return ordinal() >= other.ordinal() ? this : other;
    }

    /** The weakest of the given classes; {@link #FUZZY} if there are none. */
    public static ConsistencyClass weakest(Collection<ConsistencyClass> classes) {
        return classes.stream().reduce(ConsistencyClass::weakest).orElse(FUZZY);
    }
}
