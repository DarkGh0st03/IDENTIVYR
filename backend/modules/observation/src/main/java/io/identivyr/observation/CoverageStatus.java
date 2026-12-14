package io.identivyr.observation;

/** What a run achieved for one observed type within its declared scope. */
public enum CoverageStatus {

    /** The whole scope was enumerated and every record was observed; none was rejected. */
    COMPLETE,

    /** Some records were observed, but not all: records were rejected, or enumeration stopped early. */
    PARTIAL,

    /** Nothing usable was observed for this type (for example the source was unavailable). */
    FAILED,

    /** The connector cannot observe this type at all. Declared, never simulated by returning nothing. */
    UNSUPPORTED
}
