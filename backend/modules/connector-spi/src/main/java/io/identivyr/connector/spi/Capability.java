package io.identivyr.connector.spi;

/**
 * Read capabilities a connector declares. Every connector declares every capability, as supported,
 * partially supported (with its limits) or unsupported (with the reason). There are no write
 * capabilities: this SPI is read-only, and write connectors belong to the executor (M5).
 */
public enum Capability {

    /** Enumerate the whole declared scope. Required of every connector. */
    FULL_DISCOVERY,

    /** Read the source page by page with a bounded page size instead of in one piece. */
    PAGINATION,

    /** Read only changes after a cursor issued by an earlier run. */
    INCREMENTAL_DISCOVERY,

    /** Report deletions explicitly (rather than leaving them to absence from a complete scan). */
    DELETION_DETECTION,

    /** Detect changes committed during a read (a marker read before and after). */
    CHANGE_BRACKETING,

    /** Read the whole scope from one source snapshot. */
    POINT_IN_TIME_READ,

    /** Report transitive memberships as computed by the source itself. */
    TRANSITIVE_MEMBERSHIP
}
