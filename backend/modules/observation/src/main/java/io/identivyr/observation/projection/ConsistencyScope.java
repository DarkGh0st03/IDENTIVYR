package io.identivyr.observation.projection;

/**
 * Over which reads one consistency claim extends, per connector type (M1.4b, ADR-042 §8). Two
 * observations of the same run share a consistency scope only if the connector read them under one
 * claim; otherwise combining them is a cross-snapshot join, whatever each entry's own class.
 */
public enum ConsistencyScope {

    /**
     * Each coverage entry is its own read (Kubernetes: one list at one resource version per entry;
     * also the default for a connector type the core has no rule for). Two entries never share a
     * snapshot.
     */
    ENTRY,

    /**
     * One transaction snapshot per database (PostgreSQL: the {@code database:} and {@code schema:}
     * partitions of one database; the {@code cluster} partition is read in its own transaction).
     */
    DATABASE,

    /**
     * One claim for the whole run (Active Directory: one {@code highestCommittedUSN} bracket of one
     * domain controller, which is <em>not</em> an atomic snapshot; HR: one export file bracketed by its
     * digest).
     */
    RUN
}
