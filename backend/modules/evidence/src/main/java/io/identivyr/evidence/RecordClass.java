package io.identivyr.evidence;

/**
 * The two kinds of ledger record. Both share one hash chain, so their relative order is fixed.
 */
public enum RecordClass {

    /**
     * Audit event: an action attempted or performed through IDENTIVYR, by whom, when, on what, and
     * with which outcome (SR-029, SR-031). Example: an administrator read the audit log.
     */
    AUDIT,

    /**
     * Verification evidence: a statement about the state of a target, produced by observation or
     * verification, with its provenance (DR-004). Reserved: M0.3 defines the class but produces no
     * evidence; observation and verification arrive in later milestones.
     */
    EVIDENCE
}
