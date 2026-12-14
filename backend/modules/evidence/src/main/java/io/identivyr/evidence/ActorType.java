package io.identivyr.evidence;

/** Kind of the identity that caused a ledger event. */
public enum ActorType {
    /** A person, for example an administrator authenticated with MFA. */
    HUMAN,
    /** A workload or service identity acting on its own behalf. */
    NON_HUMAN,
    /** IDENTIVYR itself, for example a scheduled internal operation. */
    SYSTEM
}
