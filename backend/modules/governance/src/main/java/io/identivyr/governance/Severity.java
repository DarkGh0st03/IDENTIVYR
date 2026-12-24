package io.identivyr.governance;

/**
 * How severe a finding is, by one written criterion (ADR-051 §6). It is fixed by the rule and the kind of
 * divergence, unless the declarations choose another for the rule; it is never computed from weights, and never lowered
 * because evidence is missing.
 */
public enum Severity {
    /** An access exists now that the desired state excludes. */
    HIGH,
    /** Nobody answers for an identity, or a control cannot see: no excess access is shown, and none is excluded. */
    MEDIUM,
    /** The observed state grants less than the desired state. */
    LOW
}
