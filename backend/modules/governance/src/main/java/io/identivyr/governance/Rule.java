package io.identivyr.governance;

/** The rules of v1.0 (ADR-051 §4). The code is stable: it is part of every finding key. */
public enum Rule {
    /** An enabled directory account of a person whom HR reports as terminated. */
    G01,
    /** A non-human identity without a valid responsible person. */
    G02,
    /** A Kubernetes RoleBinding that is not approved as it is. */
    G03,
    /** A member of a privileged group who is not admitted to it. */
    G04,
    /** A control that could not be evaluated, entirely or for some objects of a source. */
    G05
}
