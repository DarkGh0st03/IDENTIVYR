package io.identivyr.governance;

/** The rules (ADR-051 §4). The code is stable: it is part of every finding key. */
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
    G05,
    /** An enabled directory account that leads to no person. Only where the declarations list the directory. */
    G06,
    /** A person in two groups that the declarations call incompatible. */
    G07,
    /**
     * A role membership or a privilege of a PostgreSQL server that is not approved, or an approved one that is not there. Only
     * for the servers that the declarations list in full.
     */
    G08,
    /**
     * A member or an account that is not as the declared midPoint decided. Only for the groups that the declarations entrust to a
     * midPoint.
     */
    G09,
    /**
     * A credential or an account that is expired but still enabled, or a credential that does not meet a declared policy
     * (maximum age, mandatory expiry, warning window). Only where the declarations carry a credential policy for the source
     * and account type. Judged per axis (account expiry, password expiry, password age), never twice on one fact.
     */
    G10
}
