package io.identivyr.app.core.security;

import org.springframework.security.access.AccessDeniedException;

/** The caller could act, but also has the role that checks the ledger: whoever does that changes nothing (ADR-062). */
final class RolesNotSeparatedException extends AccessDeniedException {

    private static final long serialVersionUID = 1L;

    RolesNotSeparatedException() {
        super("the role that checks the ledger does not act");
    }
}
