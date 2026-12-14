package io.identivyr.app.core.security;

import org.springframework.security.access.AccessDeniedException;

/** The IdP could not confirm the caller's session: the mutation fails closed ({@code 503}). */
public final class AdminSessionUnverifiableException extends AccessDeniedException {

    private static final long serialVersionUID = 1L;

    AdminSessionUnverifiableException() {
        super("the administrator's session could not be verified");
    }
}
