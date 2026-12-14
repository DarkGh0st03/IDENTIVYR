package io.identivyr.app.core.security;

import org.springframework.security.access.AccessDeniedException;

/** The IdP no longer accepts the caller's token (session ended, account disabled): {@code 401 invalid_token}. */
public final class AdminSessionNotActiveException extends AccessDeniedException {

    private static final long serialVersionUID = 1L;

    AdminSessionNotActiveException() {
        super("the administrator's session is no longer active");
    }
}
