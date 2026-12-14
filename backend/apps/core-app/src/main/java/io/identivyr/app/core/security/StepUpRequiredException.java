package io.identivyr.app.core.security;

import java.time.Duration;
import org.springframework.security.access.AccessDeniedException;

/**
 * The caller is authorized for the operation but has not authenticated recently enough: answered
 * {@code 401} with an RFC 9470 {@code insufficient_user_authentication} challenge naming the required
 * {@code acr} and {@code max_age}, so the client can re-authenticate and retry.
 */
public final class StepUpRequiredException extends AccessDeniedException {

    private static final long serialVersionUID = 1L;

    private final String acr;
    private final transient Duration maxAge;

    StepUpRequiredException(String acr, Duration maxAge) {
        super("step-up authentication required");
        this.acr = acr;
        this.maxAge = maxAge;
    }

    String acr() {
        return acr;
    }

    Duration maxAge() {
        return maxAge;
    }
}
