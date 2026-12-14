package io.identivyr.app.core.security;

import jakarta.servlet.http.HttpServletRequest;
import java.time.Instant;
import java.util.Objects;
import java.util.Optional;

/**
 * The authorization decision of an administrative mutation (M1.4a review, R02): when it was taken, and
 * until when the mutation may rely on it.
 *
 * <p>{@code decidedAt} is taken just before the IdP is asked to confirm the session, so the session state
 * the IdP confirms is at least that recent. {@code validUntil} is the earliest of {@code decidedAt} plus
 * {@link AdminStepUpProperties#decisionLifetime()}, the end of the step-up window ({@code auth_time} plus
 * {@link AdminStepUpProperties#maxAge()}) and the token's expiry. The mutation checks it before it locks
 * anything and again as its last step before commit, and bounds its lock waits and statements by what
 * remains of it, so an operation delayed beyond it is rolled back rather than completed on an outdated
 * decision.
 *
 * <p>It is a request attribute, set by {@link StepUpAuthorizationManager} only: a client cannot set
 * request attributes. A mutation without one refuses itself.
 */
public record AdminAuthorizationDecision(Instant decidedAt, Instant validUntil) {

    /** The request attribute that carries the decision. */
    public static final String ATTRIBUTE = AdminAuthorizationDecision.class.getName();

    public AdminAuthorizationDecision {
        Objects.requireNonNull(decidedAt, "decidedAt");
        Objects.requireNonNull(validUntil, "validUntil");
    }

    /** The decision taken for this request, if the step-up authorization took one. */
    public static Optional<AdminAuthorizationDecision> of(HttpServletRequest request) {
        return request.getAttribute(ATTRIBUTE) instanceof AdminAuthorizationDecision decision ? Optional.of(decision)
                : Optional.empty();
    }
}
