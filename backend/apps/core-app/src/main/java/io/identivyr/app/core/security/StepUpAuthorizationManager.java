package io.identivyr.app.core.security;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.EnumSet;
import java.util.Optional;
import java.util.Set;
import java.util.function.Function;
import java.util.function.Supplier;
import org.springframework.security.authorization.AuthorizationDecision;
import org.springframework.security.authorization.AuthorizationManager;
import org.springframework.security.authorization.AuthorizationResult;
import org.springframework.security.core.Authentication;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationToken;
import org.springframework.security.web.access.intercept.RequestAuthorizationContext;

/**
 * Authorization of administrative mutations (M1.4a, ADR-041): the role, then a recent step-up.
 *
 * <p>A request is permitted only if the validated access token (signature, issuer, audience, type,
 * authorized party and {@code acr} already checked by {@link AdminTokenValidators}) grants the required
 * role, and its {@code auth_time} shows an interactive authentication at the required level no older
 * than {@link AdminStepUpProperties#maxAge()}. {@code auth_time} is set and signed by the IdP: in the
 * admin realm every interactive authentication requires TOTP (level {@code mfa}, maximum age 0), and
 * Keycloak updates {@code auth_time} on each one (verified against the real realm,
 * {@code KeycloakAdminAuthenticationIT}). Nothing the client sends besides the token is considered: no
 * header, parameter or claim of the client's choosing.
 *
 * <p>Then, and only then, the IdP is asked whether the session and the account are still active and
 * the role still granted ({@link AdminSessionLiveness}, ADR-034 §3 requirement 2): a signed token alone
 * outlives sign-out, account disabling and role removal until it expires.
 *
 * <ul>
 *   <li>No authentication, or no role that acts in the token: denied ({@code 403 insufficient_scope}).
 *   <li>A role that acts together with the one that checks the ledger, in the token or at the IdP by now:
 *       {@link RolesNotSeparatedException} ({@code 403} too, recorded with its reason, ADR-062).
 *   <li>Role granted, but {@code auth_time} missing, in the future beyond the clock skew, or too old,
 *       or {@code acr} not the required level: {@link StepUpRequiredException} ({@code 401
 *       insufficient_user_authentication}, RFC 9470).
 *   <li>Session ended or account disabled at the IdP: {@link AdminSessionNotActiveException}
 *       ({@code 401 invalid_token}).
 *   <li>Role no longer granted at the IdP: denied ({@code 403 insufficient_scope}).
 *   <li>IdP not reachable or answer unusable: {@link AdminSessionUnverifiableException} ({@code 503}).
 *   <li>Session confirmed: permitted, with an {@link AdminAuthorizationDecision} on the request that
 *       bounds how long the mutation may rely on this decision (M1.4a review, R02).
 * </ul>
 */
public final class StepUpAuthorizationManager implements AuthorizationManager<RequestAuthorizationContext> {

    static final String AUTH_TIME = "auth_time";

    private final String requiredAcr;
    private final Duration maxAge;
    private final Duration decisionLifetime;
    private final Duration clockSkew;
    private final Clock clock;
    private final Function<Jwt, AdminSessionLiveness.Result> liveness;

    public StepUpAuthorizationManager(AdminOidcProperties oidc, AdminStepUpProperties stepUp, Clock clock,
            Function<Jwt, AdminSessionLiveness.Result> liveness) {
        this.requiredAcr = oidc.requiredAcr();
        this.maxAge = stepUp.maxAge();
        this.decisionLifetime = stepUp.decisionLifetime();
        this.clockSkew = oidc.clockSkew();
        this.clock = clock;
        this.liveness = liveness;
    }

    @Override
    public AuthorizationResult authorize(Supplier<? extends Authentication> authentication, RequestAuthorizationContext context) {
        Authentication current = authentication.get();
        if (!(current instanceof JwtAuthenticationToken token) || !current.isAuthenticated()) {
            return new AuthorizationDecision(false);
        }
        Set<AdminRole> roles = roles(token);
        if (!AdminRole.anyActs(roles)) {
            return new AuthorizationDecision(false);
        }
        if (!AdminRole.mayAct(roles)) {
            throw new RolesNotSeparatedException();
        }
        Jwt jwt = token.getToken();
        Optional<Instant> authTime = recentAuthentication(jwt);
        if (authTime.isEmpty()) {
            throw new StepUpRequiredException(requiredAcr, maxAge);
        }
        // Before the IdP is asked: the session state it confirms is at least this recent (R02).
        Instant decidedAt = clock.instant();
        return switch (liveness.apply(jwt)) {
            case ACTIVE -> {
                context.getRequest().setAttribute(AdminAuthorizationDecision.ATTRIBUTE,
                        decision(decidedAt, authTime.get(), jwt.getExpiresAt()));
                yield new AuthorizationDecision(true);
            }
            case ROLE_NOT_GRANTED -> new AuthorizationDecision(false);
            case ROLES_NOT_SEPARATED -> throw new RolesNotSeparatedException();
            case SESSION_NOT_ACTIVE -> throw new AdminSessionNotActiveException();
            case UNAVAILABLE -> throw new AdminSessionUnverifiableException();
        };
    }

    private static Set<AdminRole> roles(Authentication authentication) {
        Set<AdminRole> roles = EnumSet.noneOf(AdminRole.class);
        for (AdminRole role : AdminRole.values()) {
            if (authentication.getAuthorities().stream().anyMatch(a -> role.authority().equals(a.getAuthority()))) {
                roles.add(role);
            }
        }
        return roles;
    }

    /** The decision's lifetime: the shortest of its own, the step-up window's and the token's. */
    private AdminAuthorizationDecision decision(Instant decidedAt, Instant authTime, Instant expiresAt) {
        Instant validUntil = decidedAt.plus(decisionLifetime);
        Instant windowEnd = authTime.plus(maxAge);
        if (windowEnd.isBefore(validUntil)) {
            validUntil = windowEnd;
        }
        if (expiresAt != null && expiresAt.isBefore(validUntil)) {
            validUntil = expiresAt;
        }
        return new AdminAuthorizationDecision(decidedAt, validUntil);
    }

    /** The authentication time, if the token proves a recent interactive authentication at the required level. */
    private Optional<Instant> recentAuthentication(Jwt jwt) {
        if (!requiredAcr.equals(jwt.getClaimAsString(AdminTokenValidators.ACR))) {
            return Optional.empty();
        }
        Instant authTime;
        try {
            authTime = jwt.getClaimAsInstant(AUTH_TIME);
        } catch (RuntimeException malformed) {
            return Optional.empty();
        }
        if (authTime == null) {
            return Optional.empty();
        }
        Instant now = clock.instant();
        return !authTime.isAfter(now.plus(clockSkew)) && !authTime.isBefore(now.minus(maxAge)) ? Optional.of(authTime)
                : Optional.empty();
    }
}
