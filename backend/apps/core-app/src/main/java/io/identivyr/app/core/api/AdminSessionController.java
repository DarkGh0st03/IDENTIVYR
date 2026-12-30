package io.identivyr.app.core.api;

import io.identivyr.app.core.audit.AdminAuditRecorder;
import io.identivyr.app.core.security.AdminAuthoritiesConverter;
import io.identivyr.app.core.security.AdminOidcProperties;
import io.identivyr.evidence.Payload;
import io.identivyr.evidence.Target;
import jakarta.servlet.http.HttpServletRequest;
import java.time.Instant;
import java.util.List;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

/**
 * Minimal authenticated endpoint of the administrative plane (M0.2).
 *
 * <p>Returns facts about the caller's own administrative session, as established by the validated
 * access token. It exposes no other data and performs no action. Authorization is enforced by
 * {@code AdminApiSecurityConfiguration}: the caller must hold one of the roles of {@code AdminRole}.
 *
 * <p>Since M0.3 each call is recorded as the audit event {@code admin.session.read} before the
 * response is returned; if the event cannot be recorded, the call fails with {@code 503}.
 */
@RestController
public class AdminSessionController {

    public static final String PATH = "/api/v1/admin/session";

    private final AdminAuthoritiesConverter roles;
    private final AdminAuditRecorder audit;

    public AdminSessionController(AdminOidcProperties properties, AdminAuditRecorder audit) {
        this.roles = new AdminAuthoritiesConverter(properties.audience());
        this.audit = audit;
    }

    @GetMapping(PATH)
    public AdminSession session(@AuthenticationPrincipal Jwt token, HttpServletRequest request) {
        audit.recordSuccess(token, "admin.session.read", new Target("admin_session", token.getSubject()),
                Payload.empty(), request);
        return new AdminSession(
                token.getSubject(),
                token.getClaimAsString("preferred_username"),
                roles.grantedRoles(token),
                token.getClaimAsString("acr"),
                token.hasClaim("auth_time") ? token.getClaimAsInstant("auth_time") : null,
                token.getExpiresAt());
    }

    /**
     * The caller's administrative session.
     *
     * @param subject stable user identifier ({@code sub})
     * @param username display name ({@code preferred_username}); informational only
     * @param roles IDENTIVYR roles granted by the token
     * @param authenticationLevel authentication context class ({@code acr}); {@code mfa} when accepted
     * @param authenticatedAt time of the interactive login ({@code auth_time}), if present
     * @param expiresAt expiry of the access token
     */
    public record AdminSession(
            String subject,
            String username,
            List<String> roles,
            String authenticationLevel,
            Instant authenticatedAt,
            Instant expiresAt) {
    }
}
