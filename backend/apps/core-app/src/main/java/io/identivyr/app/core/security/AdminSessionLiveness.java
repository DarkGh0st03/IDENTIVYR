package io.identivyr.app.core.security;

import io.identivyr.platform.security.IdentityProviderChannel;
import java.io.IOException;
import java.io.InputStream;
import java.net.HttpURLConnection;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.EnumSet;
import java.util.Set;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.security.oauth2.jwt.Jwt;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

/**
 * Confirms with the IdP, at the moment of an administrative mutation, that the caller's session and
 * account are still active and that the role is still granted (ADR-034 §3 requirement 2, M1.4a,
 * ADR-041).
 *
 * <p>A signed access token alone stays valid until it expires (ADR-034 §3, R03): after sign-out, after
 * the account is disabled, after the role is removed. For a mutation that is not enough. This calls
 * the IdP's userinfo endpoint with the caller's own token (no credential of the core is involved):
 * Keycloak answers {@code 401} once the session is gone or the account disabled, and returns the
 * current client roles otherwise. The answer must name the token's subject, and its roles must still permit a mutation.
 *
 * <p>Fails closed: an unreachable IdP, a timeout, a redirect, an unexpected status, an oversized or
 * malformed answer all refuse the mutation. Nothing of the answer is logged or stored.
 */
public final class AdminSessionLiveness {

    private static final Logger LOG = LoggerFactory.getLogger(AdminSessionLiveness.class);
    private static final int MAX_BODY = 64 * 1024;
    private static final JsonMapper JSON = JsonMapper.builder().build();

    /** The outcome of the check. */
    public enum Result {
        /** Session and account active, role granted. */
        ACTIVE,
        /** The IdP no longer accepts the token: session ended or account disabled. */
        SESSION_NOT_ACTIVE,
        /** The session is active but its roles no longer permit a mutation. */
        ROLE_NOT_GRANTED,
        /** The session is active and has a role that acts, but by now the one that checks the ledger too (ADR-062). */
        ROLES_NOT_SEPARATED,
        /** The IdP could not be asked, or its answer is not usable. */
        UNAVAILABLE
    }

    private final URI userinfo;
    private final Duration timeout;
    private final IdentityProviderChannel channel;
    private final String audience;

    public AdminSessionLiveness(AdminStepUpProperties stepUp, AdminOidcProperties oidc, IdentityProviderChannel channel) {
        channel.require("identivyr.security.admin-step-up.userinfo-uri", stepUp.userinfoUri(), oidc.issuerUri());
        this.userinfo = stepUp.userinfoUri();
        this.timeout = stepUp.timeout();
        this.channel = channel;
        this.audience = oidc.audience();
    }

    public Result check(Jwt token) {
        HttpURLConnection connection = null;
        try {
            connection = channel.connection(userinfo, timeout);
            connection.setRequestProperty("Authorization", "Bearer " + token.getTokenValue());
            connection.setRequestProperty("Accept", "application/json");
            int status = connection.getResponseCode();
            if (status == 401 || status == 403) {
                return Result.SESSION_NOT_ACTIVE;
            }
            if (status != 200) {
                LOG.warn("Admin session liveness check failed closed: the IdP answered {}", status);
                return Result.UNAVAILABLE;
            }
            JsonNode info;
            try (InputStream in = connection.getInputStream()) {
                byte[] body = in.readNBytes(MAX_BODY + 1);
                if (body.length > MAX_BODY) {
                    LOG.warn("Admin session liveness check failed closed: oversized answer");
                    return Result.UNAVAILABLE;
                }
                info = JSON.readTree(new String(body, StandardCharsets.UTF_8));
            }
            if (info == null || !info.isObject() || !token.getSubject().equals(text(info.get("sub")))) {
                LOG.warn("Admin session liveness check failed closed: the answer does not name the token's subject");
                return Result.UNAVAILABLE;
            }
            Set<AdminRole> roles = EnumSet.noneOf(AdminRole.class);
            JsonNode granted = info.path("resource_access").path(audience).path("roles");
            if (granted.isArray()) {
                granted.forEach(name -> AdminRole.ofToken(text(name)).ifPresent(roles::add));
            }
            if (AdminRole.mayAct(roles)) {
                return Result.ACTIVE;
            }
            return AdminRole.anyActs(roles) ? Result.ROLES_NOT_SEPARATED : Result.ROLE_NOT_GRANTED;
        } catch (IOException | RuntimeException e) {
            channel.failed(e);
            LOG.warn("Admin session liveness check failed closed: {}", e.getClass().getSimpleName());
            return Result.UNAVAILABLE;
        } finally {
            if (connection != null) {
                connection.disconnect();
            }
        }
    }

    private static String text(JsonNode node) {
        return node != null && node.isString() ? node.asString() : null;
    }
}
