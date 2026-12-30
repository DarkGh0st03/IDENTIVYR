package io.identivyr.app.approvalauthority.web;

import io.identivyr.app.approvalauthority.operation.Person;
import io.identivyr.app.approvalauthority.operation.Refusal;
import io.identivyr.app.approvalauthority.operation.Refusal.Reason;
import io.identivyr.platform.security.IdentityProviderChannel;
import java.io.IOException;
import java.io.InputStream;
import java.net.HttpURLConnection;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Instant;
import java.util.Collection;
import java.util.EnumSet;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.security.oauth2.core.OAuth2AccessToken;
import org.springframework.security.oauth2.core.oidc.user.OidcUser;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

/**
 * Whether the signed-in person may take a decision now (ADR-052 §3), with the rules of ADR-041: an authentication with
 * MFA in the last minutes, then the identity provider confirms, at this moment, that the session and the account are
 * active and the role is still granted. Anything else, an unreachable identity provider included, is a refusal.
 *
 * <p>The access token is the one obtained with that authentication, on the server. It is never refreshed: when it ends,
 * the authentication is no longer recent either.
 */
final class DecisionAuthorization {

    private static final Logger LOG = LoggerFactory.getLogger(DecisionAuthorization.class);
    private static final int MAX_BODY = 64 * 1024;
    private static final Pattern NAME = Pattern.compile("[A-Za-z0-9._@-]{1,64}");
    private static final JsonMapper JSON = JsonMapper.builder().build();

    /** The roles of the authority's own client. A role makes a person eligible; it never replaces the other checks. */
    enum Role {
        REQUESTER("remediation-requester"), APPROVER("remediation-approver");

        final String claim;

        Role(String claim) {
            this.claim = claim;
        }
    }

    private final WebProperties properties;
    private final IdentityProviderChannel channel;
    private final Clock clock;

    DecisionAuthorization(WebProperties properties, IdentityProviderChannel channel, Clock clock) {
        // Every other address of the identity provider is made from this one.
        channel.require("identivyr.authority.web.issuer", properties.issuer(), properties.issuer());
        this.properties = properties;
        this.channel = channel;
        this.clock = clock;
    }

    /** Confirms the person for a decision that needs {@code role}. */
    Person confirm(OidcUser user, OAuth2AccessToken token, Role role) {
        if (!roles(user).contains(role)) {
            throw new Refusal(Reason.NOT_PERMITTED);
        }
        Instant now = clock.instant();
        Instant authenticated = user.getAuthenticatedAt();
        if (authenticated == null || !properties.requiredAcr().equals(user.getAuthenticationContextClass())
                || authenticated.isBefore(now.minus(properties.decisionMaxAge())) || token == null || token.getExpiresAt() == null
                || !now.isBefore(token.getExpiresAt())) {
            throw new Refusal(Reason.REAUTHENTICATE);
        }
        requireActive(user.getSubject(), token.getTokenValue(), role);
        // Counted from before the identity provider was asked: what it confirmed is at least that recent.
        Instant before = now.plus(properties.decisionLifetime());
        for (Instant end : new Instant[] {authenticated.plus(properties.decisionMaxAge()), token.getExpiresAt()}) {
            before = end.isBefore(before) ? end : before;
        }
        return new Person(user.getSubject(), name(user), authenticated, before);
    }

    /**
     * For halting and revoking only: they can only prevent an execution, so they need the role and the session, and work
     * while the identity provider is down.
     */
    Person withoutConfirmation(OidcUser user) {
        return new Person(user.getSubject(), name(user), user.getAuthenticatedAt(), Instant.MAX);
    }

    /** Whether the pages can still be read with this authentication. */
    boolean current(OidcUser user) {
        Instant authenticated = user.getAuthenticatedAt();
        return authenticated != null && clock.instant().isBefore(authenticated.plus(properties.sessionMaxAge()));
    }

    /** The roles granted at sign-in, from the identity provider's userinfo. */
    Set<Role> roles(OidcUser user) {
        Set<Role> roles = EnumSet.noneOf(Role.class);
        if (user.getUserInfo() != null && user.getUserInfo().getClaims().get("resource_access") instanceof Map<?, ?> access
                && access.get(properties.clientId()) instanceof Map<?, ?> client && client.get("roles") instanceof Collection<?> granted) {
            for (Role role : Role.values()) {
                if (granted.contains(role.claim)) {
                    roles.add(role);
                }
            }
        }
        return roles;
    }

    static String name(OidcUser user) {
        String name = user.getPreferredUsername();
        return name != null && NAME.matcher(name).matches() ? name : user.getSubject();
    }

    private void requireActive(String subject, String token, Role role) {
        HttpURLConnection connection = null;
        try {
            connection = channel.connection(URI.create(properties.endpoint("userinfo")), properties.timeout());
            connection.setRequestProperty("Authorization", "Bearer " + token);
            connection.setRequestProperty("Accept", "application/json");
            int status = connection.getResponseCode();
            if (status == 401 || status == 403) {
                throw new Refusal(Reason.REAUTHENTICATE);
            }
            JsonNode info = null;
            if (status == 200) {
                try (InputStream in = connection.getInputStream()) {
                    byte[] body = in.readNBytes(MAX_BODY + 1);
                    info = body.length > MAX_BODY ? null : JSON.readTree(new String(body, StandardCharsets.UTF_8));
                }
            }
            if (info == null || !info.path("sub").isString() || !subject.equals(info.path("sub").asString())) {
                LOG.warn("Decision refused: unusable answer of the identity provider (status {})", status);
                throw new Refusal(Reason.UNVERIFIABLE);
            }
            for (JsonNode granted : info.path("resource_access").path(properties.clientId()).path("roles")) {
                if (granted.isString() && role.claim.equals(granted.asString())) {
                    return;
                }
            }
            throw new Refusal(Reason.NOT_PERMITTED);
        } catch (IOException | tools.jackson.core.JacksonException e) {
            channel.failed(e);
            LOG.warn("Decision refused: the identity provider could not be asked ({})", e.getClass().getSimpleName());
            throw new Refusal(Reason.UNVERIFIABLE);
        } finally {
            if (connection != null) {
                connection.disconnect();
            }
        }
    }
}
