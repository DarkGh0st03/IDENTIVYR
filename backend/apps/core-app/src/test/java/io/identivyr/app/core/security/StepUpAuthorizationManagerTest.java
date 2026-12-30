package io.identivyr.app.core.security;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatIllegalArgumentException;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.net.URI;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.Arrays;
import java.util.List;
import java.util.Set;
import java.util.function.UnaryOperator;
import java.util.concurrent.atomic.AtomicReference;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.security.authentication.TestingAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationToken;
import org.springframework.security.web.access.intercept.RequestAuthorizationContext;

/** M1.4a, ADR-041: the step-up rule of the administrative mutation, case by case. */
class StepUpAuthorizationManagerTest {

    private static final Instant NOW = Instant.parse("2026-12-14T10:00:00Z");
    private static final AdminOidcProperties OIDC = new AdminOidcProperties(URI.create("https://idp.example.org/realms/a"),
            URI.create("https://idp.example.org/realms/a/certs"), "identivyr-core-api", Set.of("identivyr-admin-web"), "mfa",
            Duration.ofSeconds(30), null);
    private static final URI USERINFO = URI.create("https://idp.example.org/realms/a/protocol/openid-connect/userinfo");
    private static final AtomicReference<AdminSessionLiveness.Result> LIVENESS = new AtomicReference<>();
    private static final StepUpAuthorizationManager MANAGER = new StepUpAuthorizationManager(
            OIDC, new AdminStepUpProperties(Duration.ofMinutes(5), USERINFO, null, null),
            Clock.fixed(NOW, ZoneOffset.UTC), jwt -> LIVENESS.get());

    @BeforeEach
    void sessionActive() {
        LIVENESS.set(AdminSessionLiveness.Result.ACTIVE);
    }
    private static final RequestAuthorizationContext CONTEXT = new RequestAuthorizationContext(new MockHttpServletRequest());

    private static Authentication admin(UnaryOperator<Jwt.Builder> claims) {
        Jwt jwt = claims.apply(Jwt.withTokenValue("t").header("alg", "RS256").subject("s").claim("acr", "mfa")
                .claim("auth_time", NOW.minusSeconds(60))).build();
        return new JwtAuthenticationToken(jwt, List.of(new SimpleGrantedAuthority(AdminRole.PLATFORM_ADMIN.authority())));
    }

    private static boolean granted(Authentication authentication) {
        return MANAGER.authorize(() -> authentication, CONTEXT).isGranted();
    }

    @Test
    @DisplayName("Role and an authentication within the window: permitted, including at the window's edge and within the clock skew")
    void recentStepUpIsPermitted() {
        assertThat(granted(admin(c -> c))).isTrue();
        assertThat(granted(admin(c -> c.claim("auth_time", NOW.minus(Duration.ofMinutes(5)))))).isTrue();
        assertThat(granted(admin(c -> c.claim("auth_time", NOW.plusSeconds(20))))).isTrue();
        assertThat(granted(admin(c -> c.claim("auth_time", NOW.getEpochSecond() - 10)))).isTrue();
    }

    @Test
    @DisplayName("No role, or not a validated token: denied (403), whatever the authentication time")
    void withoutTheRoleIsDenied() {
        Jwt jwt = Jwt.withTokenValue("t").header("alg", "RS256").subject("s").claim("acr", "mfa").claim("auth_time", NOW).build();
        assertThat(granted(new JwtAuthenticationToken(jwt, List.of()))).isFalse();
        assertThat(granted(new JwtAuthenticationToken(jwt, List.of(new SimpleGrantedAuthority("ROLE_viewer"))))).isFalse();
        assertThat(granted(new TestingAuthenticationToken("s", "n/a", AdminRole.PLATFORM_ADMIN.authority()))).isFalse();
        assertThat(granted(null)).isFalse();
    }

    @Test
    @DisplayName("SR-006: the roles that act do, the others do not, and whoever checks the ledger never does")
    void whoeverChecksTheLedgerDoesNotAct() {
        assertThat(granted(with(AdminRole.PLATFORM_OPERATOR))).isTrue();
        assertThat(granted(with(AdminRole.PLATFORM_OPERATOR, AdminRole.PLATFORM_VIEWER))).isTrue();
        assertThat(granted(with(AdminRole.PLATFORM_VIEWER))).isFalse();
        // The IdP is not asked for any of these.
        LIVENESS.set(null);
        assertThat(granted(with(AdminRole.PLATFORM_AUDITOR))).isFalse();
        assertThat(granted(with(AdminRole.PLATFORM_AUDITOR, AdminRole.PLATFORM_VIEWER))).isFalse();
        for (AdminRole acting : List.of(AdminRole.PLATFORM_OPERATOR, AdminRole.PLATFORM_ADMIN)) {
            assertThatThrownBy(() -> granted(with(acting, AdminRole.PLATFORM_AUDITOR))).isInstanceOf(RolesNotSeparatedException.class);
            // Before the second factor is asked for: signing in anew would be of no use.
            assertThatThrownBy(() -> granted(with(c -> c.claim("auth_time", NOW.minus(Duration.ofHours(1))), acting, AdminRole.PLATFORM_AUDITOR)))
                    .isInstanceOf(RolesNotSeparatedException.class);
        }
    }

    private static Authentication with(AdminRole... roles) {
        return with(c -> c, roles);
    }

    private static Authentication with(UnaryOperator<Jwt.Builder> claims, AdminRole... roles) {
        return new JwtAuthenticationToken(((JwtAuthenticationToken) admin(claims)).getToken(),
                Arrays.stream(roles).map(r -> new SimpleGrantedAuthority(r.authority())).toList());
    }

    @Test
    @DisplayName("Old, missing, malformed or future authentication time, or another level: step-up required (401)")
    void staleOrUnprovenAuthenticationNeedsStepUp() {
        for (UnaryOperator<Jwt.Builder> claims : List.<UnaryOperator<Jwt.Builder>>of(
                c -> c.claim("auth_time", NOW.minus(Duration.ofMinutes(5)).minusSeconds(1)),
                c -> c.claims(m -> m.remove("auth_time")),
                c -> c.claim("auth_time", "recently"),
                c -> c.claim("auth_time", NOW.plusSeconds(31)),
                c -> c.claim("acr", "pwd"),
                c -> c.claims(m -> m.remove("acr")))) {
            assertThatThrownBy(() -> granted(admin(claims))).isInstanceOf(StepUpRequiredException.class);
        }
    }

    @Test
    @DisplayName("A recent step-up is not enough: the IdP must confirm the session (401), the role (403), or be reachable (503)")
    void sessionIsConfirmedWithTheIdp() {
        Authentication recent = admin(c -> c);
        LIVENESS.set(AdminSessionLiveness.Result.SESSION_NOT_ACTIVE);
        assertThatThrownBy(() -> granted(recent)).isInstanceOf(AdminSessionNotActiveException.class);
        LIVENESS.set(AdminSessionLiveness.Result.ROLE_NOT_GRANTED);
        assertThat(granted(recent)).isFalse();
        LIVENESS.set(AdminSessionLiveness.Result.ROLES_NOT_SEPARATED);
        assertThatThrownBy(() -> granted(recent)).isInstanceOf(RolesNotSeparatedException.class);
        LIVENESS.set(AdminSessionLiveness.Result.UNAVAILABLE);
        assertThatThrownBy(() -> granted(recent)).isInstanceOf(AdminSessionUnverifiableException.class);
        // The IdP is never asked for a request the token alone already refuses.
        LIVENESS.set(null);
        assertThatThrownBy(() -> granted(admin(c -> c.claim("auth_time", NOW.minus(Duration.ofHours(1))))))
                .isInstanceOf(StepUpRequiredException.class);
    }

    @Test
    @DisplayName("R02: a permitted request carries its decision, valid for the decision lifetime, the step-up window or the token, whichever ends first")
    void permittedRequestCarriesABoundedDecision() {
        MockHttpServletRequest request = new MockHttpServletRequest();
        RequestAuthorizationContext context = new RequestAuthorizationContext(request);
        // Authenticated a minute ago, token valid for an hour: the decision lifetime (10 s by default) ends first.
        assertThat(MANAGER.authorize(() -> admin(c -> c.expiresAt(NOW.plusSeconds(3600))), context).isGranted()).isTrue();
        assertThat(AdminAuthorizationDecision.of(request)).contains(new AdminAuthorizationDecision(NOW, NOW.plusSeconds(10)));
        // At the window's edge: the window ends first.
        MANAGER.authorize(() -> admin(c -> c.claim("auth_time", NOW.minus(Duration.ofMinutes(5)).plusSeconds(3))), context);
        assertThat(AdminAuthorizationDecision.of(request)).contains(new AdminAuthorizationDecision(NOW, NOW.plusSeconds(3)));
        // A token about to expire: the token ends first.
        MANAGER.authorize(() -> admin(c -> c.expiresAt(NOW.plusSeconds(2))), context);
        assertThat(AdminAuthorizationDecision.of(request)).contains(new AdminAuthorizationDecision(NOW, NOW.plusSeconds(2)));
    }

    @Test
    @DisplayName("R02: no decision is attached when the request is refused")
    void refusedRequestCarriesNoDecision() {
        for (AdminSessionLiveness.Result refusal : List.of(AdminSessionLiveness.Result.ROLE_NOT_GRANTED,
                AdminSessionLiveness.Result.ROLES_NOT_SEPARATED, AdminSessionLiveness.Result.SESSION_NOT_ACTIVE,
                AdminSessionLiveness.Result.UNAVAILABLE)) {
            LIVENESS.set(refusal);
            MockHttpServletRequest request = new MockHttpServletRequest();
            try {
                MANAGER.authorize(() -> admin(c -> c), new RequestAuthorizationContext(request));
            } catch (RuntimeException refused) {
                // 401, 403 or 503: refused all the same
            }
            assertThat(AdminAuthorizationDecision.of(request)).as(refusal.name()).isEmpty();
        }
    }

    @Test
    @DisplayName("R02: the decision lifetime is bounded: 1 to 60 seconds, 10 seconds by default")
    void decisionLifetimeIsBounded() {
        assertThat(new AdminStepUpProperties(null, USERINFO, null, null).decisionLifetime()).isEqualTo(Duration.ofSeconds(10));
        assertThatIllegalArgumentException().isThrownBy(() -> new AdminStepUpProperties(null, USERINFO, null, Duration.ofMillis(999)));
        assertThatIllegalArgumentException().isThrownBy(() -> new AdminStepUpProperties(null, USERINFO, null, Duration.ofSeconds(61)));
        assertThat(new AdminStepUpProperties(null, USERINFO, null, Duration.ofSeconds(60)).decisionLifetime())
                .isEqualTo(Duration.ofSeconds(60));
    }

    @Test
    @DisplayName("Session refusals: 401 invalid_token, or 503 when the IdP cannot confirm")
    void sessionRefusalResponses() {
        var ended = new MockHttpServletResponse();
        new AdminApiErrorResponses().handle(new MockHttpServletRequest(), ended, new AdminSessionNotActiveException());
        assertThat(ended.getStatus()).isEqualTo(401);
        assertThat(ended.getHeader("WWW-Authenticate")).isEqualTo("Bearer realm=\"identivyr-admin-api\", error=\"invalid_token\"");
        var unverifiable = new MockHttpServletResponse();
        new AdminApiErrorResponses().handle(new MockHttpServletRequest(), unverifiable, new AdminSessionUnverifiableException());
        assertThat(unverifiable.getStatus()).isEqualTo(503);
    }

    @Test
    @DisplayName("The challenge names the required level and window (RFC 9470)")
    void challengeNamesLevelAndWindow() {
        var response = new MockHttpServletResponse();
        new AdminApiErrorResponses().handle(new MockHttpServletRequest(), response,
                new StepUpRequiredException("mfa", Duration.ofMinutes(5)));
        assertThat(response.getStatus()).isEqualTo(401);
        assertThat(response.getHeader("WWW-Authenticate")).isEqualTo("Bearer realm=\"identivyr-admin-api\","
                + " error=\"insufficient_user_authentication\", acr_values=\"mfa\", max_age=\"300\"");
    }

    @Test
    @DisplayName("The window is bounded: 1 second to 15 minutes, 5 minutes by default")
    void windowIsBounded() {
        assertThat(new AdminStepUpProperties(null, USERINFO, null, null).maxAge()).isEqualTo(Duration.ofMinutes(5));
        assertThatIllegalArgumentException().isThrownBy(() -> new AdminStepUpProperties(Duration.ZERO, USERINFO, null, null));
        assertThatIllegalArgumentException().isThrownBy(() -> new AdminStepUpProperties(Duration.ofMinutes(16), USERINFO, null, null));
        assertThat(new AdminStepUpProperties(Duration.ofMinutes(15), USERINFO, null, null).maxAge()).isEqualTo(Duration.ofMinutes(15));
    }

    @Test
    @DisplayName("The userinfo endpoint must be https, or http on loopback, without user info or query")
    void userinfoEndpointIsTrusted() {
        for (String uri : List.of("http://idp.example.org/userinfo", "https://u@idp.example.org/userinfo",
                "https://idp.example.org/userinfo?x=1", "/userinfo")) {
            assertThatIllegalArgumentException().as(uri).isThrownBy(() -> new AdminStepUpProperties(null, URI.create(uri), null, null));
        }
        assertThatIllegalArgumentException().isThrownBy(() -> new AdminStepUpProperties(null, null, null, null));
        assertThat(new AdminStepUpProperties(null, URI.create("http://127.0.0.1:8180/userinfo"), null, null).timeout())
                .isEqualTo(Duration.ofSeconds(5));
    }
}
