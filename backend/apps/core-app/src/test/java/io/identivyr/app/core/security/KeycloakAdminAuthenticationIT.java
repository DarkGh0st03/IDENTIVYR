package io.identivyr.app.core.security;

import static io.identivyr.app.core.security.AdminApiTokenValidationIT.assertRejected;
import static org.assertj.core.api.Assertions.assertThat;

import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Clock;
import java.time.Duration;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.regex.Pattern;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.MethodOrderer;
import org.junit.jupiter.api.Order;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestMethodOrder;
import org.junit.jupiter.api.extension.ExtendWith;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.system.CapturedOutput;
import org.springframework.boot.test.system.OutputCaptureExtension;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import io.identivyr.app.core.persistence.PlatformTestDatabase;
import org.testcontainers.containers.GenericContainer;
import org.testcontainers.containers.wait.strategy.Wait;
import org.testcontainers.utility.DockerImageName;
import org.testcontainers.utility.MountableFile;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;
import tools.jackson.databind.node.ArrayNode;
import tools.jackson.databind.node.ObjectNode;

/**
 * End-to-end administrative authentication against a real admin Keycloak (E-03a, SR-001–SR-004).
 *
 * <p>The container uses the image pinned in {@code infra/admin-plane/compose.yaml} and imports the
 * same realm file, so the tested configuration is the deployed one. Users are created per run with
 * random passwords and TOTP secrets. Tokens are obtained through the real browser flow with PKCE
 * and TOTP, then presented to the core runtime started by this test.
 *
 * <p>Docker is required. The test fails rather than skips without it, so CI cannot pass silently
 * without real-IdP coverage.
 */
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
@ExtendWith(OutputCaptureExtension.class)
@TestMethodOrder(MethodOrderer.OrderAnnotation.class)
class KeycloakAdminAuthenticationIT {

    private static final String REALM = "identivyr-admin";
    private static final String WEB_CLIENT = "identivyr-admin-web";
    private static final String NO_AUDIENCE_CLIENT = "idv-it-no-audience";
    private static final String SESSION = "/api/v1/admin/session";
    private static final String CHALLENGE = "Bearer realm=\"identivyr-admin-api\"";
    private static final String INVALID_TOKEN = CHALLENGE + ", error=\"invalid_token\"";
    private static final String INSUFFICIENT_SCOPE = CHALLENGE + ", error=\"insufficient_scope\"";
    private static final JsonMapper JSON = JsonMapper.builder().build();
    private static final Duration STEP_UP_MAX_AGE = Duration.ofSeconds(20);
    private static final HttpClient HTTP = HttpClient.newBuilder()
            .connectTimeout(Duration.ofSeconds(10))
            .followRedirects(HttpClient.Redirect.NEVER)
            .build();

    private static final Path REPOSITORY = repositoryRoot();
    private static final String BOOTSTRAP_ADMIN = "it-bootstrap-admin";
    private static final String BOOTSTRAP_PASSWORD = KeycloakBrowserLogin.randomToken(24);
    /** Temporary password of the realm's initial administrator, as admin-plane.sh bootstrap generates it. */
    private static final String INITIAL_ADMIN_PASSWORD = KeycloakBrowserLogin.randomToken(24);
    private static final String INITIAL_ADMIN_NEW_PASSWORD = KeycloakBrowserLogin.randomToken(24);
    private static final List<String> SECRETS = new ArrayList<>(List.of(
            BOOTSTRAP_PASSWORD, INITIAL_ADMIN_PASSWORD, INITIAL_ADMIN_NEW_PASSWORD));

    @SuppressWarnings("resource") // Stopped in @AfterAll; Testcontainers also reaps it.
    private static final GenericContainer<?> KEYCLOAK = new GenericContainer<>(keycloakImage())
            .withExposedPorts(8080, 9000)
            .withEnv("KC_HTTP_ENABLED", "true")
            .withEnv("KC_HOSTNAME_STRICT", "false")
            .withEnv("KC_HEALTH_ENABLED", "true")
            .withEnv("KC_FEATURES_DISABLED", "impersonation,kerberos,device-flow,ciba")
            // Test-only master administrator in a throwaway container, used to create test users.
            .withEnv("KC_BOOTSTRAP_ADMIN_USERNAME", BOOTSTRAP_ADMIN)
            .withEnv("KC_BOOTSTRAP_ADMIN_PASSWORD", BOOTSTRAP_PASSWORD)
            .withEnv("IDV_INITIAL_ADMIN_PASSWORD", INITIAL_ADMIN_PASSWORD)
            // The rest of the realm file, not used by the core (ADR-052).
            .withEnv("IDV_INITIAL_APPROVER_PASSWORD", KeycloakBrowserLogin.randomToken(24))
            .withEnv("IDV_APPROVAL_CLIENT_SECRET", KeycloakBrowserLogin.randomToken(24))
            .withEnv("IDV_INITIAL_AUDITOR_PASSWORD", KeycloakBrowserLogin.randomToken(24))
            .withEnv("IDV_EVENTS_CLIENT_SECRET", KeycloakBrowserLogin.randomToken(24))
            .withCopyFileToContainer(
                    MountableFile.forHostPath(REPOSITORY.resolve("infra/admin-plane/keycloak/import/identivyr-admin-realm.json")),
                    "/opt/keycloak/data/import/identivyr-admin-realm.json")
            .withCommand("start", "--import-realm")
            .waitingFor(Wait.forHttp("/health/ready").forPort(9000).withStartupTimeout(Duration.ofMinutes(5)));

    private static TestUser admin;
    private static TestUser adminForOtherClient;
    private static TestUser viewer;
    private static TestUser adminWithoutOtp;
    private static TestUser adminWrongOtp;
    private static TestUser adminForLogging;
    private static TestUser adminForLogout;
    private static TestUser adminForDisable;
    private static TestUser adminForRoleRemoval;
    private static TestUser adminForStepUp;
    private static final Map<String, TestUser> BY_ROLE = new java.util.TreeMap<>();
    private static TestUser adminRevokedByLogout;
    private static TestUser adminRevokedByDisable;
    private static TestUser adminRevokedByRoleRemoval;
    private static String adminAccessToken;

    static {
        KEYCLOAK.start();
        try {
            createTestFixtures();
        } catch (Exception e) {
            throw new IllegalStateException("Could not prepare the Keycloak test realm", e);
        }
    }

    @Value("${local.server.port}")
    private int port;

    @DynamicPropertySource
    static void trustTestKeycloak(DynamicPropertyRegistry registry) {
        PlatformTestDatabase.shared().register(registry);
        registry.add("identivyr.security.admin-oidc.issuer-uri", () -> realmUri().toString());
        // M1.4a: a short step-up window, so that the test can let it expire.
        registry.add("identivyr.security.admin-step-up.max-age", () -> STEP_UP_MAX_AGE.toSeconds() + "s");
    }

    @AfterAll
    static void stopKeycloak() {
        KEYCLOAK.stop();
    }

    // --- Authentication with MFA (SR-001, SR-002, SR-003) -------------------------------------

    @Test
    @Order(1)
    @DisplayName("E-03a/SR-001/SR-002/SR-003: admin logs in with password and TOTP via PKCE; the core accepts the token")
    void adminWithMfaIsAuthenticatedAndAuthorized() throws Exception {
        JsonNode claims = claims(adminToken());

        assertThat(claims.get("iss").asString()).isEqualTo(realmUri().toString());
        assertThat(claims.get("acr").asString()).isEqualTo("mfa");
        assertThat(claims.get("azp").asString()).isEqualTo(WEB_CLIENT);
        assertThat(claims.get("typ").asString()).isEqualTo("Bearer");
        assertThat(claims.get("aud").toString()).contains("identivyr-core-api");
        assertThat(claims.has("realm_access")).as("fullScopeAllowed=false: no realm roles").isFalse();

        var response = callSession(adminToken());

        assertThat(response.statusCode()).isEqualTo(200);
        assertThat(response.body())
                .contains("\"username\":\"" + admin.username() + "\"")
                .contains("\"roles\":[\"platform-admin\"]")
                .contains("\"authenticationLevel\":\"mfa\"");

        // M0.3, SR-029/SR-031: the operation is in the evidence ledger, attributed to the Keycloak
        // subject of the MFA-authenticated administrator, without the username (SR-028).
        String recorded = PlatformTestDatabase.shared().superuser("SELECT actor_type || ' ' || actor_id || ' ' || outcome "
                + "FROM identivyr.ledger_event WHERE event_type = 'admin.session.read' ORDER BY sequence DESC LIMIT 1");
        assertThat(recorded).isEqualTo("HUMAN " + claims.get("sub").asString() + " SUCCESS");
        assertThat(PlatformTestDatabase.shared().superuser("SELECT count(*) FROM identivyr.ledger_event WHERE actor_id = '"
                + admin.username() + "' OR payload LIKE '%" + admin.username() + "%'")).isEqualTo("0");
    }

    @Test
    @Order(2)
    @DisplayName("SR-003: password alone does not complete the login; TOTP enrolment is forced and no code is issued")
    void passwordAloneDoesNotCompleteLogin() throws Exception {
        var result = new KeycloakBrowserLogin(realmUri())
                .login(WEB_CLIENT, adminWithoutOtp.username(), adminWithoutOtp.password(), () -> {
                    throw new AssertionError("OTP form must not be offered before enrolment");
                });

        assertThat(result.tokens()).isEmpty();
        assertThat(result.lastStatus()).isEqualTo(302);
        assertThat(result.lastLocation()).contains("/login-actions/required-action").contains("CONFIGURE_TOTP");
    }

    @Test
    @Order(3)
    @DisplayName("SR-003: a wrong TOTP code does not complete the login")
    void wrongTotpIsRejected() throws Exception {
        String correct = Totp.code(adminWrongOtp.otpSecret(), Clock.systemUTC());
        String wrong = String.format("%06d", (Integer.parseInt(correct) + 1) % 1_000_000);

        var result = new KeycloakBrowserLogin(realmUri())
                .login(WEB_CLIENT, adminWrongOtp.username(), adminWrongOtp.password(), () -> wrong);

        assertThat(result.tokens()).isEmpty();
        assertThat(KeycloakBrowserLogin.formAction(result.lastPage(), "kc-otp-login-form")).isPresent();
    }

    @Test
    @Order(4)
    @DisplayName("SR-001/SR-003: the initial administrator must change the password and enrol TOTP")
    void initialAdministratorHasFirstLoginActions() throws Exception {
        JsonNode user = adminGet("/realms/" + REALM + "/users?exact=true&username=idv-admin").get(0);

        assertThat(user.get("requiredActions").toString()).contains("UPDATE_PASSWORD").contains("CONFIGURE_TOTP");
    }

    @Test
    @Order(5)
    @DisplayName("SR-001/SR-002: deployed realm and client settings match the declared security configuration")
    void realmSecurityConfigurationIsAsDeclared() throws Exception {
        JsonNode realm = adminGet("/realms/" + REALM);
        assertThat(realm.get("bruteForceProtected").asBoolean()).isTrue();
        assertThat(realm.get("registrationAllowed").asBoolean()).isFalse();
        assertThat(realm.get("browserFlow").asString()).isEqualTo("identivyr admin browser");
        assertThat(realm.get("accessTokenLifespan").asInt()).isEqualTo(300);

        JsonNode client = adminGet("/realms/" + REALM + "/clients?clientId=" + WEB_CLIENT).get(0);
        assertThat(client.get("publicClient").asBoolean()).isTrue();
        assertThat(client.get("standardFlowEnabled").asBoolean()).isTrue();
        assertThat(client.get("implicitFlowEnabled").asBoolean()).isFalse();
        assertThat(client.get("directAccessGrantsEnabled").asBoolean()).isFalse();
        assertThat(client.get("serviceAccountsEnabled").asBoolean()).isFalse();
        assertThat(client.get("fullScopeAllowed").asBoolean()).isFalse();
        assertThat(client.get("redirectUris").toString()).isEqualTo("[\"http://localhost:4200/\"]");
        assertThat(client.get("attributes").get("pkce.code.challenge.method").asString()).isEqualTo("S256");
        assertThat(client.get("attributes").get("minimum.acr.value").asString()).isEqualTo("mfa");
    }

    @Test
    @Order(6)
    @DisplayName("R04/SR-001/SR-003: the initial administrator's complete first login, from the realm import to a token the core accepts")
    void initialAdministratorFirstLogin() throws Exception {
        // The temporary password is offered again as the new password first: Keycloak must refuse it.
        var newPasswords = new ArrayDeque<>(List.of(INITIAL_ADMIN_PASSWORD, INITIAL_ADMIN_NEW_PASSWORD));

        var firstLogin = new KeycloakBrowserLogin(realmUri())
                .firstLogin(WEB_CLIENT, "idv-admin", INITIAL_ADMIN_PASSWORD, newPasswords);
        if (firstLogin.totpSecret() != null) {
            SECRETS.add(firstLogin.totpSecret());
        }

        // Required actions: TOTP enrolment and a password change, the temporary password refused.
        assertThat(firstLogin.pages()).containsExactly("CONFIGURE_TOTP", "UPDATE_PASSWORD", "UPDATE_PASSWORD");
        assertThat(newPasswords).isEmpty();
        // No authorization code while the actions were pending: a silent authorization request
        // with the same browser cookies was answered login_required.
        assertThat(firstLogin.silentAuthorizationDuringActions())
                .startsWith("302 " + KeycloakBrowserLogin.REDIRECT_URI)
                .contains("error=login_required")
                .doesNotContain("code=");
        // Only after the last action: the code, the token, and acceptance by the core.
        String token = firstLogin.result().accessToken();
        JsonNode claims = claims(token);
        assertThat(claims.get("preferred_username").asString()).isEqualTo("idv-admin");
        assertThat(claims.get("acr").asString()).isEqualTo("mfa");
        var session = callSession(token);
        assertThat(session.statusCode()).isEqualTo(200);
        assertThat(session.body()).contains("\"username\":\"idv-admin\"").contains("\"roles\":[\"platform-operator\"]");

        JsonNode user = adminGet("/realms/" + REALM + "/users?exact=true&username=idv-admin").get(0);
        assertThat(user.get("requiredActions").size()).isZero();

        // The temporary password no longer works.
        var withTemporary = new KeycloakBrowserLogin(realmUri()).login(WEB_CLIENT, "idv-admin", INITIAL_ADMIN_PASSWORD,
                () -> {
                    throw new AssertionError("OTP form must not be reached with the temporary password");
                });
        assertThat(withTemporary.tokens()).isEmpty();
        assertThat(KeycloakBrowserLogin.formAction(withTemporary.lastPage(), "kc-form-login")).isPresent();

        // The new password with the enrolled TOTP device does (code of the next period: codes are single use).
        String again = new KeycloakBrowserLogin(realmUri()).login(WEB_CLIENT, "idv-admin", INITIAL_ADMIN_NEW_PASSWORD,
                () -> Totp.code(firstLogin.totpSecret(), Clock.offset(Clock.systemUTC(), Duration.ofSeconds(30))))
                .accessToken();
        assertThat(callSession(again).statusCode()).isEqualTo(200);
    }

    // --- Rejections (ST01, ST02, SR-004) ------------------------------------------------------

    @Test
    @Order(10)
    @DisplayName("ST01/R01: request without a token is rejected with 401 and a Bearer challenge")
    void missingTokenIsRejected() throws Exception {
        assertRejected(send(SESSION, null), 401, CHALLENGE);
    }

    @Test
    @Order(11)
    @DisplayName("ST02: a real MFA token issued to a client without the core API audience is rejected")
    void tokenWithoutCoreAudienceIsRejected() throws Exception {
        String token = new KeycloakBrowserLogin(realmUri())
                .login(NO_AUDIENCE_CLIENT, adminForOtherClient.username(), adminForOtherClient.password(),
                        () -> Totp.code(adminForOtherClient.otpSecret(), Clock.systemUTC()))
                .accessToken();
        JsonNode claims = claims(token);

        assertThat(claims.get("acr").asString()).isEqualTo("mfa");
        assertThat(String.valueOf(claims.get("aud"))).doesNotContain("identivyr-core-api");
        assertRejected(callSession(token), 401, INVALID_TOKEN);
    }

    @Test
    @Order(12)
    @DisplayName("Wrong issuer: a real token from the master realm is rejected")
    void tokenFromAnotherRealmIsRejected() throws Exception {
        assertRejected(callSession(masterAdminToken()), 401, INVALID_TOKEN);
    }

    @Test
    @Order(13)
    @DisplayName("Invalid signature: a real token with an altered signature is rejected")
    void tamperedSignatureIsRejected() throws Exception {
        String token = adminToken();
        int index = token.lastIndexOf('.') + 10;
        char replacement = token.charAt(index) == 'A' ? 'B' : 'A';
        String tampered = token.substring(0, index) + replacement + token.substring(index + 1);

        assertRejected(callSession(tampered), 401, INVALID_TOKEN);
    }

    @Test
    @Order(14)
    @DisplayName("Invalid signature: a real token with an altered payload is rejected")
    void tamperedPayloadIsRejected() throws Exception {
        String[] parts = adminToken().split("\\.");
        ObjectNode payload = (ObjectNode) claims(adminToken());
        payload.put("sub", "someone-else");
        String forged = parts[0] + "." + Base64.getUrlEncoder().withoutPadding()
                .encodeToString(payload.toString().getBytes(StandardCharsets.UTF_8)) + "." + parts[2];

        assertRejected(callSession(forged), 401, INVALID_TOKEN);
    }

    @Test
    @Order(15)
    @DisplayName("SR-004: an MFA-authenticated user without platform-admin is forbidden (403)")
    void userWithoutAdminRoleIsForbidden() throws Exception {
        String token = new KeycloakBrowserLogin(realmUri())
                .login(WEB_CLIENT, viewer.username(), viewer.password(),
                        () -> Totp.code(viewer.otpSecret(), Clock.systemUTC()))
                .accessToken();

        assertThat(claims(token).get("acr").asString()).isEqualTo("mfa");
        assertRejected(callSession(token), 403, INSUFFICIENT_SCOPE);
    }

    @Test
    @Order(16)
    @DisplayName("SR-004: a real admin token opens no other API path and no actuator endpoint")
    void adminTokenOpensNothingElse() throws Exception {
        assertRejected(send("/api/v1/admin/users", adminToken()), 403, INSUFFICIENT_SCOPE);
        var actuator = send("/actuator/env", adminToken());
        assertThat(actuator.statusCode()).isEqualTo(401);
        assertThat(actuator.headers().firstValue("WWW-Authenticate")).as("M0.1 baseline outside /api").isEmpty();
    }

    // --- Residual validity of issued tokens (R03) ---------------------------------------------

    @Test
    @Order(30)
    @DisplayName("R03: after logout the refresh token is dead, but the issued access token is accepted until it expires")
    void logoutEndsRefreshButNotTheIssuedAccessToken() throws Exception {
        JsonNode tokens = mfaTokens(adminForLogout);
        String access = tokens.get("access_token").asString();
        String refresh = tokens.get("refresh_token").asString();

        // As the console does on sign-out: revoke the refresh token, which also ends the SSO session.
        var revoked = post(realmUri() + "/protocol/openid-connect/revoke", Map.of(
                "client_id", WEB_CLIENT, "token", refresh, "token_type_hint", "refresh_token"), null);
        assertThat(revoked.statusCode()).isEqualTo(200);

        assertThat(refresh(refresh).statusCode()).isEqualTo(400);
        assertThat(userSessions(adminForLogout)).isZero();
        assertThat(callSession(access).statusCode()).as("stateless validation: no revocation check").isEqualTo(200);
    }

    @Test
    @Order(31)
    @DisplayName("R03: after the account is disabled the refresh token is refused, but the issued access token is accepted until it expires")
    void disabledAccountCannotRefreshButIssuedAccessTokenRemainsValid() throws Exception {
        JsonNode tokens = mfaTokens(adminForDisable);

        updateUser(adminForDisable, user -> user.put("enabled", false));

        assertThat(refresh(tokens.get("refresh_token").asString()).statusCode()).isEqualTo(400);
        assertThat(callSession(tokens.get("access_token").asString()).statusCode()).isEqualTo(200);
    }

    @Test
    @Order(32)
    @DisplayName("R03: after role removal the issued access token keeps the role until it expires; a refreshed token loses it")
    void roleRemovalTakesEffectAtTheNextRefresh() throws Exception {
        JsonNode tokens = mfaTokens(adminForRoleRemoval);

        removeClientRole(adminForRoleRemoval, "identivyr-core-api", "platform-admin");

        assertThat(callSession(tokens.get("access_token").asString()).statusCode()).isEqualTo(200);
        var refreshed = refresh(tokens.get("refresh_token").asString());
        assertThat(refreshed.statusCode()).as(refreshed.body()).isEqualTo(200);
        String newAccess = JSON.readTree(refreshed.body()).get("access_token").asString();
        assertThat(claims(newAccess).get("acr").asString()).isEqualTo("mfa");
        assertRejected(callSession(newAccess), 403, INSUFFICIENT_SCOPE);
    }

    // --- M1.4a: step-up for the administrative mutation ----------------------------------------

    @Test
    @Order(80)
    @DisplayName("M1.4a/ADR-041: run abandonment needs a recent step-up; Keycloak proves it with auth_time; an old session is challenged (RFC 9470) and re-authentication satisfies it")
    void abandonmentRequiresRecentStepUpAuthentication() throws Exception {
        String path = "/api/v1/admin/observation-runs/" + java.util.UUID.randomUUID() + "/abandonment";
        var browser = new KeycloakBrowserLogin(realmUri());
        String first = browser.login(WEB_CLIENT, adminForStepUp.username(), adminForStepUp.password(),
                () -> Totp.code(adminForStepUp.otpSecret(), Clock.systemUTC())).accessToken();
        long authenticatedAt = claims(first).get("auth_time").asLong();
        assertThat(claims(first).get("acr").asString()).isEqualTo("mfa");
        // Recent password and TOTP: the request reaches the operation (the run does not exist: 404).
        assertThat(postAdmin(path, first).statusCode()).isEqualTo(404);

        // Same token, still valid, but the authentication is older than the step-up window.
        long waitUntil = (authenticatedAt + STEP_UP_MAX_AGE.toSeconds() + 2) * 1000;
        Thread.sleep(Math.max(0, waitUntil - System.currentTimeMillis()));
        assertThat(claims(first).get("exp").asLong() * 1000).isGreaterThan(System.currentTimeMillis());
        var challenged = postAdmin(path, first);
        assertThat(challenged.statusCode()).isEqualTo(401);
        assertThat(challenged.headers().firstValue("WWW-Authenticate")).hasValue(CHALLENGE
                + ", error=\"insufficient_user_authentication\", acr_values=\"mfa\", max_age=\"" + STEP_UP_MAX_AGE.toSeconds() + "\"");
        // The session cookie alone is not a step-up: with max_age, Keycloak asks for the password and TOTP again.
        var stepUp = browser.authorize(WEB_CLIENT, Map.of("max_age", Long.toString(STEP_UP_MAX_AGE.toSeconds()),
                        "acr_values", "mfa"), adminForStepUp.username(), adminForStepUp.password(),
                () -> Totp.code(adminForStepUp.otpSecret(), Clock.offset(Clock.systemUTC(), Duration.ofSeconds(30))));
        assertThat(stepUp.pages()).containsExactly("PASSWORD", "OTP");
        String second = stepUp.result().accessToken();
        assertThat(claims(second).get("auth_time").asLong()).isGreaterThan(authenticatedAt);
        assertThat(postAdmin(path, second).statusCode()).isEqualTo(404);
    }

    @Test
    @Order(81)
    @DisplayName("M1.4a/ADR-034 §3.2: after sign-out, disabling or role removal, an issued token still reads (R03) but can no longer abandon a run")
    void revocationAppliesToEveryLaterMutation() throws Exception {
        String path = "/api/v1/admin/observation-runs/" + java.util.UUID.randomUUID() + "/abandonment";
        for (var entry : List.of(Map.entry("sign-out", adminRevokedByLogout), Map.entry("disable", adminRevokedByDisable),
                Map.entry("role removal", adminRevokedByRoleRemoval))) {
            JsonNode tokens = mfaTokens(entry.getValue());
            String access = tokens.get("access_token").asString();
            // Before: recent MFA, live session, role granted: the request reaches the operation (unknown run: 404).
            assertThat(postAdmin(path, access).statusCode()).as(entry.getKey()).isEqualTo(404);
            switch (entry.getKey()) {
                case "sign-out" -> assertThat(post(realmUri() + "/protocol/openid-connect/revoke", Map.of("client_id", WEB_CLIENT,
                        "token", tokens.get("refresh_token").asString(), "token_type_hint", "refresh_token"), null).statusCode())
                        .isEqualTo(200);
                case "disable" -> updateUser(entry.getValue(), user -> user.put("enabled", false));
                default -> removeClientRole(entry.getValue(), "identivyr-core-api", "platform-admin");
            }
            // The same token, still valid by signature and time: reads still work (stateless, R03) ...
            assertThat(callSession(access).statusCode()).as(entry.getKey()).isEqualTo(200);
            // ... but the mutation asks the IdP, which no longer confirms the session or the role.
            var refused = postAdmin(path, access);
            if (entry.getKey().equals("role removal")) {
                assertRejected(refused, 403, INSUFFICIENT_SCOPE);
                assertThat(lastDenialReason(access)).isEqualTo("none");
            } else {
                assertRejected(refused, 401, INVALID_TOKEN);
            }
        }
    }

    @Test
    @Order(82)
    @DisplayName("SR-005, SR-006: the three roles of the realm, with their real tokens; an operator who becomes an auditor stops acting at once, and the ledger says why")
    void theThreeRolesOfTheRealm() throws Exception {
        String abandon = "/api/v1/admin/observation-runs/" + java.util.UUID.randomUUID() + "/abandonment";
        String ledger = "/api/v1/admin/audit-events";
        String sources = "/api/v1/admin/projection/sources";
        Map<String, List<Integer>> expected = Map.of(
                "platform-viewer", List.of(200, 200, 403, 403),
                "platform-operator", List.of(200, 200, 403, 404), // the run does not exist: the request got through
                "platform-auditor", List.of(200, 403, 200, 403));
        for (var e : BY_ROLE.entrySet()) {
            String access = mfaTokens(e.getValue()).get("access_token").asString();
            assertThat(callSession(access).body()).contains("\"roles\":[\"" + e.getKey() + "\"]");
            assertThat(List.of(callSession(access).statusCode(), send(sources, access).statusCode(), send(ledger, access).statusCode(),
                    postAdmin(abandon, access).statusCode())).as(e.getKey()).isEqualTo(expected.get(e.getKey()));
            if (e.getKey().equals("platform-operator")) {
                clientRole("POST", e.getValue(), "identivyr-core-api", "platform-auditor");
                assertRejected(postAdmin(abandon, access), 403, INSUFFICIENT_SCOPE);
                assertThat(lastDenialReason(access)).as("the ledger says why, for the token issued earlier too").isEqualTo("roles-not-separated");
                assertThat(send(ledger, access).statusCode()).as("the token issued earlier does not read the ledger").isEqualTo(403);
            }
        }
    }

    /** The reason of the last refusal that the ledger holds for the person of this token. */
    private static String lastDenialReason(String token) throws Exception {
        return PlatformTestDatabase.shared().superuser("SELECT coalesce(payload::json ->> 'reason', 'none') FROM identivyr.ledger_event"
                + " WHERE event_type = 'admin.access.denied' AND actor_id = '" + claims(token).get("sub").asString() + "' ORDER BY sequence DESC LIMIT 1");
    }

    private HttpResponse<String> postAdmin(String path, String token) throws IOException, InterruptedException {
        var request = HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + port + path))
                .header("Authorization", "Bearer " + token).POST(HttpRequest.BodyPublishers.noBody());
        return HTTP.send(request.build(), HttpResponse.BodyHandlers.ofString());
    }

    // --- ST25 ---------------------------------------------------------------------------------

    @Test
    @Order(90)
    @DisplayName("ST25: tokens, passwords and TOTP secrets are not written to the core's logs")
    void coreDoesNotLogSecrets(CapturedOutput output) throws Exception {
        var result = new KeycloakBrowserLogin(realmUri())
                .login(WEB_CLIENT, adminForLogging.username(), adminForLogging.password(),
                        () -> Totp.code(adminForLogging.otpSecret(), Clock.systemUTC()));
        String token = result.accessToken();
        callSession(token);
        callSession(token.substring(0, token.length() - 4) + "AAAA");

        assertThat(output.getAll())
                .doesNotContain(token)
                .doesNotContain(token.substring(token.lastIndexOf('.') + 1))
                .doesNotContain(result.tokens().orElseThrow().get("refresh_token").asString())
                .doesNotContain(adminForLogging.password())
                .doesNotContain(adminForLogging.otpSecret());
    }

    @Test
    @Order(91)
    @DisplayName("ST25: Keycloak does not log passwords or TOTP secrets")
    void keycloakDoesNotLogSecrets() {
        String logs = KEYCLOAK.getLogs();

        assertThat(logs).isNotBlank();
        for (String secret : SECRETS) {
            assertThat(logs).doesNotContain(secret);
        }
    }

    // --- MFA verified by the core itself, not only by the IdP (SR-003) ------------------------

    @Test
    @Order(100)
    @DisplayName("SR-003: a real password-only token for the admin client is rejected by the core")
    void passwordOnlyTokenIsRejectedByTheCore() throws Exception {
        // Simulates a Keycloak misconfiguration: the direct password grant is enabled on the admin
        // client, so Keycloak issues a token without TOTP. The core must still reject it.
        setDirectAccessGrants(WEB_CLIENT, true);
        try {
            var response = post(realmUri() + "/protocol/openid-connect/token", Map.of(
                    "grant_type", "password",
                    "client_id", WEB_CLIENT,
                    "scope", "openid",
                    "username", adminWithoutOtp.username(),
                    "password", adminWithoutOtp.password()), null);
            assertThat(response.statusCode()).as(response.body()).isEqualTo(200);
            String token = JSON.readTree(response.body()).get("access_token").asString();
            JsonNode claims = claims(token);

            assertThat(claims.get("azp").asString()).isEqualTo(WEB_CLIENT);
            assertThat(claims.get("aud").toString()).contains("identivyr-core-api");
            assertThat(Optional.ofNullable(claims.get("acr")).map(JsonNode::asString)).isNotEqualTo(Optional.of("mfa"));
            assertThat(callSession(token).statusCode()).isEqualTo(401);
        } finally {
            setDirectAccessGrants(WEB_CLIENT, false);
        }
    }

    // --- fixtures -----------------------------------------------------------------------------

    record TestUser(String username, String password, String otpSecret) {
    }

    private static void createTestFixtures() throws Exception {
        admin = user("it-admin", true);
        adminForOtherClient = user("it-admin-other-client", true);
        viewer = user("it-viewer", true);
        adminWithoutOtp = user("it-admin-no-otp", false);
        adminWrongOtp = user("it-admin-wrong-otp", true);
        adminForLogging = user("it-admin-logging", true);
        adminForLogout = user("it-admin-logout", true);
        adminForDisable = user("it-admin-disable", true);
        adminForRoleRemoval = user("it-admin-role-removal", true);
        adminForStepUp = user("it-admin-step-up", true);
        adminRevokedByLogout = user("it-admin-revoked-logout", true);
        adminRevokedByDisable = user("it-admin-revoked-disable", true);
        adminRevokedByRoleRemoval = user("it-admin-revoked-role", true);

        ArrayNode users = JSON.createArrayNode();
        users.add(userJson(admin, "platform-admin"));
        for (String role : List.of("platform-viewer", "platform-operator", "platform-auditor")) {
            BY_ROLE.put(role, user("it-" + role, true));
            users.add(userJson(BY_ROLE.get(role), role));
        }
        users.add(userJson(adminForOtherClient, "platform-admin"));
        users.add(userJson(viewer));
        users.add(userJson(adminWithoutOtp, "platform-admin"));
        users.add(userJson(adminWrongOtp, "platform-admin"));
        users.add(userJson(adminForLogging, "platform-admin"));
        users.add(userJson(adminForLogout, "platform-admin"));
        users.add(userJson(adminForDisable, "platform-admin"));
        users.add(userJson(adminForRoleRemoval, "platform-admin"));
        users.add(userJson(adminForStepUp, "platform-admin"));
        users.add(userJson(adminRevokedByLogout, "platform-admin"));
        users.add(userJson(adminRevokedByDisable, "platform-admin"));
        users.add(userJson(adminRevokedByRoleRemoval, "platform-admin"));

        ObjectNode noAudienceClient = JSON.createObjectNode()
                .put("clientId", NO_AUDIENCE_CLIENT)
                .put("enabled", true)
                .put("publicClient", true)
                .put("standardFlowEnabled", true)
                .put("directAccessGrantsEnabled", false)
                .put("fullScopeAllowed", false);
        noAudienceClient.putArray("redirectUris").add(KeycloakBrowserLogin.REDIRECT_URI);
        noAudienceClient.putObject("attributes")
                .put("pkce.code.challenge.method", "S256")
                .put("minimum.acr.value", "mfa")
                .put("default.acr.values", "mfa");
        var scopes = noAudienceClient.putArray("defaultClientScopes");
        List.of("basic", "acr", "profile", "roles").forEach(scopes::add);

        ObjectNode partialImport = JSON.createObjectNode().put("ifResourceExists", "FAIL");
        partialImport.set("users", users);
        partialImport.putArray("clients").add(noAudienceClient);

        var response = post(adminApi() + "/realms/" + REALM + "/partialImport", null, partialImport.toString());
        if (response.statusCode() != 200) {
            throw new IllegalStateException("partial import failed: " + response.statusCode() + " " + response.body());
        }
    }

    private static TestUser user(String username, boolean withOtp) {
        String password = KeycloakBrowserLogin.randomToken(24);
        String otpSecret = withOtp ? KeycloakBrowserLogin.randomToken(15) : null;
        SECRETS.add(password);
        if (otpSecret != null) {
            SECRETS.add(otpSecret);
        }
        return new TestUser(username, password, otpSecret);
    }

    private static ObjectNode userJson(TestUser user, String... coreRoles) {
        ObjectNode node = JSON.createObjectNode()
                .put("username", user.username())
                .put("enabled", true)
                .put("email", user.username() + "@identivyr.invalid")
                .put("emailVerified", true)
                .put("firstName", "Integration")
                .put("lastName", "Test");
        var credentials = node.putArray("credentials");
        credentials.addObject().put("type", "password").put("value", user.password()).put("temporary", false);
        if (user.otpSecret() != null) {
            credentials.addObject()
                    .put("type", "otp")
                    .put("userLabel", "integration test")
                    .put("secretData", JSON.createObjectNode().put("value", user.otpSecret()).toString())
                    .put("credentialData", "{\"subType\":\"totp\",\"digits\":6,\"counter\":0,\"period\":30,\"algorithm\":\"HmacSHA1\"}");
        }
        var roles = node.putObject("clientRoles").putArray("identivyr-core-api");
        List.of(coreRoles).forEach(roles::add);
        return node;
    }

    private static synchronized String adminToken() throws Exception {
        if (adminAccessToken == null) {
            adminAccessToken = new KeycloakBrowserLogin(realmUri())
                    .login(WEB_CLIENT, admin.username(), admin.password(), () -> Totp.code(admin.otpSecret(), Clock.systemUTC()))
                    .accessToken();
        }
        return adminAccessToken;
    }

    private static JsonNode mfaTokens(TestUser user) throws Exception {
        return new KeycloakBrowserLogin(realmUri())
                .login(WEB_CLIENT, user.username(), user.password(), () -> Totp.code(user.otpSecret(), Clock.systemUTC()))
                .tokens().orElseThrow();
    }

    private static HttpResponse<String> refresh(String refreshToken) throws IOException, InterruptedException {
        return post(realmUri() + "/protocol/openid-connect/token", Map.of(
                "grant_type", "refresh_token", "client_id", WEB_CLIENT, "refresh_token", refreshToken), null);
    }

    private static String userId(TestUser user) throws IOException, InterruptedException {
        return adminGet("/realms/" + REALM + "/users?exact=true&username=" + user.username()).get(0).get("id").asString();
    }

    private static int userSessions(TestUser user) throws IOException, InterruptedException {
        return adminGet("/realms/" + REALM + "/users/" + userId(user) + "/sessions").size();
    }

    private static void updateUser(TestUser user, java.util.function.Consumer<ObjectNode> change) throws Exception {
        String path = adminApi() + "/realms/" + REALM + "/users/" + userId(user);
        ObjectNode representation = (ObjectNode) adminGet("/realms/" + REALM + "/users/" + userId(user));
        change.accept(representation);
        var response = HTTP.send(HttpRequest.newBuilder(URI.create(path))
                .header("Authorization", "Bearer " + masterAdminToken())
                .header("Content-Type", "application/json")
                .PUT(HttpRequest.BodyPublishers.ofString(representation.toString())).build(),
                HttpResponse.BodyHandlers.ofString());
        if (response.statusCode() != 204) {
            throw new IllegalStateException("user update failed: " + response.statusCode());
        }
    }

    private static void removeClientRole(TestUser user, String clientId, String role) throws Exception {
        clientRole("DELETE", user, clientId, role);
    }

    private static void clientRole(String method, TestUser user, String clientId, String role) throws Exception {
        String client = adminGet("/realms/" + REALM + "/clients?clientId=" + clientId).get(0).get("id").asString();
        JsonNode roleRepresentation = adminGet("/realms/" + REALM + "/clients/" + client + "/roles/" + role);
        String path = adminApi() + "/realms/" + REALM + "/users/" + userId(user) + "/role-mappings/clients/" + client;
        var response = HTTP.send(HttpRequest.newBuilder(URI.create(path))
                .header("Authorization", "Bearer " + masterAdminToken())
                .header("Content-Type", "application/json")
                .method(method, HttpRequest.BodyPublishers.ofString("[" + roleRepresentation + "]")).build(),
                HttpResponse.BodyHandlers.ofString());
        if (response.statusCode() != 204) {
            throw new IllegalStateException("role change failed: " + response.statusCode());
        }
    }

    private static String masterAdminToken() throws IOException, InterruptedException {
        var response = post(baseUri() + "/realms/master/protocol/openid-connect/token", Map.of(
                "grant_type", "password",
                "client_id", "admin-cli",
                "username", BOOTSTRAP_ADMIN,
                "password", BOOTSTRAP_PASSWORD), null);
        if (response.statusCode() != 200) {
            throw new IllegalStateException("master token request failed: " + response.statusCode());
        }
        return JSON.readTree(response.body()).get("access_token").asString();
    }

    private static void setDirectAccessGrants(String clientId, boolean enabled) throws Exception {
        String token = masterAdminToken();
        String clients = adminApi() + "/realms/" + REALM + "/clients";
        var found = HTTP.send(HttpRequest.newBuilder(URI.create(clients + "?clientId=" + clientId))
                .header("Authorization", "Bearer " + token).GET().build(), HttpResponse.BodyHandlers.ofString());
        ObjectNode client = (ObjectNode) JSON.readTree(found.body()).get(0);
        client.put("directAccessGrantsEnabled", enabled);
        var updated = HTTP.send(HttpRequest.newBuilder(URI.create(clients + "/" + client.get("id").asString()))
                .header("Authorization", "Bearer " + token)
                .header("Content-Type", "application/json")
                .PUT(HttpRequest.BodyPublishers.ofString(client.toString())).build(), HttpResponse.BodyHandlers.ofString());
        if (updated.statusCode() != 204) {
            throw new IllegalStateException("client update failed: " + updated.statusCode() + " " + updated.body());
        }
    }

    private static JsonNode adminGet(String path) throws IOException, InterruptedException {
        var response = HTTP.send(HttpRequest.newBuilder(URI.create(adminApi() + path))
                .header("Authorization", "Bearer " + masterAdminToken()).GET().build(), HttpResponse.BodyHandlers.ofString());
        if (response.statusCode() != 200) {
            throw new IllegalStateException("admin API " + path + " returned " + response.statusCode());
        }
        return JSON.readTree(response.body());
    }

    private static JsonNode claims(String jwt) {
        String payload = jwt.split("\\.")[1];
        return JSON.readTree(new String(Base64.getUrlDecoder().decode(payload), StandardCharsets.UTF_8));
    }

    private HttpResponse<String> callSession(String token) throws IOException, InterruptedException {
        return send(SESSION, token);
    }

    private HttpResponse<String> send(String path, String token) throws IOException, InterruptedException {
        var request = HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + port + path)).GET();
        if (token != null) {
            request.header("Authorization", "Bearer " + token);
        }
        return HTTP.send(request.build(), HttpResponse.BodyHandlers.ofString());
    }

    /** Form post (fields) or JSON post with the master admin token (json). */
    private static HttpResponse<String> post(String url, Map<String, String> fields, String json)
            throws IOException, InterruptedException {
        var request = HttpRequest.newBuilder(URI.create(url)).timeout(Duration.ofSeconds(30));
        if (json != null) {
            request.header("Authorization", "Bearer " + masterAdminToken())
                    .header("Content-Type", "application/json")
                    .POST(HttpRequest.BodyPublishers.ofString(json));
        } else {
            request.header("Content-Type", "application/x-www-form-urlencoded")
                    .POST(HttpRequest.BodyPublishers.ofString(KeycloakBrowserLogin.form(fields)));
        }
        return HTTP.send(request.build(), HttpResponse.BodyHandlers.ofString());
    }

    private static String baseUri() {
        return "http://" + KEYCLOAK.getHost() + ":" + KEYCLOAK.getMappedPort(8080);
    }

    private static URI realmUri() {
        return URI.create(baseUri() + "/realms/" + REALM);
    }

    private static String adminApi() {
        return baseUri() + "/admin";
    }

    /** The Keycloak image pinned in the admin-plane Compose file: one source of truth. */
    private static DockerImageName keycloakImage() {
        try {
            String compose = Files.readString(REPOSITORY.resolve("infra/admin-plane/compose.yaml"));
            var matcher = Pattern.compile("image:\\s*(quay\\.io/keycloak/keycloak:[^@\\s]+@sha256:[0-9a-f]{64})").matcher(compose);
            if (!matcher.find()) {
                throw new IllegalStateException("No digest-pinned Keycloak image in compose.yaml");
            }
            return DockerImageName.parse(matcher.group(1));
        } catch (IOException e) {
            throw new IllegalStateException(e);
        }
    }

    private static Path repositoryRoot() {
        Path directory = Path.of("").toAbsolutePath();
        while (directory != null && !Files.exists(directory.resolve("infra/admin-plane/compose.yaml"))) {
            directory = directory.getParent();
        }
        if (directory == null) {
            throw new IllegalStateException("Repository root (infra/admin-plane/compose.yaml) not found");
        }
        return directory;
    }
}
