package io.identivyr.app.core.security;

import static org.assertj.core.api.Assertions.assertThat;

import com.nimbusds.jwt.JWTClaimsSet;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import java.util.Date;
import java.util.List;
import java.util.Map;
import java.util.function.UnaryOperator;
import java.util.stream.Stream;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.system.CapturedOutput;
import org.springframework.boot.test.system.OutputCaptureExtension;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import io.identivyr.app.core.persistence.PlatformTestDatabase;

/**
 * Token validation and authorization of the admin API, through the full HTTP stack of the core
 * runtime, with tokens from a local issuer. One claim is wrong in each negative case, so each check
 * is proved on its own. Requirement and test identifiers: docs/08-engineering/m0.2-security-test-traceability.md
 */
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
@ExtendWith(OutputCaptureExtension.class)
class AdminApiTokenValidationIT {

    private static final String SESSION = "/api/v1/admin/session";
    private static final String VERIFICATION = "/api/v1/admin/ledger/verification";
    private static final String CHALLENGE = "Bearer realm=\"identivyr-admin-api\"";
    private static final String INVALID_TOKEN = CHALLENGE + ", error=\"invalid_token\"";
    private static final String INSUFFICIENT_SCOPE = CHALLENGE + ", error=\"insufficient_scope\"";
    private static final LocalIssuer ISSUER = new LocalIssuer();

    private final HttpClient http = HttpClient.newBuilder()
            .connectTimeout(Duration.ofSeconds(5))
            .followRedirects(HttpClient.Redirect.NEVER)
            .build();

    @Value("${local.server.port}")
    private int port;

    @DynamicPropertySource
    static void trustLocalIssuer(DynamicPropertyRegistry registry) {
        PlatformTestDatabase.shared().register(registry);
        registry.add("identivyr.security.admin-oidc.issuer-uri", ISSUER::issuer);
        registry.add("identivyr.security.admin-oidc.jwk-set-uri", ISSUER::jwkSetUri);
    }

    @AfterAll
    static void stopIssuer() {
        ISSUER.close();
    }

    // --- Positive -----------------------------------------------------------------------------

    @Test
    @DisplayName("SR-001/SR-004: valid MFA admin token is accepted and the session is returned")
    void validAdminTokenIsAccepted() throws Exception {
        var response = get(SESSION, bearer(ISSUER.token(UnaryOperator.identity())));

        assertThat(response.statusCode()).isEqualTo(200);
        assertThat(response.body())
                .contains("\"subject\":\"8a0c2a1e-7d65-4d0b-9e57-3f6f1d6f2b10\"")
                .contains("\"roles\":[\"platform-admin\"]")
                .contains("\"authenticationLevel\":\"mfa\"");
        assertThat(response.headers().firstValue("Cache-Control").orElse("")).contains("no-store");
        assertThat(response.headers().firstValue("Set-Cookie")).isEmpty();
    }

    @Test
    @DisplayName("Clock skew: a token expired 10 s ago is still accepted (skew 30 s)")
    void tokenWithinClockSkewIsAccepted() throws Exception {
        Instant now = Instant.now();
        var token = ISSUER.token(c -> c
                .issueTime(Date.from(now.minusSeconds(310)))
                .notBeforeTime(Date.from(now.minusSeconds(310)))
                .expirationTime(Date.from(now.minusSeconds(10))));

        assertThat(get(SESSION, bearer(token)).statusCode()).isEqualTo(200);
    }

    // --- 401: authentication failures ---------------------------------------------------------

    @Test
    @DisplayName("ST01: request without a token is rejected with 401 and a Bearer challenge without error code (RFC 6750 §3.1)")
    void missingTokenIsRejected() throws Exception {
        assertRejected(get(SESSION, null), 401, CHALLENGE);
    }

    static Stream<Arguments> invalidTokens() {
        Instant now = Instant.now();
        return Stream.of(
                Arguments.of("ST02 wrong audience", ISSUER.token(c -> c.audience(List.of("account")))),
                Arguments.of("ST02 missing audience", ISSUER.token(c -> c.audience((String) null))),
                Arguments.of("wrong issuer", ISSUER.token(c -> c.issuer("http://127.0.0.1:1/realms/identivyr-admin"))),
                Arguments.of("other realm on same host", ISSUER.token(c -> c.issuer(ISSUER.issuer().replace("identivyr-admin", "enterprise")))),
                Arguments.of("expired beyond skew", ISSUER.token(c -> c.issueTime(Date.from(now.minusSeconds(420)))
                        .notBeforeTime(Date.from(now.minusSeconds(420))).expirationTime(Date.from(now.minusSeconds(120))))),
                Arguments.of("missing exp", ISSUER.token(c -> c.expirationTime(null))),
                Arguments.of("not yet valid", ISSUER.token(c -> c.notBeforeTime(Date.from(now.plusSeconds(300))))),
                Arguments.of("issued in the future", ISSUER.token(c -> c.issueTime(Date.from(now.plusSeconds(300))))),
                Arguments.of("missing iat", ISSUER.token(c -> c.issueTime(null))),
                Arguments.of("missing sub", ISSUER.token(c -> c.subject(null))),
                Arguments.of("SR-003 password only (acr pwd)", ISSUER.token(c -> c.claim("acr", "pwd"))),
                Arguments.of("SR-003 SSO cookie level (acr 0)", ISSUER.token(c -> c.claim("acr", "0"))),
                Arguments.of("SR-003 missing acr", ISSUER.token(c -> c.claim("acr", null))),
                Arguments.of("unauthorized client (azp)", ISSUER.token(c -> c.claim("azp", "account-console"))),
                Arguments.of("missing azp", ISSUER.token(c -> c.claim("azp", null))),
                Arguments.of("ID token (typ ID)", ISSUER.token(c -> c.claim("typ", "ID"))),
                Arguments.of("refresh token (typ Refresh)", ISSUER.token(c -> c.claim("typ", "Refresh"))),
                Arguments.of("invalid signature (untrusted key, same kid)",
                        ISSUER.signWithUntrustedKey(ISSUER.validClaims().build())),
                Arguments.of("unsigned (alg none)", ISSUER.unsigned(ISSUER.validClaims().build())),
                Arguments.of("algorithm confusion (HS256 with public key)",
                        ISSUER.hmacWithPublicKey(ISSUER.validClaims().build())),
                Arguments.of("tampered payload", tamperPayload(ISSUER.token(UnaryOperator.identity()))),
                Arguments.of("not a JWT", "not-a-jwt"));
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("invalidTokens")
    @DisplayName("Invalid tokens are rejected with 401 and the same invalid_token challenge, without a description")
    void invalidTokenIsRejected(String description, String token) throws Exception {
        assertRejected(get(SESSION, bearer(token)), 401, INVALID_TOKEN);
    }

    @ParameterizedTest
    @ValueSource(strings = {"Bearer", "Bearer ", "Bearer a b", "bearer abc$def"})
    @DisplayName("A malformed Bearer authorization header is rejected with the invalid_token challenge")
    void malformedBearerHeaderIsRejected(String authorization) throws Exception {
        assertRejected(get(SESSION, authorization), 401, INVALID_TOKEN);
    }

    @Test
    @DisplayName("Tokens are accepted from the Authorization header only, not the query string")
    void tokenInQueryStringIsIgnored() throws Exception {
        String token = ISSUER.token(UnaryOperator.identity());

        assertRejected(get(SESSION + "?access_token=" + token, null), 401, CHALLENGE);
    }

    @Test
    @DisplayName("HTTP Basic credentials are not an authentication mechanism")
    void basicAuthenticationIsRejected() throws Exception {
        String basic = Base64.getEncoder()
                .encodeToString("idv-admin:not-a-password".getBytes(StandardCharsets.UTF_8));

        assertRejected(get(SESSION, "Basic " + basic), 401, CHALLENGE);
    }

    // --- 403: authenticated but not authorized ------------------------------------------------

    static Stream<Arguments> tokensWithoutAdminRole() {
        return Stream.of(
                Arguments.of("no roles", ISSUER.token(c -> c.claim("resource_access", null))),
                Arguments.of("unknown client role", ISSUER.token(c -> c.claim("resource_access",
                        Map.of(LocalIssuer.AUDIENCE, Map.of("roles", List.of("platform-auditor")))))),
                Arguments.of("admin role of another client", ISSUER.token(c -> c.claim("resource_access",
                        Map.of("account", Map.of("roles", List.of("platform-admin")))))),
                Arguments.of("admin as realm role", ISSUER.token(c -> c.claim("resource_access", null)
                        .claim("realm_access", Map.of("roles", List.of("platform-admin"))))),
                Arguments.of("admin as scope", ISSUER.token(c -> c.claim("resource_access", null)
                        .claim("scope", "openid platform-admin"))),
                Arguments.of("malformed roles claim", ISSUER.token(c -> c.claim("resource_access",
                        Map.of(LocalIssuer.AUDIENCE, Map.of("roles", "platform-admin"))))));
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("tokensWithoutAdminRole")
    @DisplayName("SR-004: valid token without the platform-admin client role is forbidden (403)")
    void insufficientPrivilegesAreForbidden(String description, String token) throws Exception {
        assertRejected(get(SESSION, bearer(token)), 403, INSUFFICIENT_SCOPE);
        assertRejected(get(VERIFICATION, bearer(token)), 403, INSUFFICIENT_SCOPE);
    }

    @ParameterizedTest
    @ValueSource(strings = {"/api", "/api/v1", "/api/v1/admin", "/api/v1/admin/users", "/api/v1/identities"})
    @DisplayName("SR-004 deny by default: unmapped API paths are forbidden even for administrators")
    void unmappedApiPathsAreDenied(String path) throws Exception {
        assertRejected(get(path, bearer(ISSUER.token(UnaryOperator.identity()))), 403, INSUFFICIENT_SCOPE);
    }

    @ParameterizedTest
    @ValueSource(strings = {"/api", "/api/v1/admin/users"})
    @DisplayName("ST01: unmapped API paths without a token get the plain Bearer challenge")
    void unmappedApiPathsWithoutTokenAreUnauthorized(String path) throws Exception {
        assertRejected(get(path, null), 401, CHALLENGE);
    }

    @Test
    @DisplayName("SR-004 deny by default: other methods on the session endpoint are forbidden")
    void otherMethodsAreDenied() throws Exception {
        var request = HttpRequest.newBuilder(uri(SESSION))
                .header("Authorization", bearer(ISSUER.token(UnaryOperator.identity())))
                .DELETE()
                .build();

        assertRejected(http.send(request, HttpResponse.BodyHandlers.ofString()), 403, INSUFFICIENT_SCOPE);
    }

    @ParameterizedTest
    @ValueSource(strings = {"/", "/actuator", "/actuator/env", "/actuator/beans", "/actuator/heapdump", "/error"})
    @DisplayName("ST01: a valid admin token opens nothing outside the admin API (M0.1 baseline: bare 401, no challenge)")
    void adminTokenDoesNotOpenNonApiPaths(String path) throws Exception {
        var response = get(path, bearer(ISSUER.token(UnaryOperator.identity())));

        assertThat(response.statusCode()).isEqualTo(401);
        assertThat(response.body()).isEmpty();
        assertThat(response.headers().firstValue("WWW-Authenticate")).isEmpty();
    }

    // --- ST25 ---------------------------------------------------------------------------------

    @Test
    @DisplayName("ST25: tokens are never written to the logs")
    void tokensAreNotLogged(CapturedOutput output) throws Exception {
        String valid = ISSUER.token(UnaryOperator.identity());
        String invalid = ISSUER.token(c -> c.audience(List.of("account")));
        get(SESSION, bearer(valid));
        get(SESSION, bearer(invalid));

        assertThat(output.getAll())
                .doesNotContain(valid)
                .doesNotContain(signature(valid))
                .doesNotContain(invalid)
                .doesNotContain(signature(invalid));
    }

    // --- helpers ------------------------------------------------------------------------------

    /**
     * RFC 6750 §3: exactly one Bearer challenge, with the expected error code and nothing else
     * (no error_description, no error_uri); no body and no cookie.
     */
    static void assertRejected(HttpResponse<String> response, int status, String challenge) {
        assertThat(response.statusCode()).isEqualTo(status);
        assertThat(response.headers().allValues("WWW-Authenticate")).containsExactly(challenge);
        assertThat(response.body()).isEmpty();
        assertThat(response.headers().firstValue("Set-Cookie")).isEmpty();
    }

    private static String bearer(String token) {
        return "Bearer " + token;
    }

    private static String signature(String jwt) {
        return jwt.substring(jwt.lastIndexOf('.') + 1);
    }

    /** Replaces the payload with one granting more, keeping the original header and signature. */
    private static String tamperPayload(String jwt) {
        String[] parts = jwt.split("\\.");
        JWTClaimsSet forged = ISSUER.validClaims()
                .subject("someone-else")
                .claim("resource_access", Map.of(LocalIssuer.AUDIENCE, Map.of("roles", List.of("platform-admin", "x"))))
                .build();
        String payload = Base64.getUrlEncoder().withoutPadding()
                .encodeToString(forged.toString().getBytes(StandardCharsets.UTF_8));
        return parts[0] + "." + payload + "." + parts[2];
    }

    private URI uri(String path) {
        return URI.create("http://127.0.0.1:" + port + path);
    }

    private HttpResponse<String> get(String path, String authorization) throws Exception {
        var builder = HttpRequest.newBuilder(uri(path)).timeout(Duration.ofSeconds(10)).GET();
        if (authorization != null) {
            builder.header("Authorization", authorization);
        }
        return http.send(builder.build(), HttpResponse.BodyHandlers.ofString());
    }
}
