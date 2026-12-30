package io.identivyr.app.core.security;

import static io.identivyr.app.core.security.AdminApiTokenValidationIT.assertRejected;
import static org.assertj.core.api.Assertions.assertThat;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.time.Instant;
import java.util.Date;
import java.util.List;
import java.util.function.UnaryOperator;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIfSystemProperty;
import org.junit.jupiter.api.extension.ExtendWith;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.system.CapturedOutput;
import org.springframework.boot.test.system.OutputCaptureExtension;
import org.springframework.test.annotation.DirtiesContext;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import io.identivyr.app.core.persistence.PlatformTestDatabase;

/**
 * Behaviour of admin token validation when the identity provider's key set is unavailable
 * (review item R02; ADR-034 §3, "Key-set availability").
 *
 * <p>Each test starts a fresh core, so the decoder's key-set cache starts empty. The local issuer
 * stands in for Keycloak: its JWKS endpoint can answer 503, can publish a second (rotated) key, and
 * counts key-set requests, which shows when the core used its cache and when it went to the network.
 */
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
@DirtiesContext(classMode = DirtiesContext.ClassMode.AFTER_EACH_TEST_METHOD)
@ExtendWith(OutputCaptureExtension.class)
class AdminApiKeyAvailabilityIT {

    private static final String SESSION = "/api/v1/admin/session";
    private static final String INVALID_TOKEN = "Bearer realm=\"identivyr-admin-api\", error=\"invalid_token\"";
    private static final LocalIssuer ISSUER = new LocalIssuer();

    private final HttpClient http = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(5)).build();

    @Value("${local.server.port}")
    private int port;

    @DynamicPropertySource
    static void trustLocalIssuer(DynamicPropertyRegistry registry) {
        PlatformTestDatabase.shared().register(registry);
        registry.add("identivyr.security.admin-oidc.issuer-uri", ISSUER::issuer);
        registry.add("identivyr.security.admin-oidc.jwk-set-uri", ISSUER::jwkSetUri);
    }

    @BeforeEach
    void keycloakUpWithOneKey() {
        ISSUER.setAvailable(true);
        ISSUER.publishRotatedKey(false);
    }

    @AfterAll
    static void stopIssuer() {
        ISSUER.close();
    }

    @Test
    @DisplayName("Keycloak down before any key was fetched: valid token fails closed with 503, no challenge, no token in the log")
    void firstRequestWhileKeycloakIsDownFailsClosed(CapturedOutput output) throws Exception {
        ISSUER.setAvailable(false);
        String token = validToken();

        var response = get(token);

        assertServiceUnavailable(response);
        assertThat(output.getAll())
                .contains("the token signing keys could not be retrieved")
                .doesNotContain(token)
                .doesNotContain(signature(token))
                .doesNotContain("Servlet.service()");
    }

    @Test
    @DisplayName("Keycloak down, key already cached: a valid token is still accepted, without contacting Keycloak")
    void cachedKeyStillValidatesWhileKeycloakIsDown() throws Exception {
        assertThat(get(validToken()).statusCode()).isEqualTo(200);
        int fetches = ISSUER.jwksRequests();
        ISSUER.setAvailable(false);

        assertThat(get(validToken()).statusCode()).isEqualTo(200);
        assertThat(ISSUER.jwksRequests()).isEqualTo(fetches);
    }

    @Test
    @DisplayName("Keycloak down, key cached: expired, forged and wrong-audience tokens are still rejected with 401")
    void invalidTokensAreRejectedWhileKeycloakIsDown() throws Exception {
        assertThat(get(validToken()).statusCode()).isEqualTo(200);
        int fetches = ISSUER.jwksRequests();
        ISSUER.setAvailable(false);
        Instant now = Instant.now();

        assertRejected(get(ISSUER.token(c -> c.issueTime(Date.from(now.minusSeconds(420)))
                .notBeforeTime(Date.from(now.minusSeconds(420))).expirationTime(Date.from(now.minusSeconds(120))))),
                401, INVALID_TOKEN);
        assertRejected(get(ISSUER.signWithUntrustedKey(ISSUER.validClaims().build())), 401, INVALID_TOKEN);
        assertRejected(get(ISSUER.token(c -> c.audience(List.of("account")))), 401, INVALID_TOKEN);
        assertRejected(get(ISSUER.token(c -> c.claim("acr", "pwd"))), 401, INVALID_TOKEN);
        assertThat(ISSUER.jwksRequests()).isEqualTo(fetches);
    }

    @Test
    @DisplayName("Keycloak down, token signed with a key not yet cached (rotation): one fetch attempt, then 503")
    void unknownKeyWhileKeycloakIsDownFailsClosed() throws Exception {
        assertThat(get(validToken()).statusCode()).isEqualTo(200);
        int fetches = ISSUER.jwksRequests();
        ISSUER.setAvailable(false);

        assertServiceUnavailable(get(ISSUER.tokenSignedWithRotatedKey()));
        assertThat(ISSUER.jwksRequests()).isEqualTo(fetches + 1);
    }

    @Test
    @DisplayName("Recovery: once Keycloak is back, the same token is accepted and a rotated key is fetched on first use")
    void validationRecoversWhenKeycloakIsBack() throws Exception {
        ISSUER.setAvailable(false);
        String token = validToken();
        assertServiceUnavailable(get(token));

        ISSUER.setAvailable(true);
        assertThat(get(token).statusCode()).isEqualTo(200);

        ISSUER.publishRotatedKey(true);
        int fetches = ISSUER.jwksRequests();
        Thread.sleep(Duration.ofSeconds(10)); // two were made: ADR-064
        assertThat(get(ISSUER.tokenSignedWithRotatedKey()).statusCode()).isEqualTo(200);
        assertThat(ISSUER.jwksRequests()).isEqualTo(fetches + 1);
    }

    @Test
    @DisplayName("Unknown key id: the key set is fetched twice in ten seconds at most (ADR-064), then 503 without a fetch; known keys go on")
    void unknownKeyIdsTriggerFewFetches() throws Exception {
        assertThat(get(validToken()).statusCode()).isEqualTo(200);
        int fetches = ISSUER.jwksRequests();

        assertRejected(get(ISSUER.tokenSignedWithRotatedKey()), 401, INVALID_TOKEN);
        for (int i = 0; i < 20; i++) {
            assertServiceUnavailable(get(ISSUER.tokenSignedWithRotatedKey()));
            assertThat(get(validToken()).statusCode()).isEqualTo(200);
        }
        assertThat(ISSUER.jwksRequests()).isEqualTo(fetches + 1);
    }

    /**
     * The cached key set expires 5 minutes after it was fetched. After that, even a token signed
     * with a previously cached key needs a fresh fetch, and fails closed while Keycloak is down.
     * Takes more than 5 minutes, so it runs only with {@code -Didentivyr.slowTests=true}.
     */
    @Test
    @EnabledIfSystemProperty(named = "identivyr.slowTests", matches = "true")
    @DisplayName("Slow: after the 5-minute cache lifetime, a token signed with the old cached key fails closed while Keycloak is down")
    void expiredCacheIsNotUsedWhileKeycloakIsDown() throws Exception {
        String longLived = ISSUER.token(c -> c.expirationTime(Date.from(Instant.now().plus(Duration.ofHours(1)))));
        assertThat(get(longLived).statusCode()).isEqualTo(200);
        ISSUER.setAvailable(false);
        assertThat(get(longLived).statusCode()).isEqualTo(200);

        Thread.sleep(Duration.ofMinutes(5).plusSeconds(5));

        assertServiceUnavailable(get(longLived));
        ISSUER.setAvailable(true);
        assertThat(get(longLived).statusCode()).isEqualTo(200);
    }

    // --- helpers ------------------------------------------------------------------------------

    private static String validToken() {
        return ISSUER.token(UnaryOperator.identity());
    }

    private static void assertServiceUnavailable(HttpResponse<String> response) {
        assertThat(response.statusCode()).isEqualTo(503);
        assertThat(response.headers().firstValue("WWW-Authenticate")).isEmpty();
        assertThat(response.body()).isEmpty();
    }

    private static String signature(String jwt) {
        return jwt.substring(jwt.lastIndexOf('.') + 1);
    }

    private HttpResponse<String> get(String token) throws Exception {
        var request = HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + port + SESSION))
                .timeout(Duration.ofSeconds(20))
                .header("Authorization", "Bearer " + token)
                .GET()
                .build();
        return http.send(request, HttpResponse.BodyHandlers.ofString());
    }
}
