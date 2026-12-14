package io.identivyr.testsupport;

import static org.assertj.core.api.Assertions.assertThat;

import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.Base64;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.test.system.CapturedOutput;
import org.springframework.boot.test.system.OutputCaptureExtension;

/**
 * Baseline contract every IDENTIVYR runtime must satisfy (since M0.1; extended in M0.2).
 *
 * <p>Subclasses are {@code @SpringBootTest(webEnvironment = RANDOM_PORT)} integration tests. The
 * contract checks that probes are public and minimal, that everything else is rejected, and that
 * no generated credential is written to the logs.
 *
 * <p>Rejections are a bare {@code 401} without a {@code WWW-Authenticate} challenge, except on
 * paths of an OAuth 2.0 protected API (only the core's {@code /api/**}, ADR-034), where RFC 6750
 * requires a Bearer challenge. A runtime declares such paths by overriding
 * {@link #challengeWithoutToken(String)} and {@link #challengeForRejectedToken(String)}.
 */
@ExtendWith(OutputCaptureExtension.class)
public abstract class RuntimeBaselineContract {

    private final HttpClient http = HttpClient.newBuilder()
            .connectTimeout(Duration.ofSeconds(5))
            .followRedirects(HttpClient.Redirect.NEVER)
            .build();

    @Value("${local.server.port}")
    private int port;

    /** Expected challenge for a request without a bearer token; {@code null} means no challenge. */
    protected String challengeWithoutToken(String path) {
        return null;
    }

    /** Expected challenge for a rejected bearer token; {@code null} means no challenge. */
    protected String challengeForRejectedToken(String path) {
        return null;
    }

    protected HttpResponse<String> get(String path) throws IOException, InterruptedException {
        return get(path, null);
    }

    protected HttpResponse<String> get(String path, String authorization) throws IOException, InterruptedException {
        var request = HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + port + path))
                .timeout(Duration.ofSeconds(10))
                .GET();
        if (authorization != null) {
            request.header("Authorization", authorization);
        }
        return http.send(request.build(), HttpResponse.BodyHandlers.ofString());
    }

    @ParameterizedTest
    @ValueSource(strings = {"/actuator/health", "/actuator/health/liveness", "/actuator/health/readiness"})
    void probesArePublicAndUp(String path) throws Exception {
        var response = get(path);

        assertThat(response.statusCode()).isEqualTo(200);
        assertThat(response.body()).contains("\"status\":\"UP\"");
    }

    @Test
    void healthDoesNotDiscloseDetails() throws Exception {
        var body = get("/actuator/health").body();

        assertThat(body).doesNotContain("components").doesNotContain("details");
    }

    @ParameterizedTest
    @ValueSource(strings = {"/", "/api", "/api/identities", "/actuator", "/actuator/env", "/actuator/info",
        "/actuator/beans", "/actuator/heapdump", "/error"})
    void everythingElseIsRejectedWithoutAuthentication(String path) throws Exception {
        var response = get(path);

        assertRejected(response, challengeWithoutToken(path));
    }

    /**
     * Presented credentials never open a path outside an authenticated API. The bearer token is
     * well-formed (header, payload, signature) but signed by nobody this runtime trusts; runtimes
     * without an authenticated API must reject it exactly like an anonymous request.
     */
    @ParameterizedTest
    @ValueSource(strings = {"/", "/api/identities", "/actuator/env", "/actuator/info"})
    void presentedCredentialsDoNotAuthenticate(String path) throws Exception {
        String bearer = "Bearer " + base64Url("{\"alg\":\"RS256\",\"typ\":\"JWT\"}") + "."
                + base64Url("{\"iss\":\"http://localhost:8180/realms/identivyr-admin\",\"sub\":\"x\","
                        + "\"aud\":\"identivyr-core-api\",\"acr\":\"mfa\",\"exp\":4102444800}") + "."
                + base64Url("signature");
        String basic = "Basic " + Base64.getEncoder().encodeToString("admin:admin".getBytes(StandardCharsets.UTF_8));

        assertRejected(get(path, bearer), challengeForRejectedToken(path));
        assertRejected(get(path, basic), challengeWithoutToken(path));
    }

    private static void assertRejected(HttpResponse<String> response, String challenge) {
        assertThat(response.statusCode()).isEqualTo(401);
        if (challenge == null) {
            assertThat(response.headers().firstValue("WWW-Authenticate")).isEmpty();
        } else {
            assertThat(response.headers().allValues("WWW-Authenticate")).containsExactly(challenge);
        }
        assertThat(response.headers().firstValue("Set-Cookie")).isEmpty();
        assertThat(response.body()).isEmpty();
    }

    private static String base64Url(String value) {
        return Base64.getUrlEncoder().withoutPadding().encodeToString(value.getBytes(StandardCharsets.UTF_8));
    }

    @Test
    void noGeneratedCredentialIsLogged(CapturedOutput output) {
        assertThat(output.getAll()).doesNotContainIgnoringCase("generated security password");
    }
}
