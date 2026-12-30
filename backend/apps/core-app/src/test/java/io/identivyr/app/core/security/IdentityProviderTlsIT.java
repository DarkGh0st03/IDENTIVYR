package io.identivyr.app.core.security;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.identivyr.app.core.CoreApplication;
import io.identivyr.app.core.persistence.PlatformTestDatabase;
import io.identivyr.testsupport.TestServicePki;
import io.identivyr.testsupport.TestServicePki.Store;
import io.identivyr.testsupport.TestServicePki.Usage;
import io.identivyr.testsupport.TestServicePki.Validity;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.file.Files;
import java.time.Duration;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.Callable;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.SpringApplication;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.system.CapturedOutput;
import org.springframework.boot.test.system.OutputCaptureExtension;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;

/** SR-014, ADR-064: the whole core with an identity provider that speaks TLS, and with others that take its place. */
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
@ExtendWith(OutputCaptureExtension.class)
class IdentityProviderTlsIT {

    private static final String NOT_TRUSTED = "The identity provider is not trusted: ";
    private static final PlatformTestDatabase DB = PlatformTestDatabase.shared();
    private static TestServicePki pki;
    private static LocalIssuer issuer;

    private final HttpClient http = HttpClient.newHttpClient();
    @Value("${local.server.port}")
    private int port;

    @DynamicPropertySource
    static void configure(DynamicPropertyRegistry registry) throws Exception {
        pki = TestServicePki.create(Files.createTempDirectory("identivyr-idp-pki"));
        issuer = new LocalIssuer(pki.issue(null, Usage.SERVER));
        DB.register(registry);
        registry.add("identivyr.identity-provider.plain-http", () -> "");
        registry.add("identivyr.identity-provider.ca-file", () -> pki.caCertificate().toString());
        registry.add("identivyr.security.admin-oidc.issuer-uri", issuer::issuer);
        registry.add("identivyr.security.admin-oidc.jwk-set-uri", issuer::jwkSetUri);
    }

    @AfterAll
    static void stop() {
        issuer.close();
    }

    @Test
    @DisplayName("In the place of Keycloak nobody lets anyone in or confirms anything; when its certificate changes, the core goes on")
    void certificates(CapturedOutput output) throws Exception {
        Map<String, Store> wrong = new LinkedHashMap<>();
        wrong.put("its certificate has expired", pki.issue(null, Usage.SERVER, Validity.EXPIRED, true));
        wrong.put("its certificate is not from the configured certificate authority", pki.issue(null, Usage.SERVER, Validity.VALID, false));
        wrong.put("its certificate is for another name", pki.issueForHost("keycloak.example"));
        String token = issuer.adminToken();

        for (var one : wrong.entrySet()) {
            issuer.present(one.getValue());
            HttpResponse<String> answer = session(token);
            assertThat(answer.statusCode()).as(one.getKey()).isEqualTo(503);
            assertThat(answer.headers().firstValue("WWW-Authenticate")).isEmpty();
            until(() -> output.getAll().contains(NOT_TRUSTED + one.getKey()) || session(token).statusCode() != 503);
            assertThat(output.getAll()).containsOnlyOnce(NOT_TRUSTED + one.getKey());
        }
        assertThat(issuer.jwksRequests()).isZero();

        issuer.present(pki.issue(null, Usage.SERVER));
        until(() -> session(token).statusCode() == 200);
        assertThat(mutation(token).statusCode()).isEqualTo(404);
        int asked = issuer.userinfoRequests();
        assertThat(asked).isPositive();

        for (var one : wrong.entrySet()) {
            issuer.present(one.getValue());
            assertThat(session(token).statusCode()).as("the keys are known").isEqualTo(200);
            assertThat(mutation(token).statusCode()).as(one.getKey()).isEqualTo(503);
        }
        assertThat(issuer.userinfoRequests()).as("the person's token was not sent").isEqualTo(asked);
        assertThat(output.getAll()).doesNotContain(token);

        issuer.present(pki.issue(null, Usage.SERVER));
        assertThat(mutation(token).statusCode()).isEqualTo(404);
    }

    @Test
    @DisplayName("The core does not start with a channel that it would not trust, and says which setting to change")
    void start() {
        Map<Map<String, String>, String> refused = new LinkedHashMap<>();
        String issuerUri = "identivyr.security.admin-oidc.issuer-uri";
        refused.put(Map.of(issuerUri, "https://localhost:1/realms/a"), issuerUri + " uses https: identivyr.identity-provider.ca-file must name");
        refused.put(Map.of(issuerUri, "http://localhost:1/realms/a"), issuerUri + " uses plain http. Use https");
        refused.put(Map.of(issuerUri, "http://keycloak.example/realms/a", "identivyr.identity-provider.plain-http", "loopback"), "issuer-uri must use https");
        String ca = pki.caCertificate().toString();
        for (String other : List.of("identivyr.security.admin-oidc.jwk-set-uri", "identivyr.security.admin-step-up.userinfo-uri")) {
            refused.put(Map.of(issuerUri, "https://localhost:1/realms/a", other, "http://localhost:1/other", "identivyr.identity-provider.ca-file", ca),
                    other + " uses plain http");
            refused.put(Map.of(issuerUri, "https://localhost:1/realms/a", other, "http://localhost:1/other", "identivyr.identity-provider.ca-file", ca,
                    "identivyr.identity-provider.plain-http", "loopback"), other + " must use https, as the issuer does");
        }
        refused.put(Map.of("server.address", "0.0.0.0", "identivyr.identity-provider.plain-http", "loopback"), "put a program that speaks TLS in front of it");
        refused.forEach((settings, message) -> {
            Map<String, String> all = new LinkedHashMap<>(Map.of("server.port", "0", "identivyr.identity-provider.plain-http", "",
                    "spring.datasource.url", DB.jdbcUrl(), "spring.datasource.password", DB.appPassword(),
                    "spring.datasource.hikari.data-source-properties.sslrootcert", PlatformTestDatabase.CERTIFICATE.file().toString(),
                    "spring.datasource.hikari.minimum-idle", "0", "spring.main.banner-mode", "off",
                    "identivyr.viewed-objects.keys-file", PlatformTestDatabase.VIEWED_OBJECT_KEYS.toString()));
            all.putAll(settings);
            List<String> arguments = new ArrayList<>();
            all.forEach((k, v) -> arguments.add("--" + k + "=" + v));
            assertThatThrownBy(() -> SpringApplication.run(CoreApplication.class, arguments.toArray(String[]::new)).close())
                    .as(settings.toString()).hasStackTraceContaining(message);
        });
    }

    /** The keys are asked for at most twice in ten seconds: what depends on them can take that long. */
    private static void until(Callable<Boolean> done) throws Exception {
        long end = System.nanoTime() + Duration.ofSeconds(30).toNanos();
        while (!done.call()) {
            assertThat(System.nanoTime()).as("in time").isLessThan(end);
            Thread.sleep(200);
        }
    }

    private HttpResponse<String> session(String token) throws Exception {
        return send(HttpRequest.newBuilder(uri("/api/v1/admin/session")).GET(), token);
    }

    /** An action of the administrator on something that does not exist: 404 only once the identity provider has confirmed the session. */
    private HttpResponse<String> mutation(String token) throws Exception {
        return send(HttpRequest.newBuilder(uri("/api/v1/admin/observation-runs/" + UUID.randomUUID() + "/abandonment"))
                .POST(HttpRequest.BodyPublishers.noBody()), token);
    }

    private HttpResponse<String> send(HttpRequest.Builder request, String token) throws Exception {
        return http.send(request.header("Authorization", "Bearer " + token).build(), HttpResponse.BodyHandlers.ofString());
    }

    private URI uri(String path) {
        return URI.create("http://127.0.0.1:" + port + path);
    }
}
