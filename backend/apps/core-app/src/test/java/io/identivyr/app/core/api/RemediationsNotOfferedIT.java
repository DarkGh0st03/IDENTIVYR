package io.identivyr.app.core.api;

import static org.assertj.core.api.Assertions.assertThat;

import io.identivyr.app.core.persistence.PlatformTestDatabase;
import io.identivyr.app.core.security.LocalIssuer;
import io.identivyr.testsupport.api.ShowsApi;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpRequest.BodyPublishers;
import java.net.http.HttpResponse;
import java.net.http.HttpResponse.BodyHandlers;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.annotation.DirtiesContext;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;

/** A core as it is installed: nobody switched the remediations on (M4-C, ADR-054). */
@ShowsApi(also = "* /api/v1/admin/remediations* 404")
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
@DirtiesContext
class RemediationsNotOfferedIT {

    private static final LocalIssuer ISSUER = new LocalIssuer();
    private static final PlatformTestDatabase DB = PlatformTestDatabase.dedicated();

    private final HttpClient http = HttpClient.newHttpClient();

    @Value("${local.server.port}")
    private int port;

    @DynamicPropertySource
    static void configure(DynamicPropertyRegistry registry) {
        DB.register(registry);
        registry.add("identivyr.security.admin-oidc.issuer-uri", ISSUER::issuer);
        registry.add("identivyr.security.admin-oidc.jwk-set-uri", ISSUER::jwkSetUri);
    }

    @AfterAll
    static void stop() {
        ISSUER.close();
        DB.close();
    }

    @Test
    @DisplayName("Without remediations an administrator is told that there are none, and nobody else is told anything")
    void notOffered() throws Exception {
        String viewer = ISSUER.token(c -> c.claim("resource_access", Map.of("identivyr-core-api", Map.of("roles", List.of("viewer")))));
        for (String path : List.of(RemediationController.PATH, RemediationController.PATH + "/" + UUID.randomUUID())) {
            HttpResponse<String> answer = send("GET", path, ISSUER.adminToken());
            assertThat(answer.statusCode()).as(path).isEqualTo(404);
            assertThat(answer.body()).as(path).isEmpty();
            assertThat(send("GET", path, viewer).statusCode()).as(path).isEqualTo(403);
            assertThat(send("GET", path, null).statusCode()).as(path).isEqualTo(401);
            for (String method : List.of("PUT", "DELETE", "PATCH")) {
                assertThat(send(method, path, ISSUER.adminToken()).statusCode()).as(method + " " + path).isEqualTo(403);
            }
        }
        assertThat(send("POST", RemediationController.PATH, ISSUER.adminToken()).statusCode()).isEqualTo(404);
        assertThat(send("POST", RemediationController.PATH, viewer).statusCode()).isEqualTo(403);
        assertThat(send("POST", RemediationController.PATH, null).statusCode()).isEqualTo(401);
    }

    private HttpResponse<String> send(String method, String path, String token) throws Exception {
        var request = HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + port + path)).method(method, BodyPublishers.noBody());
        if (token != null) {
            request.header("Authorization", "Bearer " + token);
        }
        return http.send(request.build(), BodyHandlers.ofString());
    }
}
