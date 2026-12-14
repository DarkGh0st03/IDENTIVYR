package io.identivyr.app.core.security;

import static org.assertj.core.api.Assertions.assertThat;

import io.identivyr.app.core.persistence.PlatformTestDatabase;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.time.Instant;
import java.util.function.UnaryOperator;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.system.CapturedOutput;
import org.springframework.boot.test.system.OutputCaptureExtension;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;

/**
 * Behaviour while the platform database is unavailable (ADR-035, "Failure handling"): admin
 * operations fail closed with 503 because their audit events cannot be recorded, readiness reports
 * DOWN, liveness stays UP, nothing partial is written, and the core recovers by itself when the
 * database returns. The outage is simulated by pausing the database container.
 */
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
@ExtendWith(OutputCaptureExtension.class)
class AdminApiLedgerOutageIT {

    private static final LocalIssuer ISSUER = new LocalIssuer();
    private static final PlatformTestDatabase DB = PlatformTestDatabase.dedicated();

    private final HttpClient http = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(5)).build();

    @Value("${local.server.port}")
    private int port;

    @DynamicPropertySource
    static void configure(DynamicPropertyRegistry registry) {
        DB.register(registry);
        // Short timeouts so that the paused database is noticed within seconds.
        registry.add("spring.datasource.url", () -> DB.jdbcUrl() + "?connectTimeout=2&socketTimeout=3&loginTimeout=3");
        registry.add("spring.datasource.hikari.connection-timeout", () -> "2000");
        registry.add("identivyr.security.admin-oidc.issuer-uri", ISSUER::issuer);
        registry.add("identivyr.security.admin-oidc.jwk-set-uri", ISSUER::jwkSetUri);
    }

    @AfterAll
    static void stop() {
        ISSUER.close();
        DB.close();
    }

    @Test
    @DisplayName("Database outage: admin operations fail closed (503), not ready, still live, no partial write, automatic recovery")
    void failsClosedAndRecovers(CapturedOutput output) throws Exception {
        String token = ISSUER.token(UnaryOperator.identity());
        assertThat(get("/api/v1/admin/session", token).statusCode()).isEqualTo(200);
        String headBefore = DB.superuser("SELECT last_sequence || ':' || encode(last_hash, 'hex') FROM identivyr.ledger_head");

        var docker = DB.container().getDockerClient();
        String id = DB.container().getContainerId();
        docker.pauseContainerCmd(id).exec();
        try {
            var during = get("/api/v1/admin/session", token);
            assertThat(during.statusCode()).isEqualTo(503);
            assertThat(during.body()).isEmpty();
            assertThat(get("/api/v1/admin/audit-events", token).statusCode()).isEqualTo(503);
            assertThat(get("/actuator/health/readiness", null).statusCode()).isEqualTo(503);
            assertThat(get("/actuator/health/liveness", null).statusCode()).isEqualTo(200);
        } finally {
            docker.unpauseContainerCmd(id).exec();
        }

        assertThat(DB.superuser("SELECT last_sequence || ':' || encode(last_hash, 'hex') FROM identivyr.ledger_head"))
                .as("nothing was recorded for the refused requests").isEqualTo(headBefore);

        int status = 0;
        Instant deadline = Instant.now().plusSeconds(30);
        while (Instant.now().isBefore(deadline) && (status = get("/api/v1/admin/session", token).statusCode()) != 200) {
            Thread.sleep(500);
        }
        assertThat(status).as("recovered without restart").isEqualTo(200);
        assertThat(get("/actuator/health/readiness", null).statusCode()).isEqualTo(200);
        assertThat(output.getAll()).contains("failed closed");
        for (String secret : DB.secrets()) {
            assertThat(output.getAll()).doesNotContain(secret);
        }
        assertThat(output.getAll()).doesNotContain(token);
    }

    private HttpResponse<String> get(String path, String token) throws Exception {
        var builder = HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + port + path)).timeout(Duration.ofSeconds(30)).GET();
        if (token != null) {
            builder.header("Authorization", "Bearer " + token);
        }
        return http.send(builder.build(), HttpResponse.BodyHandlers.ofString());
    }
}
