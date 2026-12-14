package io.identivyr.app.core.security;

import static org.assertj.core.api.Assertions.assertThat;

import com.sun.net.httpserver.HttpServer;
import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.Set;
import java.util.concurrent.atomic.AtomicReference;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.security.oauth2.jwt.Jwt;

/** M1.4a, ADR-041: the IdP session check before an administrative mutation fails closed in every doubt. */
class AdminSessionLivenessTest {

    private record Answer(int status, String body, long delayMillis) {
    }

    private final AtomicReference<Answer> answer = new AtomicReference<>();
    private final AtomicReference<String> authorization = new AtomicReference<>();
    private HttpServer server;
    private AdminSessionLiveness liveness;

    @BeforeEach
    void start() throws IOException {
        server = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
        server.createContext("/userinfo", exchange -> {
            authorization.set(exchange.getRequestHeaders().getFirst("Authorization"));
            Answer a = answer.get();
            try {
                Thread.sleep(a.delayMillis());
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
            byte[] body = a.body().getBytes(StandardCharsets.UTF_8);
            if (a.status() == 302) {
                exchange.getResponseHeaders().add("Location", "http://127.0.0.1:1/elsewhere");
            }
            exchange.sendResponseHeaders(a.status(), body.length == 0 ? -1 : body.length);
            try (var out = exchange.getResponseBody()) {
                out.write(body);
            }
        });
        server.start();
        URI userinfo = URI.create("http://127.0.0.1:" + server.getAddress().getPort() + "/userinfo");
        AdminOidcProperties oidc = new AdminOidcProperties(URI.create("https://idp.example.org/realms/a"),
                URI.create("https://idp.example.org/realms/a/certs"), "identivyr-core-api", Set.of("identivyr-admin-web"), "mfa",
                null, null);
        liveness = new AdminSessionLiveness(new AdminStepUpProperties(null, userinfo, Duration.ofMillis(500), null), oidc, "platform-admin");
    }

    @AfterEach
    void stop() {
        server.stop(0);
    }

    private AdminSessionLiveness.Result check(int status, String body) {
        return check(new Answer(status, body, 0));
    }

    private AdminSessionLiveness.Result check(Answer a) {
        answer.set(a);
        return liveness.check(Jwt.withTokenValue("the-token").header("alg", "RS256").subject("subject-1").claim("acr", "mfa").build());
    }

    private static String info(String subject, String roles) {
        return "{\"sub\":\"" + subject + "\",\"resource_access\":{\"identivyr-core-api\":{\"roles\":" + roles + "}}}";
    }

    @Test
    @DisplayName("Active session with the role: confirmed, asked with the caller's own token")
    void activeSession() {
        assertThat(check(200, info("subject-1", "[\"platform-admin\"]"))).isEqualTo(AdminSessionLiveness.Result.ACTIVE);
        assertThat(authorization.get()).isEqualTo("Bearer the-token");
    }

    @Test
    @DisplayName("Session ended or account disabled (401/403): not active")
    void endedSession() {
        assertThat(check(401, "")).isEqualTo(AdminSessionLiveness.Result.SESSION_NOT_ACTIVE);
        assertThat(check(403, "")).isEqualTo(AdminSessionLiveness.Result.SESSION_NOT_ACTIVE);
    }

    @Test
    @DisplayName("Role no longer granted, or granted for another client: not granted")
    void roleRemoved() {
        assertThat(check(200, info("subject-1", "[]"))).isEqualTo(AdminSessionLiveness.Result.ROLE_NOT_GRANTED);
        assertThat(check(200, "{\"sub\":\"subject-1\"}")).isEqualTo(AdminSessionLiveness.Result.ROLE_NOT_GRANTED);
        assertThat(check(200, "{\"sub\":\"subject-1\",\"resource_access\":{\"other\":{\"roles\":[\"platform-admin\"]}}}"))
                .isEqualTo(AdminSessionLiveness.Result.ROLE_NOT_GRANTED);
    }

    @Test
    @DisplayName("Fails closed: another subject, malformed or oversized answer, redirect, server error, timeout")
    void failsClosed() {
        assertThat(check(200, info("subject-2", "[\"platform-admin\"]"))).isEqualTo(AdminSessionLiveness.Result.UNAVAILABLE);
        assertThat(check(200, "not json")).isEqualTo(AdminSessionLiveness.Result.UNAVAILABLE);
        assertThat(check(200, "[1]")).isEqualTo(AdminSessionLiveness.Result.UNAVAILABLE);
        assertThat(check(200, info("subject-1", "[\"platform-admin\"]") + " ".repeat(70_000)))
                .isEqualTo(AdminSessionLiveness.Result.UNAVAILABLE);
        assertThat(check(302, "")).isEqualTo(AdminSessionLiveness.Result.UNAVAILABLE);
        assertThat(check(500, "")).isEqualTo(AdminSessionLiveness.Result.UNAVAILABLE);
        assertThat(check(new Answer(200, info("subject-1", "[\"platform-admin\"]"), 1_500)))
                .isEqualTo(AdminSessionLiveness.Result.UNAVAILABLE);
        server.stop(0);
        assertThat(check(200, "")).isEqualTo(AdminSessionLiveness.Result.UNAVAILABLE);
    }
}
