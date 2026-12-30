package io.identivyr.app.core.security;

import static org.assertj.core.api.Assertions.assertThat;

import com.sun.net.httpserver.HttpServer;
import io.identivyr.platform.security.IdentityProviderChannel;
import io.identivyr.testsupport.TestServicePki;
import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.time.Duration;
import java.util.List;
import java.util.Set;
import java.util.concurrent.atomic.AtomicReference;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.boot.test.system.CapturedOutput;
import org.springframework.boot.test.system.OutputCaptureExtension;
import org.springframework.security.oauth2.jwt.Jwt;

/** M1.4a, ADR-041: the IdP session check before an administrative mutation fails closed in every doubt. */
@ExtendWith(OutputCaptureExtension.class)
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
        AdminOidcProperties oidc = new AdminOidcProperties(URI.create("http://127.0.0.1/realms/a"),
                URI.create("http://127.0.0.1/realms/a/certs"), "identivyr-core-api", Set.of("identivyr-admin-web"), "mfa",
                null, null);
        liveness = new AdminSessionLiveness(new AdminStepUpProperties(null, userinfo, Duration.ofMillis(500), null), oidc,
                new IdentityProviderChannel(null, "loopback"));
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
    @DisplayName("SR-006: a role that acts is confirmed, one that only reads is not, and one that acts next to the auditor's is told apart")
    void rolesAtTheIdp() {
        assertThat(check(200, info("subject-1", "[\"platform-operator\"]"))).isEqualTo(AdminSessionLiveness.Result.ACTIVE);
        assertThat(check(200, info("subject-1", "[\"unknown\", 7, null, \"platform-operator\"]"))).isEqualTo(AdminSessionLiveness.Result.ACTIVE);
        for (String roles : List.of("[\"platform-viewer\"]", "[\"platform-auditor\"]", "[\"platform-auditor\", \"platform-viewer\"]",
                "\"platform-operator\"", "[\"Platform-Operator\"]")) {
            assertThat(check(200, info("subject-1", roles))).as(roles).isEqualTo(AdminSessionLiveness.Result.ROLE_NOT_GRANTED);
        }
        for (String roles : List.of("[\"platform-operator\", \"platform-auditor\"]", "[\"platform-auditor\", \"platform-admin\"]")) {
            assertThat(check(200, info("subject-1", roles))).as(roles).isEqualTo(AdminSessionLiveness.Result.ROLES_NOT_SEPARATED);
        }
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

    @Test
    @DisplayName("Another program without TLS at the identity provider's address: nothing is confirmed, and the log says why")
    void withoutTls(@TempDir Path folder, CapturedOutput output) throws Exception {
        URI issuer = URI.create("https://127.0.0.1:" + server.getAddress().getPort() + "/realms/a");
        AdminOidcProperties oidc = new AdminOidcProperties(issuer, issuer, "identivyr-core-api", Set.of("identivyr-admin-web"), "mfa", null, null);
        liveness = new AdminSessionLiveness(new AdminStepUpProperties(null, issuer.resolve("/userinfo"), Duration.ofSeconds(2), null), oidc,
                new IdentityProviderChannel(TestServicePki.create(folder).caCertificate().toString(), null));
        assertThat(check(200, info("subject-1", "[\"platform-admin\"]"))).isEqualTo(AdminSessionLiveness.Result.UNAVAILABLE);
        assertThat(authorization.get()).as("the token was not sent").isNull();
        assertThat(output.getAll()).contains("The identity provider is not trusted: it does not speak TLS as required");
    }
}
