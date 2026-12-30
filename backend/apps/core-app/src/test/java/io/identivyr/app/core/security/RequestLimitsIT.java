package io.identivyr.app.core.security;

import static org.assertj.core.api.Assertions.assertThat;

import io.identivyr.app.core.persistence.PlatformTestDatabase;
import io.identivyr.app.core.api.CoreApiWitness;
import io.identivyr.testsupport.ProductLimits;
import io.identivyr.testsupport.api.ApiDescription;
import io.identivyr.testsupport.api.ShowsApi;
import java.io.IOException;
import java.net.Socket;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpRequest.BodyPublishers;
import java.net.http.HttpResponse;
import java.net.http.HttpResponse.BodyHandlers;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.Executors;
import java.util.stream.IntStream;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.system.CapturedOutput;
import org.springframework.boot.test.system.OutputCaptureExtension;
import org.springframework.test.annotation.DirtiesContext;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;

/** SR-033, ADR-064: the whole core with the product's own limits. Each test begins with full counts. */
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
@DirtiesContext(classMode = DirtiesContext.ClassMode.AFTER_EACH_TEST_METHOD)
@ExtendWith(OutputCaptureExtension.class)
@ShowsApi(also = {"* /api/* 429"})
class RequestLimitsIT {

    private static final String SESSION = "/api/v1/admin/session";
    private static final PlatformTestDatabase DB = PlatformTestDatabase.shared();
    private static final LocalIssuer ISSUER = new LocalIssuer();

    private final HttpClient http = HttpClient.newBuilder().version(HttpClient.Version.HTTP_1_1).connectTimeout(Duration.ofSeconds(5)).build();

    @Value("${local.server.port}")
    private int port;

    @DynamicPropertySource
    static void configure(DynamicPropertyRegistry registry) {
        DB.register(registry);
        registry.add("identivyr.security.admin-oidc.issuer-uri", ISSUER::issuer);
        registry.add("identivyr.security.admin-oidc.jwk-set-uri", ISSUER::jwkSetUri);
        ProductLimits.read().forEach((name, value) -> registry.add(name, () -> value));
    }

    @AfterAll
    static void stop() {
        ISSUER.close();
    }

    @Test
    @DisplayName("Without a token, or with an invented one, an address is refused after the burst; a person from the same address is not")
    void strangers() throws Exception {
        Map<Integer, Integer> answers = new TreeMap<>();
        for (int i = 0; i < 400; i++) {
            String token = switch (i % 4) {
                case 0 -> null;
                case 1 -> "invented";
                case 2 -> ISSUER.signWithUntrustedKey(ISSUER.validClaims().build());
                default -> ISSUER.token(c -> c.claim("acr", "pwd"));
            };
            answers.merge(ask("GET", SESSION, token, null).statusCode(), 1, Integer::sum);
        }
        assertThat(answers.keySet()).containsExactly(401, 429);
        assertThat(answers.get(401)).isBetween(200, 300);

        HttpResponse<String> refused = refused("GET", SESSION, null);
        assertThat(refused.body()).isEqualTo("{\"error\":\"request-limit\"}");
        assertThat(refused.headers().firstValue("Retry-After")).contains("1");
        assertThat(refused.headers().firstValue("Content-Type")).contains("application/json");
        assertThat(refused.headers().firstValue("Cache-Control")).contains("no-store");
        assertThat(ask("GET", SESSION, ISSUER.adminToken(), null).statusCode()).isEqualTo(200);
        assertThat(ask("GET", "/actuator/health/liveness", null, null).statusCode()).isEqualTo(200);
        assertThat(ask("GET", "/actuator/health/readiness", null, null).statusCode()).isEqualTo(200);
        int probes = 0;
        for (int i = 0; i < 1000 && probes < 5; i++) {
            probes += ask("GET", "/actuator/health/readiness", null, null).statusCode() == 429 ? 1 : 0;
        }
        assertThat(probes).as("the questions about the state have an end").isEqualTo(5);
        for (int i = 0; i < 30; i++) { // whatever else the address has used up
            assertThat(ask("GET", "/api/v1/sign-in", null, null).statusCode()).as("so that a person can sign in now").isEqualTo(200);
        }
        for (String same : List.of("/%61pi/v1/admin/session", "/api/v1/admin/session/", "/api")) {
            assertThat(refused("GET", same, null).statusCode()).as(same).isIn(429, 400);
        }
    }

    @Test
    @DisplayName("One person is refused after the burst, and another from the same address is not")
    void people() throws Exception {
        String anna = ISSUER.token(c -> c.subject("anna"));
        int refused = 0;
        for (int i = 0; i < 900; i++) {
            HttpResponse<String> answer = ask("GET", "/api/v1/admin/no-such", anna, null);
            refused += answer.statusCode() == 429 && answer.body().contains("request-limit") ? 1 : 0;
        }
        assertThat(refused).isPositive();
        assertThat(ask("GET", SESSION, ISSUER.token(c -> c.subject("bruno")), null).statusCode()).isEqualTo(200);
    }

    @Test
    @DisplayName("Every route of the administration can answer that there were too many requests, always in the same way")
    void everyRoute() throws Exception {
        String anna = ISSUER.token(c -> c.subject("anna"));
        List<String> routes = ApiDescription.read(CoreApiWitness.FILE).routes().stream().filter(r -> r.contains(" /api/v1/admin/")).toList();
        assertThat(routes).hasSizeGreaterThan(25);
        for (String route : routes) {
            String[] parts = route.split(" ");
            HttpResponse<String> answer = refused(parts[0], parts[1].replaceAll("\\{[^}]*}", "1"), anna);
            assertThat(answer.statusCode()).as(route).isEqualTo(429);
            assertThat(answer.body()).as(route).isEqualTo("{\"error\":\"request-limit\"}");
            assertThat(answer.headers().firstValue("Retry-After")).as(route).isPresent();
        }
    }

    @Test
    @DisplayName("Whoever insists on what they may not do leaves ten rows in the ledger, the first always; what they may do goes on")
    void notAllowed() throws Exception {
        String insists = ISSUER.token(c -> c.subject("carla").claim("resource_access", Map.of()));
        long before = denied();
        List<Integer> answers = new ArrayList<>();
        for (int i = 0; i < 300; i++) {
            answers.add(ask("GET", SESSION, insists, null).statusCode());
        }
        assertThat(answers.subList(0, 10)).containsOnly(403);
        assertThat(answers.subList(10, 300)).containsOnly(429);
        assertThat(denied() - before).isEqualTo(10);

        String other = ISSUER.token(c -> c.subject("dario").claim("resource_access", Map.of()));
        assertThat(ask("GET", SESSION, other, null).statusCode()).isEqualTo(403);
        assertThat(denied() - before).as("another person's first").isEqualTo(11);

        String administrator = ISSUER.token(c -> c.subject("anna"));
        for (int i = 0; i < 30; i++) {
            ask("GET", "/api/v1/admin/no-such", administrator, null);
        }
        assertThat(ask("GET", "/api/v1/admin/no-such", administrator, null).statusCode()).isEqualTo(429);
        assertThat(ask("GET", SESSION, administrator, null).statusCode()).isEqualTo(200);
    }

    @Test
    @DisplayName("Invented names of keys: two readings in ten seconds, 503 and not 401 for the others, and people go on")
    void keys() throws Exception {
        String anna = ISSUER.adminToken();
        assertThat(ask("GET", SESSION, anna, null).statusCode()).isEqualTo(200);
        int read = ISSUER.jwksRequests();
        for (int i = 0; i < 300; i++) {
            HttpResponse<String> answer = ask("GET", SESSION, ISSUER.tokenSignedWithRotatedKey(), null);
            assertThat(answer.statusCode()).isIn(401, 503);
            if (answer.statusCode() == 503) {
                assertThat(answer.headers().firstValue("Retry-After")).contains("10");
                assertThat(answer.body()).isEmpty();
            }
        }
        assertThat(ISSUER.jwksRequests() - read).isLessThanOrEqualTo(2);
        assertThat(ask("GET", SESSION, anna, null).statusCode()).isEqualTo(200);
    }

    @Test
    @DisplayName("The first token of a person is checked, with a reading of the keys, although the address is at its limit")
    void keysAtTheLimit() throws Exception {
        int read = ISSUER.jwksRequests();
        emptied();
        assertThat(ISSUER.jwksRequests()).isEqualTo(read);
        assertThat(ask("GET", SESSION, ISSUER.adminToken(), null).statusCode()).isEqualTo(200);
    }

    @Test
    @DisplayName("Bodies that never come, from whoever has not signed in, keep no thread")
    void slowBodies() throws Exception {
        List<Socket> sockets = new ArrayList<>();
        try {
            for (int i = 0; i < 400; i++) {
                Socket s = new Socket("127.0.0.1", port);
                sockets.add(s);
                String method = i % 2 == 0 ? "POST /api/v1/admin/access/evaluations" : "PUT /api/v1/admin/x";
                String length = i % 3 == 0 ? "Transfer-Encoding: chunked\r\n\r\n5\r\na" : "Content-Length: 100\r\n\r\nx";
                s.getOutputStream().write((method + " HTTP/1.1\r\nHost: a\r\nContent-Type: application/x-www-form-urlencoded\r\n" + length).getBytes());
            }
            long begun = System.nanoTime();
            assertThat(ask("GET", SESSION, ISSUER.adminToken(), null).statusCode()).isEqualTo(200);
            assertThat(Duration.ofNanos(System.nanoTime() - begun)).isLessThan(Duration.ofSeconds(3));
        } finally {
            for (Socket s : sockets) {
                s.close();
            }
        }
    }

    @Test
    @DisplayName("The log has a line and not one for each, and no address, name or token")
    void log(CapturedOutput output) throws Exception {
        String token = ISSUER.token(c -> c.subject("carla-the-subject").claim("resource_access", Map.of()));
        for (int i = 0; i < 100; i++) {
            ask("GET", SESSION, token, null);
        }
        emptied();
        String refused = String.join("\n", output.getAll().lines().filter(l -> l.contains("Requests refused for being too many")).toList());
        assertThat(refused.lines()).hasSize(1);
        assertThat(refused.substring(refused.indexOf("\"message\""))).contains("not-allowed 1").doesNotContain("127.0.0.1", "carla-the-subject", token);
    }

    /** Until the address is refused. */
    /** The answer once this person, or the address without a token, has used up all: a moment gives one more. */
    private HttpResponse<String> refused(String method, String path, String token) throws Exception {
        HttpResponse<String> answer = null;
        for (int i = 0; i < 20 && (answer == null || answer.statusCode() != 429); i++) {
            used(token);
            answer = ask(method, path, token, null);
        }
        return answer;
    }

    private void emptied() {
        used(null);
    }

    /** Many at the same time: one after the other, a slow computer would not use up more than comes back meanwhile. */
    private void used(String token) {
        try (var pool = Executors.newVirtualThreadPerTaskExecutor()) {
            for (int round = 0; round < 200; round++) {
                var all = IntStream.range(0, 20).mapToObj(i -> pool.submit(() -> ask("GET", SESSION, token, null).statusCode())).toList();
                int refused = 0;
                for (var one : all) {
                    refused += one.get() == 429 ? 1 : 0;
                }
                if (refused >= 15) {
                    return;
                }
            }
        } catch (InterruptedException | ExecutionException e) {
            throw new IllegalStateException(e);
        }
        throw new AssertionError("never refused");
    }

    private static long denied() {
        return Long.parseLong(DB.superuser("SELECT count(*) FROM identivyr.ledger_event WHERE event_type = 'admin.access.denied'").strip());
    }

    private HttpResponse<String> ask(String method, String path, String token, String body) throws IOException, InterruptedException {
        var request = HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + port + path)).timeout(Duration.ofSeconds(20))
                .method(method, body == null ? BodyPublishers.noBody() : BodyPublishers.ofString(body));
        if (token != null) {
            request.header("Authorization", "Bearer " + token);
        }
        return http.send(request.build(), BodyHandlers.ofString());
    }
}
