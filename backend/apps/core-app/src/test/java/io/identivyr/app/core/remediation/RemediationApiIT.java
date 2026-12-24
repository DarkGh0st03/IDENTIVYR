package io.identivyr.app.core.remediation;

import static org.assertj.core.api.Assertions.assertThat;

import io.identivyr.app.core.observation.ObservationIngestListener;
import io.identivyr.app.core.persistence.PlatformTestDatabase;
import io.identivyr.app.core.projection.RemediationCluster;
import io.identivyr.app.core.remediation.FakeAuthority.Answer;
import io.identivyr.app.core.remediation.RemediableFindings.RemediableFinding;
import io.identivyr.app.core.security.LocalIssuer;
import io.identivyr.platform.security.ServiceTls;
import io.identivyr.testsupport.TestServicePki;
import io.identivyr.testsupport.TestServicePki.Store;
import io.identivyr.testsupport.TestServicePki.Usage;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpRequest.BodyPublishers;
import java.net.http.HttpResponse;
import java.net.http.HttpResponse.BodyHandlers;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.time.Instant;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.function.BooleanSupplier;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Import;
import org.springframework.context.annotation.Primary;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

/**
 * Remediation in the running core (M4-C): the console's API with its authorization, the authority's channel and the verifier's
 * requests, over real HTTP and mutual TLS. What each step means is tested in {@link RemediationIT}.
 */
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
@Import(RemediationApiIT.Findings.class)
class RemediationApiIT {

    private static final String FINDING = "G03:" + "c".repeat(64);
    private static final String API = "/api/v1/admin/remediations";
    private static final String REVIEWS = AccessReviewController.PATH;
    private static final String CORE = "spiffe://identivyr.lab/core";
    private static final String AUTHORITY = "spiffe://identivyr.lab/approval-authority";
    private static final String VERIFIER = "spiffe://identivyr.lab/verifier";
    private static final String READ_PLANE = "spiffe://identivyr.lab/read-plane/default";
    private static final JsonMapper JSON = JsonMapper.builder().build();

    private static final LocalIssuer ISSUER = new LocalIssuer();
    private static final PlatformTestDatabase DB = PlatformTestDatabase.dedicated();
    private static final RemediationCluster CLUSTER = new RemediationCluster(DB);
    private static final TestServicePki PKI;
    private static final FakeAuthority FAKE;
    private static final Store SERVER;
    private static final Store CLIENT;

    static {
        try {
            Path directory = Files.createTempDirectory("identivyr-remediation-pki");
            PKI = TestServicePki.create(directory);
            SERVER = PKI.issue(CORE, Usage.SERVER);
            CLIENT = PKI.issue(CORE, Usage.CLIENT);
            FAKE = new FakeAuthority(PKI.issue(AUTHORITY, Usage.SERVER), PKI.truststore());
        } catch (Exception e) {
            throw new ExceptionInInitializerError(e);
        }
        CLUSTER.pass(Duration.ofMinutes(-1));
        CLUSTER.role("deployer", "apps|deployments|get", "|secrets|get|db").bind("uid-1", "deploy", "Role/deployer", "ServiceAccount/ci/robot").discover();
    }

    @TestConfiguration
    static class Findings {
        @Bean
        @Primary
        RemediableFindings findings() {
            return key -> key.equals(FINDING) ? Optional.of(new RemediableFinding(key, "NOT_DECLARED", CLUSTER.source, "uid-1", Set.of("ServiceAccount/ci/robot"))) : Optional.empty();
        }
    }

    @Value("${local.server.port}")
    private int port;
    @Autowired
    private ObservationIngestListener listener;
    private final HttpClient http = HttpClient.newHttpClient();

    @DynamicPropertySource
    static void configure(DynamicPropertyRegistry registry) {
        DB.register(registry);
        registry.add("identivyr.security.admin-oidc.issuer-uri", ISSUER::issuer);
        registry.add("identivyr.security.admin-oidc.jwk-set-uri", ISSUER::jwkSetUri);
        String i = "identivyr.observation-ingest.";
        String r = "identivyr.remediation.";
        Map<String, String> all = new java.util.HashMap<>(Map.of(i + "enabled", "true", i + "port", "0", i + "keystore", SERVER.path().toString(),
                i + "keystore-password", SERVER.passwordText(), i + "truststore", PKI.truststore().path().toString(),
                i + "truststore-password", PKI.truststore().passwordText(), i + "clients[0].identity", READ_PLANE));
        all.putAll(CLUSTER.policy(i + "clients[0].connector-instances[0]."));
        all.putAll(Map.of(r + "enabled", "true", r + "authority.identity", AUTHORITY, r + "authority.endpoint", FAKE.endpoint().toString(),
                r + "authority.keystore", CLIENT.path().toString(), r + "authority.keystore-password", CLIENT.passwordText(),
                r + "authority.truststore", PKI.truststore().path().toString(), r + "authority.truststore-password", PKI.truststore().passwordText(),
                r + "authority-page", "http://localhost:8090/", r + "verifier", VERIFIER, r + "poll-interval", "100ms"));
        all.putAll(Map.of(r + "sources[0].source", CLUSTER.source, r + "sources[0].executor", "spiffe://identivyr.lab/executor/kubernetes",
                r + "sources[0].access-review", "true", r + "clock-margin", "0s"));
        all.forEach((k, v) -> registry.add(k, () -> v));
    }

    @AfterAll
    static void stop() {
        ISSUER.close();
        FAKE.close();
    }

    @Test
    @DisplayName("From the console to the authority and back, with the verifier's answers; nobody else may do any of it")
    void course() throws Exception {
        long recent = Instant.now().getEpochSecond();
        String body = "{\"finding\":\"" + FINDING + "\"}";

        // --- Who may propose
        assertThat(post(body, null).statusCode()).isEqualTo(401);
        assertThat(post(body, ISSUER.token(c -> c.claim("resource_access", Map.of()))).statusCode()).isEqualTo(403);
        HttpResponse<String> old = post(body, ISSUER.token(c -> c.claim("auth_time", recent - 600)));
        assertThat(old.statusCode()).isEqualTo(401);
        assertThat(old.headers().firstValue("WWW-Authenticate").orElse("")).contains("insufficient_user_authentication");
        assertThat(get(API, null).statusCode()).isEqualTo(401);
        assertThat(get(API, ISSUER.token(c -> c.claim("resource_access", Map.of()))).statusCode()).isEqualTo(403);

        // --- What may be proposed: a finding, and no other detail
        for (String bad : new String[] {"", "{}", "[]", "x", "{\"finding\":\"G03\"}", "{\"finding\":1}", body + "x",
                "{\"finding\":\"" + FINDING + "\",\"uid\":\"uid-2\"}", "{\"finding\":\"" + FINDING + "\",\"finding\":\"" + FINDING + "\"}",
                " ".repeat(1024) + body}) {
            assertThat(post(bad, ISSUER.adminToken()).statusCode()).as(bad).isEqualTo(400);
        }
        HttpResponse<String> unknown = post(body.replace("ccc", "ddd"), ISSUER.adminToken());
        assertThat(unknown.statusCode()).isEqualTo(404);
        assertThat(unknown.body()).isEqualTo("{\"error\":\"no-remediable-finding\"}");
        assertThat(DB.superuser("SELECT count(*) FROM identivyr.remediation")).isEqualTo("0");
        assertThat(DB.superuser("SELECT payload FROM identivyr.ledger_event WHERE event_type = 'admin.remediation.propose'"))
                .isEqualTo("{\"result\":\"no-remediable-finding\"}");

        // --- The proposal
        HttpResponse<String> created = post(body, ISSUER.adminToken());
        assertThat(created.statusCode()).as(created.body()).isEqualTo(201);
        JsonNode proposed = JSON.readTree(created.body());
        String id = proposed.at("/summary/operation").asString();
        String digest = proposed.path("digest").asString();
        assertThat(created.headers().firstValue("Location")).hasValue(API + "/" + id);
        assertThat(proposed.path("requester").asString()).isEqualTo("8a0c2a1e-7d65-4d0b-9e57-3f6f1d6f2b10");
        assertThat(proposed.path("authority").asString()).isEqualTo("http://localhost:8090/");
        HttpResponse<String> again = post(body, ISSUER.adminToken());
        assertThat(again.statusCode()).isEqualTo(409);
        assertThat(again.body()).isEqualTo("{\"error\":\"already-open\"}");

        // --- The authority is away, then takes it
        until(() -> FAKE.requests.stream().anyMatch(q -> q.path().endsWith(id)));
        FAKE.script = q -> q.method().equals("GET") ? new Answer(200, status(id, digest, "AWAITING_REQUESTER", "")) : new Answer(201, "");
        until(() -> state(id).equals("SUBMITTED AWAITING_REQUESTER"));
        // Not simply the last PUT: the ledger's position follows the proposal.
        FakeAuthority.Request submitted = FAKE.requests.stream()
                .filter(q -> q.path().endsWith("/operations/" + id) && q.method().equals("PUT")).findFirst().orElseThrow();
        assertThat(submitted.peer()).isEqualTo(CORE);
        assertThat(JSON.readTree(submitted.body()).path("document").asString()).isEqualTo(proposed.path("document").asString());

        // --- Nothing to ask yet, and never for anybody but the verifier
        Store verifier = PKI.issue(VERIFIER, Usage.CLIENT);
        Store readPlane = PKI.issue(READ_PLANE, Usage.CLIENT);
        Store other = PKI.issue("spiffe://identivyr.lab/other", Usage.CLIENT);
        assertThat(service("GET", REVIEWS, null, verifier).body()).isEqualTo("{\"reviews\":[]}");
        String answers = answers("DENIED", "ALLOWED");
        assertThat(service("PUT", REVIEWS + "/" + id, answers, verifier).statusCode()).isEqualTo(409);

        Instant reported = Instant.now();
        FAKE.script = q -> q.method().equals("GET") ? new Answer(200, status(id, digest, "CONCLUDED",
                "{\"number\":1,\"grantId\":\"g\",\"outcome\":\"APPLIED\",\"reportedAt\":\"" + reported + "\"}")) : new Answer(204, "");
        until(() -> state(id).equals("VERIFYING CONCLUDED"));

        assertThat(service("GET", REVIEWS, null, readPlane).statusCode()).isEqualTo(403);
        assertThat(service("PUT", REVIEWS + "/" + id, answers, readPlane).statusCode()).isEqualTo(403);
        assertThat(service("GET", REVIEWS, null, other).statusCode()).isEqualTo(401);
        assertThat(service("PUT", "/service/v1/observation-runs/" + UUID.randomUUID(), "{}", verifier).statusCode()).isEqualTo(403);
        assertThat(service("GET", API, null, verifier).statusCode()).isEqualTo(403);
        assertThat(service("POST", REVIEWS, "{}", verifier).statusCode()).isEqualTo(403);
        assertThat(get(REVIEWS, ISSUER.adminToken()).statusCode()).isIn(401, 403, 404);

        // --- The questions and the answers
        JsonNode review = JSON.readTree(service("GET", REVIEWS, null, verifier).body()).at("/reviews/0");
        assertThat(review.path("operationId").asString()).isEqualTo(id);
        assertThat(review.path("source").asString()).isEqualTo(CLUSTER.source);
        assertThat(review.path("clusterUid").asString()).isEqualTo(RemediationCluster.UID);
        assertThat(review.path("namespace").asString() + " " + review.path("serviceAccountNamespace").asString() + " "
                + review.path("serviceAccountName").asString()).isEqualTo("payments ci robot");
        assertThat(review.path("questions")).hasSize(2);
        assertThat(review.at("/questions/0/name").asString()).isEqualTo("db");
        for (String bad : new String[] {"", "[]", "{}", answers.replace("DENIED", "NO"), answers.replace("\"times\":1", "\"times\":0"),
                answers.replace("\"times\":1", "\"times\":\"1\""), answers.replace("\"answers\":[", "\"answers\":[1,"), answers + "x",
                answers.replace("askedAt", "asked"), answers.replace("\"askedAt\":\"", "\"askedAt\":\"x"), answers.replace("{\"askedAt\"", "{\"x\":1,\"askedAt\""),
                answers + " ".repeat(16 * 1024)}) {
            assertThat(service("PUT", REVIEWS + "/" + id, bad, verifier).statusCode()).as(bad).isEqualTo(400);
        }
        assertThat(service("PUT", REVIEWS + "/x", answers, verifier).statusCode()).isEqualTo(400);
        assertThat(service("PUT", REVIEWS + "/" + UUID.randomUUID(), answers, verifier).statusCode()).isEqualTo(409);
        assertThat(service("PUT", REVIEWS + "/" + id, answers, verifier).statusCode()).isEqualTo(204);
        assertThat(service("PUT", REVIEWS + "/" + id, answers, verifier).statusCode()).isEqualTo(204);
        assertThat(service("GET", REVIEWS, null, verifier).body()).isEqualTo("{\"reviews\":[]}");

        // --- What the console sees
        assertThat(get(API + "/" + id, null).statusCode()).isEqualTo(401);
        assertThat(get(API + "/" + id, ISSUER.token(c -> c.claim("resource_access", Map.of()))).statusCode()).isEqualTo(403);
        JsonNode detail = JSON.readTree(get(API + "/" + id, ISSUER.adminToken()).body());
        assertThat(detail.at("/questions/0/allowed").asString()).isEqualTo("DENIED");
        assertThat(detail.at("/questions/1/allowed").asString()).isEqualTo("ALLOWED");
        assertThat(detail.path("events").values()).extracting(e -> e.path("state").asString())
                .containsExactly("PROPOSED", "SUBMITTED", "SUBMITTED", "VERIFYING");
        JsonNode list = JSON.readTree(get(API, ISSUER.adminToken()).body());
        assertThat(list.path("remediations")).hasSize(1);
        assertThat(list.at("/remediations/0/outcome").asString()).isEqualTo("APPLIED");
        assertThat(list.at("/remediations/0/conclusion").isNull()).isTrue();
        assertThat(get(API + "/" + UUID.randomUUID(), ISSUER.adminToken()).statusCode()).isEqualTo(404);
        assertThat(get(API + "/x", ISSUER.adminToken()).statusCode()).isEqualTo(400);
        // Nothing on this API decides or executes.
        for (String path : new String[] {API + "/" + id, API + "/" + id + "/approval", API + "/" + id + "/attempts"}) {
            for (String method : new String[] {"POST", "PUT", "DELETE", "PATCH"}) {
                assertThat(send(method, path, "{}", ISSUER.adminToken()).statusCode()).as(method + " " + path).isEqualTo(403);
            }
        }
        until(() -> FAKE.requests.stream().anyMatch(q -> q.path().startsWith("/service/v1/checkpoints/")));
    }

    // ------------------------------------------------------------------------------------------------------------

    private String state(String id) {
        try {
            JsonNode summary = JSON.readTree(get(API + "/" + id, ISSUER.adminToken()).body()).path("summary");
            return summary.path("state").asString() + " " + summary.path("authorityState").asString("");
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    private static void until(BooleanSupplier condition) throws InterruptedException {
        long end = System.nanoTime() + Duration.ofSeconds(20).toNanos();
        while (!condition.getAsBoolean()) {
            assertThat(System.nanoTime()).as("waited too long").isLessThan(end);
            Thread.sleep(50);
        }
    }

    private static String status(String id, String digest, String state, String attempts) {
        return "{\"operationId\":\"" + id + "\",\"digest\":\"" + digest + "\",\"state\":\"" + state + "\",\"attempts\":[" + attempts + "]}";
    }

    private static String answers(String first, String second) {
        Instant now = Instant.now();
        return "{\"askedAt\":\"" + now + "\",\"finishedAt\":\"" + now + "\",\"answers\":[{\"answer\":\"" + first + "\",\"times\":1},{\"answer\":\""
                + second + "\",\"times\":5}]}";
    }

    private HttpResponse<String> post(String body, String token) throws Exception {
        return send("POST", API, body, token);
    }

    private HttpResponse<String> get(String path, String token) throws Exception {
        return send("GET", path, null, token);
    }

    private HttpResponse<String> send(String method, String path, String body, String token) throws Exception {
        HttpRequest.Builder request = HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + port + path))
                .method(method, body == null ? BodyPublishers.noBody() : BodyPublishers.ofString(body)).header("Content-Type", "application/json");
        if (token != null) {
            request.header("Authorization", "Bearer " + token);
        }
        return http.send(request.build(), BodyHandlers.ofString());
    }

    private HttpResponse<String> service(String method, String path, String body, Store peer) throws Exception {
        HttpClient client = HttpClient.newBuilder().sslContext(ServiceTls.clientContext(peer.path(), peer.password(), PKI.truststore().path(),
                PKI.truststore().password(), CORE)).version(HttpClient.Version.HTTP_1_1).build();
        return client.send(HttpRequest.newBuilder(URI.create("https://127.0.0.1:" + listener.localPort() + path))
                .method(method, body == null ? BodyPublishers.noBody() : BodyPublishers.ofString(body)).header("Content-Type", "application/json").build(),
                BodyHandlers.ofString());
    }
}
