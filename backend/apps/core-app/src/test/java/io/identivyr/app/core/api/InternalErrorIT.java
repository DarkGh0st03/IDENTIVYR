package io.identivyr.app.core.api;

import static org.assertj.core.api.Assertions.assertThat;

import io.identivyr.app.core.observation.ObservationIngestListener;
import io.identivyr.app.core.persistence.PlatformTestDatabase;
import io.identivyr.app.core.projection.RemediationCluster;
import io.identivyr.app.core.remediation.AccessReviewController;
import io.identivyr.app.core.security.LocalIssuer;
import io.identivyr.evidence.LedgerUnavailableException;
import io.identivyr.observation.CanonicalJson;
import io.identivyr.observation.ConnectorInstanceId;
import io.identivyr.observation.CoverageBoundary;
import io.identivyr.observation.CoverageBoundary.PartitionScope;
import io.identivyr.observation.DiscoveryMode;
import io.identivyr.observation.ObjectType;
import io.identivyr.observation.ObservationWireFormat;
import io.identivyr.observation.Partition;
import io.identivyr.observation.RunId;
import io.identivyr.observation.RunStart;
import io.identivyr.observation.SourceSystemKey;
import io.identivyr.platform.security.ServiceTls;
import io.identivyr.testsupport.TestServicePki;
import io.identivyr.testsupport.TestServicePki.Store;
import io.identivyr.testsupport.TestServicePki.Usage;
import io.identivyr.testsupport.api.ApiDescription;
import io.identivyr.testsupport.api.ShowsApi;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpRequest.BodyPublishers;
import java.net.http.HttpResponse;
import java.net.http.HttpResponse.BodyHandlers;
import java.nio.file.Files;
import java.time.Duration;
import java.time.Instant;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.boot.test.system.CapturedOutput;
import org.springframework.boot.test.system.OutputCaptureExtension;
import org.springframework.context.annotation.Import;
import org.springframework.test.annotation.DirtiesContext;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.web.servlet.HandlerInterceptor;
import org.springframework.web.servlet.config.annotation.InterceptorRegistry;
import org.springframework.web.servlet.config.annotation.WebMvcConfigurer;

/**
 * What a caller is told when the core itself fails, on the administrators' port and on the two service channels: that it
 * failed, and nothing else. A refusal is for who may not ask, and only a refusal is one.
 */
@ShowsApi(also = {"* 500", "GET /api/v1/admin/session 503", "* /service/v1/access-reviews* 503"})
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
@Import(InternalErrorIT.Fault.class)
@ExtendWith(OutputCaptureExtension.class)
@DirtiesContext
class InternalErrorIT {

    private static final String SESSION = AdminSessionController.PATH;
    private static final String REVIEWS = AccessReviewController.PATH;
    private static final RunId RUN_ID = RunId.random();
    private static final String RUN = "/service/v1/observation-runs/" + RUN_ID.value();
    private static final String CORRELATION = "X-Correlation-Id";
    private static final String DETAIL = "a detail that nobody outside may read";
    private static final String CORE = "spiffe://identivyr.lab/core";
    private static final String VERIFIER = "spiffe://identivyr.lab/verifier";
    private static final String READ_PLANE = "spiffe://identivyr.lab/read-plane/default";

    private static final LocalIssuer ISSUER = new LocalIssuer();
    private static final PlatformTestDatabase DB = PlatformTestDatabase.dedicated();
    private static final RemediationCluster CLUSTER = new RemediationCluster(DB);
    private static final TestServicePki PKI;
    private static final Store SERVER;
    private static final Store CLIENT;
    private static final Store VERIFYING;
    private static final Store READING;

    static {
        try {
            PKI = TestServicePki.create(Files.createTempDirectory("identivyr-error-pki"));
            SERVER = PKI.issue(CORE, Usage.SERVER);
            CLIENT = PKI.issue(CORE, Usage.CLIENT);
            VERIFYING = PKI.issue(VERIFIER, Usage.CLIENT);
            READING = PKI.issue(READ_PLANE, Usage.CLIENT);
        } catch (Exception e) {
            throw new ExceptionInInitializerError(e);
        }
    }

    /** An error where every permitted request passes: by default one of programming. */
    @TestConfiguration
    static class Fault implements WebMvcConfigurer {

        static volatile boolean on;
        static volatile RuntimeException error;

        @Override
        public void addInterceptors(InterceptorRegistry registry) {
            registry.addInterceptor(new HandlerInterceptor() {
                @Override
                public boolean preHandle(HttpServletRequest request, HttpServletResponse response, Object handler) {
                    if (on) {
                        throw error == null ? new IllegalStateException(DETAIL) : error;
                    }
                    return true;
                }
            });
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
        // Short, so that the paused database is noticed within seconds.
        registry.add("spring.datasource.url", () -> DB.jdbcUrl() + "?connectTimeout=2&socketTimeout=3&loginTimeout=3");
        registry.add("spring.datasource.hikari.connection-timeout", () -> "2000");
        registry.add("identivyr.security.admin-oidc.issuer-uri", ISSUER::issuer);
        registry.add("identivyr.security.admin-oidc.jwk-set-uri", ISSUER::jwkSetUri);
        String i = "identivyr.observation-ingest.";
        String r = "identivyr.remediation.";
        Map<String, String> all = new HashMap<>(Map.of(i + "enabled", "true", i + "port", "0", i + "keystore", SERVER.path().toString(),
                i + "keystore-password", SERVER.passwordText(), i + "truststore", PKI.truststore().path().toString(),
                i + "truststore-password", PKI.truststore().passwordText(), i + "clients[0].identity", READ_PLANE));
        all.putAll(CLUSTER.policy(i + "clients[0].connector-instances[0]."));
        all.putAll(Map.of(r + "enabled", "true", r + "authority.identity", "spiffe://identivyr.lab/approval-authority",
                r + "authority.endpoint", "https://127.0.0.1:1", r + "authority.keystore", CLIENT.path().toString(),
                r + "authority.keystore-password", CLIENT.passwordText(), r + "authority.truststore", PKI.truststore().path().toString(),
                r + "authority.truststore-password", PKI.truststore().passwordText(), r + "authority-page", "http://localhost:8090/",
                r + "verifier", VERIFIER));
        all.putAll(Map.of(r + "sources[0].source", CLUSTER.source, r + "sources[0].executor", "spiffe://identivyr.lab/executor/kubernetes"));
        all.forEach((k, v) -> registry.add(k, () -> v));
    }

    @AfterEach
    void repair() {
        Fault.on = false;
        Fault.error = null;
    }

    @AfterAll
    static void stop() {
        ISSUER.close();
        DB.close();
    }

    @Test
    @DisplayName("An unexpected error is a 500 on every channel, with nothing but the correlation id, and no refusal is recorded")
    void unexpectedError(CapturedOutput output) throws Exception {
        String before = denials();
        Fault.on = true;

        HttpResponse<String> admin = admin("GET", SESSION, ISSUER.adminToken(), CORRELATION, "case-500");
        saysOnly(admin, 500);
        assertThat(admin.headers().firstValue(CORRELATION)).hasValue("case-500");
        HttpResponse<String> verifier = service("GET", REVIEWS, VERIFYING);
        saysOnly(verifier, 500);
        HttpResponse<String> readPlane = service("PUT", RUN, READING);
        saysOnly(readPlane, 500);

        assertThat(denials()).as("a failure is not a refusal").isEqualTo(before);
        // Whoever runs the core finds each of them by its id.
        for (HttpResponse<String> answer : List.of(admin, verifier, readPlane)) {
            assertThat(output.getAll()).contains("correlation id " + answer.headers().firstValue(CORRELATION).orElseThrow());
        }
        Fault.on = false;
        assertThat(admin("GET", SESSION, ISSUER.adminToken()).statusCode()).isEqualTo(200);
    }

    @Test
    @DisplayName("Every route that is described says 500 for an unexpected error")
    void everyRoute() throws Exception {
        Fault.on = true;
        for (String route : ApiDescription.read(CoreApiWitness.FILE).routes()) {
            String[] parts = route.split(" ");
            String path = parts[1].replaceAll("\\{\\w+}", UUID.randomUUID().toString());
            saysOnly(path.startsWith("/api/") ? admin(parts[0], path, ISSUER.adminToken())
                    : service(parts[0], path, path.startsWith(REVIEWS) ? VERIFYING : READING), 500);
        }
    }

    @Test
    @DisplayName("While the database does not answer, every channel says 503")
    void unavailableDependency(CapturedOutput output) throws Exception {
        var docker = DB.container().getDockerClient();
        String id = DB.container().getContainerId();
        docker.pauseContainerCmd(id).exec();
        try {
            saysOnly(admin("GET", SESSION, ISSUER.adminToken()), 503);
            saysOnly(service("GET", REVIEWS, VERIFYING), 503);
            saysOnly(service("PUT", REVIEWS + "/" + UUID.randomUUID(), VERIFYING,
                    "{\"askedAt\":\"2026-12-24T10:00:00Z\",\"finishedAt\":\"2026-12-24T10:00:01Z\",\"answers\":[]}"), 503);
            // The read plane also gets the code of its contract, as before.
            SourceSystemKey source = new SourceSystemKey(CLUSTER.source);
            HttpResponse<String> readPlane = service("PUT", RUN, READING, CanonicalJson.write(ObservationWireFormat.encode(new RunStart(RUN_ID,
                    source, new ConnectorInstanceId(CLUSTER.source), "kubernetes", "0.1.0", DiscoveryMode.FULL, Optional.empty(),
                    new CoverageBoundary(source, List.of(new PartitionScope(new Partition("cluster"), List.of(new ObjectType("k8s.cluster-role")))), List.of()),
                    Set.of("FULL_DISCOVERY"), Instant.now()))));
            assertThat(readPlane.statusCode()).isEqualTo(503);
            assertThat(readPlane.body()).isEqualTo("{\"error\":\"store-unavailable\"}");
            assertThat(readPlane.headers().firstValue(CORRELATION)).isPresent();
            assertThat(output.getAll()).contains("correlation id " + readPlane.headers().firstValue(CORRELATION).orElseThrow());
        } finally {
            docker.unpauseContainerCmd(id).exec();
        }
    }

    @Test
    @DisplayName("The verifier is told 503 also when only the ledger does not answer")
    void unavailableLedger() throws Exception {
        Fault.error = new LedgerUnavailableException(DETAIL, null);
        Fault.on = true;
        saysOnly(service("GET", REVIEWS, VERIFYING), 503);
    }

    @Test
    @DisplayName("A correlation id that is not well formed is not repeated, neither in the answer nor in the log")
    void correlationIdOfTheCaller(CapturedOutput output) throws Exception {
        Fault.on = true;
        String supplied = "not well-formed";
        saysOnly(admin("GET", SESSION, ISSUER.adminToken(), CORRELATION, supplied), 500);
        saysOnly(service("GET", REVIEWS, VERIFYING, "{}", CORRELATION, supplied), 500);
        saysOnly(service("PUT", RUN, READING, "{}", CORRELATION, supplied), 500);
        assertThat(output.getAll()).doesNotContain(supplied);
    }

    @Test
    @DisplayName("A request that the framework itself turns down keeps its own status")
    void turnedDown() throws Exception {
        saysOnly(admin("GET", SESSION, ISSUER.adminToken(), "Accept", "application/xml"), 406);
        // An address that is not well formed is turned down before anything is known about who asks.
        saysOnly(admin("GET", "/api/v1/admin//session", null), 400);
    }

    @Test
    @DisplayName("Whoever may not ask is refused, also while the core fails, and the refusal is recorded")
    void refusals() throws Exception {
        for (boolean failing : new boolean[] {false, true}) {
            Fault.on = failing;
            int before = Integer.parseInt(denials());
            String nobody = ISSUER.token(c -> c.claim("resource_access", Map.of()));
            HttpResponse<String> refused = admin("GET", SESSION, nobody);
            saysOnly(refused, 403);
            assertThat(refused.headers().firstValue("WWW-Authenticate").orElse("")).contains("insufficient_scope");
            assertThat(Integer.parseInt(denials())).isEqualTo(before + 1);
            assertThat(admin("GET", SESSION, null).statusCode()).isEqualTo(401);
            assertThat(admin("GET", SESSION, "x").statusCode()).isEqualTo(401);
            saysOnly(service("GET", REVIEWS, READING), 403);
            saysOnly(service("PUT", RUN, VERIFYING), 403);
        }
    }

    @Test
    @DisplayName("What is not listed is refused: a path that does not exist and every other method of one that does")
    void notListed() throws Exception {
        for (String method : List.of("GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS")) {
            saysOnly(admin(method, "/api/v1/admin/no-such-thing", ISSUER.adminToken()), 403);
            saysOnly(service(method, "/service/v1/no-such-thing", VERIFYING), 403);
            saysOnly(service(method, "/service/v1/no-such-thing", READING), 403);
            saysOnly(admin(method, "/no-such-thing", ISSUER.adminToken()), 401);
            if (!method.equals("GET")) {
                saysOnly(admin(method, SESSION, ISSUER.adminToken()), 403);
                saysOnly(service(method, REVIEWS, VERIFYING), 403);
            }
            if (!method.equals("PUT")) {
                saysOnly(service(method, RUN, READING), 403);
            }
        }
    }

    @Test
    @DisplayName("The page of errors tells nothing to who asks for it")
    void errorPage() throws Exception {
        for (String method : List.of("GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS")) {
            for (String token : new String[] {null, ISSUER.adminToken()}) {
                HttpResponse<String> answer = admin(method, "/error", token, "Accept", "application/json");
                saysOnly(answer, 401);
            }
            saysOnly(service(method, "/error", VERIFYING), 403);
            saysOnly(service(method, "/error", READING), 403);
        }
    }

    /** The status and, on this answer, nothing that explains it. */
    private static void saysOnly(HttpResponse<String> answer, int status) {
        assertThat(answer.statusCode()).as(answer.request().method() + " " + answer.uri().getPath()).isEqualTo(status);
        assertThat(answer.body()).as("body").isEmpty();
        assertThat(answer.headers().map().toString()).doesNotContain(DETAIL);
        if (status >= 500) {
            assertThat(answer.headers().firstValue(CORRELATION).orElse("")).as("correlation id").matches("[A-Za-z0-9-]+");
        }
    }

    private static String denials() {
        return DB.superuser("SELECT count(*) FROM identivyr.ledger_event WHERE event_type = 'admin.access.denied'");
    }

    private HttpResponse<String> admin(String method, String path, String token, String... headers) throws Exception {
        HttpRequest.Builder request = HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + port + path))
                .timeout(Duration.ofSeconds(30)).method(method, BodyPublishers.noBody());
        if (token != null) {
            request.header("Authorization", "Bearer " + token);
        }
        if (headers.length > 0) {
            request.headers(headers);
        }
        return http.send(request.build(), BodyHandlers.ofString());
    }

    private HttpResponse<String> service(String method, String path, Store peer) throws Exception {
        return service(method, path, peer, "{}");
    }

    private HttpResponse<String> service(String method, String path, Store peer, String body, String... headers) throws Exception {
        try (HttpClient client = HttpClient.newBuilder().sslContext(ServiceTls.clientContext(peer.path(), peer.password(),
                PKI.truststore().path(), PKI.truststore().password(), CORE)).version(HttpClient.Version.HTTP_1_1).build()) {
            HttpRequest.Builder request = HttpRequest.newBuilder(URI.create("https://127.0.0.1:" + listener.localPort() + path))
                    .timeout(Duration.ofSeconds(30)).method(method, BodyPublishers.ofString(body)).header("Content-Type", "application/json");
            if (headers.length > 0) {
                request.headers(headers);
            }
            return client.send(request.build(), BodyHandlers.ofString());
        }
    }
}
