package io.identivyr.app.approvalauthority.channel;

import static io.identivyr.app.approvalauthority.support.Authority.APPROVER;
import static io.identivyr.app.approvalauthority.support.Authority.CORE;
import static io.identivyr.app.approvalauthority.support.Authority.EXECUTOR;
import static io.identivyr.app.approvalauthority.support.Authority.OTHER_EXECUTOR;
import static io.identivyr.app.approvalauthority.support.Authority.REQUESTER;
import static io.identivyr.app.approvalauthority.support.Authority.checkpoint;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.identivyr.app.approvalauthority.AuthorityApiWitness;
import io.identivyr.app.approvalauthority.operation.OperationService;
import io.identivyr.app.approvalauthority.operation.OperationService.Checkpoint;
import io.identivyr.app.approvalauthority.operation.OperationView.State;
import io.identivyr.app.approvalauthority.operation.Person;
import io.identivyr.app.approvalauthority.support.Authority;
import io.identivyr.app.approvalauthority.support.AuthorityRuntime;
import io.identivyr.app.approvalauthority.support.Browser;
import io.identivyr.approval.RoleBindingDeletion;
import io.identivyr.testsupport.TestServicePki.Store;
import io.identivyr.testsupport.TestServicePki.Usage;
import io.identivyr.testsupport.TestServicePki.Validity;
import io.identivyr.testsupport.api.ApiDescription;
import io.identivyr.testsupport.api.ShowsApi;
import java.io.IOException;
import java.net.Socket;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.net.http.HttpTimeoutException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.security.KeyStore;
import java.sql.Connection;
import java.time.Duration;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;
import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.TrustManagerFactory;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

/** The mutual-TLS port: who may ask what, the shape of requests and answers, and repetition. */
@ShowsApi(value = {"PUT /service/v1/operations/{id}", "GET /service/v1/operations/{id}", "PUT /service/v1/checkpoints/{sequence}",
        "GET /service/v1/work", "PUT /service/v1/operations/{id}/attempts/{grantId}",
        "PUT /service/v1/operations/{id}/attempts/{grantId}/outcome"}, also = {"* /service/* 4*", "* /service/* 503"})
class ChannelIT extends AuthorityRuntime {

    private static final JsonMapper JSON = JsonMapper.builder().build();
    private static final ApiDescription API = ApiDescription.read(AuthorityApiWitness.FILE);
    private static HttpClient core;
    private static HttpClient executor;
    private static HttpClient otherExecutor;

    @Autowired
    private OperationService operations;
    @Autowired
    private ChannelListener listener;

    @BeforeAll
    static void clients() throws Exception {
        core = client(PKI.issue(CORE, Usage.CLIENT), "TLSv1.3");
        executor = client(PKI.issue(EXECUTOR, Usage.CLIENT), "TLSv1.3");
        otherExecutor = client(PKI.issue(OTHER_EXECUTOR, Usage.CLIENT), "TLSv1.3");
    }

    @BeforeEach
    void empty() {
        DATABASE.reset();
        CLOCK.reset();
    }

    @Test
    void theWholePathOverTheChannel() throws Exception {
        RoleBindingDeletion o = Authority.operation(CLOCK);
        Checkpoint c = checkpoint();
        String body = submission(o, c);
        assertThat(send(core, "PUT", path(o), body).statusCode()).isEqualTo(201);
        assertThat(send(core, "PUT", path(o), body).statusCode()).isEqualTo(200);
        assertThat(json(send(core, "GET", path(o), null)).get("state").asString()).isEqualTo("AWAITING_REQUESTER");
        assertThat(send(executor, "GET", "/work", null).body()).isEqualTo("{\"operations\":[]}");
        approve(o);

        JsonNode item = json(send(executor, "GET", "/work", null)).get("operations").get(0);
        assertThat(item.get("operationId").asString()).isEqualTo(o.operationId().toString());
        assertThat(item.get("digest").asString()).isEqualTo(o.digest());
        assertThat(item.get("document").asString().getBytes(StandardCharsets.UTF_8)).isEqualTo(o.canonicalBytes());
        assertThat(item.get("open").isNull()).isTrue();

        UUID grant = UUID.randomUUID();
        var first = send(executor, "PUT", path(o) + "/attempts/" + grant, null);
        assertThat(first.statusCode()).isEqualTo(201);
        var again = send(executor, "PUT", path(o) + "/attempts/" + grant, null);
        assertThat(again.statusCode()).isEqualTo(200);
        assertThat(again.body()).isEqualTo(first.body());
        var verified = Authority.verifier(EXECUTOR, CLOCK).verify(json(first).get("grant").asString(),
                RoleBindingDeletion.parse(json(first).get("document").asString().getBytes(StandardCharsets.UTF_8)));
        assertThat(verified.grantId()).isEqualTo(grant);
        assertThat(json(send(executor, "GET", "/work", null)).get("operations").get(0).get("open").toString())
                .isEqualTo("{\"grantId\":\"" + grant + "\",\"outcome\":null}");

        JsonNode claimed = json(send(core, "GET", path(o), null)).get("attempts").get(0);
        assertThat(claimed.get("outcome").isNull()).isTrue();
        assertThat(claimed.get("reportedAt").isNull()).isTrue();

        String outcome = path(o) + "/attempts/" + grant + "/outcome";
        assertThat(send(executor, "PUT", outcome, "{\"outcome\":\"UNKNOWN\"}").statusCode()).isEqualTo(204);
        assertThat(json(send(executor, "GET", "/work", null)).get("operations").get(0).get("open").get("outcome").asString()).isEqualTo("UNKNOWN");
        error(send(executor, "PUT", path(o) + "/attempts/" + UUID.randomUUID(), null), 409, "attempt_open");
        Instant before = CLOCK.instant().truncatedTo(ChronoUnit.MICROS);
        assertThat(send(executor, "PUT", outcome, "{\"outcome\":\"APPLIED\"}").statusCode()).isEqualTo(204);
        Instant after = CLOCK.instant();
        assertThat(send(executor, "PUT", outcome, "{\"outcome\":\"APPLIED\"}").statusCode()).isEqualTo(204);
        error(send(executor, "PUT", outcome, "{\"outcome\":\"NOT_APPLIED\"}"), 409, "outcome_final");
        JsonNode status = json(send(core, "GET", path(o), null));
        assertThat(status.get("state").asString()).isEqualTo("CONCLUDED");
        assertThat(status.get("attempts").size()).isEqualTo(1);
        JsonNode attempt = status.get("attempts").get(0);
        assertThat(attempt.get("number").asInt()).isEqualTo(1);
        assertThat(attempt.get("grantId").asString()).isEqualTo(grant.toString());
        assertThat(attempt.get("outcome").asString()).isEqualTo("APPLIED");
        String metrics = HttpClient.newHttpClient().send(HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + METRICS_PORT + "/metrics")).build(),
                HttpResponse.BodyHandlers.ofString()).body();
        assertThat(metrics).contains("identivyr_attempts{outcome=\"APPLIED\"} 1\n", "identivyr_attempts{outcome=\"UNKNOWN\"} 0\n", "identivyr_halted{scope=\"all\"} 0\n",
                "identivyr_http_requests_seconds_count{route=\"/service/v1/operations/{id}\",method=\"PUT\",status=\"201\"}")
                .doesNotContain(o.operationId().toString(), grant.toString(), o.name(), o.namespace(), REQUESTER, EXECUTOR);
        // Repeating the report does not move it.
        assertThat(Instant.parse(attempt.get("reportedAt").asString())).isBetween(before, after);
    }

    @Test
    void aCoreThatTakesAllItCanStopsNeitherAHaltNorTheExecutor() throws Exception {
        RoleBindingDeletion approved = submitted();
        approve(approved);
        UUID grant = UUID.randomUUID();
        assertThat(send(executor, "PUT", path(approved) + "/attempts/" + grant, null).statusCode()).isEqualTo(201);
        IDP.next(IDP.login(REQUESTER, "rita", "remediation-requester"));
        Browser requester = new Browser();
        var pages = requester.get(ORIGIN + "/approval");
        List<CompletableFuture<Integer>> submissions = new ArrayList<>();
        try (Connection slow = DATABASE.app()) {
            // Every submission now waits in the database, with the connection it has taken.
            slow.setAutoCommit(false);
            slow.createStatement().execute("SELECT pg_advisory_xact_lock(" + 0x4944564155535542L + ")");
            // One ledger position for all: they arrive in any order.
            Checkpoint position = checkpoint();
            for (int i = 0; i < 12; i++) {
                RoleBindingDeletion o = Authority.operation(CLOCK);
                String body = submission(o, position);
                submissions.add(CompletableFuture.supplyAsync(() -> {
                    try {
                        return send(core, "PUT", path(o), body).statusCode();
                    } catch (IOException | InterruptedException e) {
                        throw new IllegalStateException(e);
                    }
                }, Thread::startVirtualThread));
            }
            Thread.sleep(1000);
            Instant start = Instant.now();
            assertThat(requester.press(pages, "/approval/halt").statusCode()).isEqualTo(200);
            assertThat(operations.halted()).isTrue();
            assertThat(send(executor, "PUT", path(approved) + "/attempts/" + grant + "/outcome", "{\"outcome\":\"APPLIED\"}").statusCode())
                    .isEqualTo(204);
            assertThat(Duration.between(start, Instant.now())).isLessThan(Duration.ofSeconds(3));
            slow.rollback();
        }
        List<Integer> answers = submissions.stream().map(CompletableFuture::join).toList();
        assertThat(answers).containsOnly(201, 503).filteredOn(s -> s == 201).hasSize(ChannelShare.REQUESTS);
    }

    @Test
    void aCoreThatSendsSlowBodiesDoesNotStopTheExecutor() throws Exception {
        List<Socket> connections = new ArrayList<>();
        try {
            var sockets = context(PKI.issue(CORE, Usage.CLIENT)).getSocketFactory();
            for (int i = 0; i < 24; i++) {
                Socket s = sockets.createSocket("localhost", listener.localPort());
                connections.add(s);
                s.setSoTimeout(5000);
                s.getOutputStream().write(("PUT /service/v1/operations/" + UUID.randomUUID() + " HTTP/1.1\r\nHost: localhost\r\n"
                        + "Content-Type: application/json\r\nContent-Length: 16000\r\n\r\n{").getBytes(StandardCharsets.US_ASCII));
                Thread.startVirtualThread(() -> {
                    try {
                        while (true) {
                            Thread.sleep(500);
                            s.getOutputStream().write(' ');
                        }
                    } catch (IOException | InterruptedException e) {
                        // Closed, here or by the authority.
                    }
                });
            }
            Thread.sleep(1500);
            HttpClient another = client(PKI.issue(EXECUTOR, Usage.CLIENT), "TLSv1.3");
            assertThat(another.sendAsync(HttpRequest.newBuilder(URI.create("https://localhost:" + listener.localPort() + "/service/v1/work")).build(),
                    HttpResponse.BodyHandlers.ofString()).get(5, TimeUnit.SECONDS).statusCode()).isEqualTo(200);
        } finally {
            for (Socket s : connections) {
                s.close();
            }
        }
    }

    @Test
    void eachIdentityHasItsOwnRequests() throws Exception {
        RoleBindingDeletion o = submitted();
        approve(o);
        String attempt = path(o) + "/attempts/" + UUID.randomUUID();
        for (String[] r : new String[][] {{"GET", "/work"}, {"PUT", attempt}, {"PUT", attempt + "/outcome"}}) {
            assertThat(send(core, r[0], r[1], r[0].equals("PUT") ? "{\"outcome\":\"APPLIED\"}" : null).statusCode()).as(r[1]).isEqualTo(403);
        }
        for (String[] r : new String[][] {{"PUT", path(o)}, {"GET", path(o)}, {"PUT", "/checkpoints/1"}}) {
            assertThat(send(executor, r[0], r[1], r[0].equals("PUT") ? "{}" : null).statusCode()).as(r[1]).isEqualTo(403);
        }
        // Another executor does not learn that the operation exists.
        error(send(otherExecutor, "PUT", attempt, null), 404, "not_found");
        assertThat(send(otherExecutor, "GET", "/work", null).body()).isEqualTo("{\"operations\":[]}");
        assertThat(operations.find(o.operationId()).orElseThrow().attempts()).isEmpty();
    }

    @Test
    void noServiceDecidesOrReachesThePages() throws Exception {
        RoleBindingDeletion o = submitted();
        for (HttpClient client : new HttpClient[] {core, executor}) {
            for (String decision : new String[] {"/confirm", "/approve", "/revoke"}) {
                assertThat(call(client, "POST", "/service/v1" + path(o) + decision, "{}").statusCode()).isEqualTo(403);
                assertThat(call(client, "POST", "/approval" + path(o) + decision, "{}").statusCode()).isEqualTo(403);
            }
            assertThat(call(client, "GET", "/approval", null).statusCode()).isEqualTo(403);
            assertThat(call(client, "GET", "/actuator/health", null).statusCode()).isEqualTo(403);
        }
        assertThat(operations.find(o.operationId()).orElseThrow().stored()).isEqualTo(State.AWAITING_REQUESTER);
    }

    @Test
    void onlyConfiguredServicesOfTheServiceAuthorityAreHeard() throws Exception {
        for (String identity : new String[] {"spiffe://identivyr.lab/read-plane/default", "spiffe://identivyr.lab/executor/not-configured",
            EXECUTOR + "/more", Authority.IDENTITY, null}) {
            assertThat(send(client(PKI.issue(identity, Usage.CLIENT), "TLSv1.3"), "GET", "/work", null).statusCode()).isEqualTo(401);
        }
        for (Store store : new Store[] {PKI.issue(EXECUTOR, Usage.CLIENT, Validity.VALID, false), PKI.issue(EXECUTOR, Usage.CLIENT, Validity.EXPIRED, true),
            PKI.issue(EXECUTOR, Usage.SERVER), null}) {
            assertThatThrownBy(() -> send(client(store, "TLSv1.3"), "GET", "/work", null)).isInstanceOf(IOException.class)
                    .isNotInstanceOf(HttpTimeoutException.class);
        }
        assertThatThrownBy(() -> send(client(PKI.issue(EXECUTOR, Usage.CLIENT), "TLSv1.2"), "GET", "/work", null)).isInstanceOf(IOException.class)
                    .isNotInstanceOf(HttpTimeoutException.class);
    }

    @Test
    void malformedRequestsChangeNothing() throws Exception {
        RoleBindingDeletion o = Authority.operation(CLOCK);
        String good = submission(o, checkpoint());
        for (String bad : new String[] {"", "[]", "{", good + "{}", good.replace("\"impact\"", "\"other\""), good.replaceFirst("\\{", "{\"impact\":\"x\","),
            good.replaceFirst("\\{", "{\"more\":1,"), good.replace("\"sequence\":", "\"sequence\":1.5,\"x\":"), good.replaceAll("\"sequence\":\\d+", "\"sequence\":1.5"),
            good.replaceAll("\"sequence\":\\d+", "\"sequence\":99999999999999999999"), good.replaceAll("\"sequence\":\\d+", "\"sequence\":0"),
            good.replaceAll("\"sequence\":\\d+", "\"sequence\":" + (Checkpoint.MAX_SEQUENCE + 1)),
            good.replaceAll("\"hash\":\"..", "\"hash\":\"zz"), good.replaceAll("\"hash\":\"..", "\"hash\":\""), good.replaceAll("\"ledger\":\\{.*?}", "\"ledger\":null"),
            good.replaceAll("\"document\":\".*?[^\\\\]\",", "\"document\":null,"), good.replace("\"impact\":\"", "\"impact\":\"" + "x".repeat(ChannelController.MAX_BODY)),
            good.replaceAll("\"hash\":\"[0-9a-f]{64}\"", "\"hash\":" + "1".repeat(64)), padded(good, ChannelController.MAX_BODY + 1)}) {
            assertThat(bad).isNotEqualTo(good);
            error(send(core, "PUT", path(o), bad), 400, "invalid");
        }
        error(send(core, "PUT", "/operations/" + UUID.randomUUID(), good), 400, "invalid");
        error(send(core, "PUT", "/operations/" + o.operationId().toString().toUpperCase(java.util.Locale.ROOT), good), 400, "invalid");
        error(send(core, "GET", path(o), null), 404, "not_found");
        error(send(core, "GET", "/operations/x", null), 400, "invalid");
        for (String sequence : new String[] {"0", "x", "01", "1".repeat(19), "9".repeat(18), "9007199254740992"}) {
            error(send(core, "PUT", "/checkpoints/" + sequence, "{\"hash\":\"" + "ab".repeat(32) + "\"}"), 400, "invalid");
        }
        assertThat(DATABASE.superuser("SELECT count(*) FROM approval.core_checkpoint")).isEqualTo("0");
        assertThat(send(core, "PUT", path(o), padded(good, ChannelController.MAX_BODY)).statusCode()).isEqualTo(201);
        approve(o);
        error(send(executor, "PUT", path(o) + "/attempts/x", null), 400, "invalid");
        UUID grant = UUID.randomUUID();
        send(executor, "PUT", path(o) + "/attempts/" + grant, null);
        for (String bad : new String[] {"{\"outcome\":\"DONE\"}", "{\"outcome\":null}", "{}"}) {
            error(send(executor, "PUT", path(o) + "/attempts/" + grant + "/outcome", bad), 400, "invalid");
        }
    }

    @Test
    void aBodyIsTakenOnlyWithTheDescribedFields() throws Exception {
        RoleBindingDeletion o = Authority.operation(CLOCK);
        Checkpoint c = checkpoint();
        String attempt = path(o) + "/attempts/" + UUID.randomUUID() + "/outcome";
        for (Object[] r : new Object[][] {{core, "/operations/{id}", path(o), submission(o, c)},
            {core, "/checkpoints/{sequence}", "/checkpoints/" + c.sequence(), hash(c)},
            {executor, "/operations/{id}/attempts/{grantId}/outcome", attempt, "{\"outcome\":\"APPLIED\"}"}}) {
            for (var variant : API.variants("PUT /service/v1" + r[1], (String) r[3]).entrySet()) {
                assertThat(send((HttpClient) r[0], "PUT", (String) r[2], variant.getKey()).statusCode() != 400).as(r[2] + " " + variant.getKey())
                        .isEqualTo(variant.getValue());
            }
        }
    }

    @Test
    void theCoresCheckpointsAreKept() throws Exception {
        Checkpoint one = checkpoint();
        Checkpoint two = checkpoint();
        assertThat(send(core, "PUT", "/checkpoints/" + two.sequence(), hash(two)).statusCode()).isEqualTo(204);
        assertThat(send(core, "PUT", "/checkpoints/" + two.sequence(), hash(two)).statusCode()).isEqualTo(204);
        error(send(core, "PUT", "/checkpoints/" + one.sequence(), hash(one)), 409, "checkpoint_rewound");
        RoleBindingDeletion o = Authority.operation(CLOCK);
        error(send(core, "PUT", path(o), submission(o, one)), 409, "checkpoint_rewound");
    }

    @Test
    void refusalsHaveACodeAndTheHaltIsOne() throws Exception {
        RoleBindingDeletion o = submitted();
        error(send(executor, "PUT", path(o) + "/attempts/" + UUID.randomUUID(), null), 409, "wrong_state");
        approve(o);
        operations.halt(person(APPROVER), true);
        error(send(executor, "PUT", path(o) + "/attempts/" + UUID.randomUUID(), null), 409, "halted");
        assertThat(send(executor, "GET", "/work", null).body()).isEqualTo("{\"operations\":[]}");
    }

    /** For every route: a certificate that is not configured, and a database that does not answer. */
    @Test
    void everyRouteRefusesInTheSameWay() throws Exception {
        RoleBindingDeletion o = submitted();
        Checkpoint c = checkpoint();
        String attempt = path(o) + "/attempts/" + UUID.randomUUID();
        String report = "{\"outcome\":\"APPLIED\"}";
        error(send(executor, "PUT", attempt + "/outcome", report), 404, "not_found");
        HttpClient unknown = client(PKI.issue("spiffe://identivyr.lab/read-plane/default", Usage.CLIENT), "TLSv1.3");
        DATABASE.superuser("ALTER SCHEMA approval RENAME TO hidden");
        try {
            for (Object[] r : new Object[][] {{core, "PUT", path(o), submission(o, c)}, {core, "GET", path(o), null},
                {core, "PUT", "/checkpoints/" + c.sequence(), hash(c)}, {executor, "GET", "/work", null}, {executor, "PUT", attempt, null},
                {executor, "PUT", attempt + "/outcome", report}}) {
                assertThat(send(unknown, (String) r[1], (String) r[2], (String) r[3]).statusCode()).as((String) r[2]).isEqualTo(401);
                error(send((HttpClient) r[0], (String) r[1], (String) r[2], (String) r[3]), 503, "unavailable");
            }
        } finally {
            DATABASE.superuser("ALTER SCHEMA hidden RENAME TO approval");
        }
    }

    private RoleBindingDeletion submitted() throws Exception {
        RoleBindingDeletion o = Authority.operation(CLOCK);
        assertThat(send(core, "PUT", path(o), submission(o, checkpoint())).statusCode()).isEqualTo(201);
        return o;
    }

    private void approve(RoleBindingDeletion o) {
        operations.confirm(person(REQUESTER), o.operationId(), o.digest());
        operations.approve(person(APPROVER), o.operationId(), o.digest());
    }

    /** The same content, with spaces up to this many bytes. */
    private static String padded(String body, int size) {
        return body + " ".repeat(size - body.getBytes(java.nio.charset.StandardCharsets.UTF_8).length);
    }

    private static Person person(String id) {
        return new Person(id, "name", CLOCK.instant(), CLOCK.instant().plusSeconds(10));
    }

    private static String submission(RoleBindingDeletion o, Checkpoint c) {
        return JSON.writeValueAsString(new java.util.TreeMap<>(Map.of("document", new String(o.canonicalBytes(), StandardCharsets.UTF_8), "impact", "text",
                "ledger", new java.util.TreeMap<>(Map.of("sequence", c.sequence(), "hash", HexFormat.of().formatHex(c.hash()))))));
    }

    private static String hash(Checkpoint c) {
        return "{\"hash\":\"" + HexFormat.of().formatHex(c.hash()) + "\"}";
    }

    private static String path(RoleBindingDeletion o) {
        return "/operations/" + o.operationId();
    }

    private static JsonNode json(HttpResponse<String> response) {
        return JSON.readTree(response.body());
    }

    private static void error(HttpResponse<String> response, int status, String code) {
        assertThat(response.body()).isEqualTo("{\"error\":\"" + code + "\"}");
        assertThat(response.statusCode()).isEqualTo(status);
    }

    private HttpResponse<String> send(HttpClient client, String method, String path, String body) throws IOException, InterruptedException {
        return call(client, method, "/service/v1" + path, body);
    }

    private HttpResponse<String> call(HttpClient client, String method, String path, String body) throws IOException, InterruptedException {
        var request = HttpRequest.newBuilder(URI.create("https://localhost:" + listener.localPort() + path))
                .method(method, body == null ? HttpRequest.BodyPublishers.noBody() : HttpRequest.BodyPublishers.ofString(body));
        if (body != null) {
            request.header("Content-Type", "application/json");
        }
        return client.send(request.build(), HttpResponse.BodyHandlers.ofString());
    }

    private static HttpClient client(Store store, String protocol) throws Exception {
        return HttpClient.newBuilder().sslContext(context(store)).version(HttpClient.Version.HTTP_1_1)
                .sslParameters(new SSLParameters(null, new String[] {protocol})).build();
    }

    private static SSLContext context(Store store) throws Exception {
        KeyManagerFactory keys = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
        if (store != null) {
            keys.init(load(store), store.password());
        }
        TrustManagerFactory trust = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
        trust.init(load(PKI.truststore()));
        SSLContext context = SSLContext.getInstance("TLS");
        context.init(store == null ? null : keys.getKeyManagers(), trust.getTrustManagers(), null);
        return context;
    }

    private static KeyStore load(Store store) throws Exception {
        KeyStore loaded = KeyStore.getInstance("PKCS12");
        try (var in = Files.newInputStream(store.path())) {
            loaded.load(in, store.password());
        }
        return loaded;
    }
}
