package io.identivyr.app.accessverifier;

import static org.assertj.core.api.Assertions.assertThat;

import io.identivyr.app.accessverifier.LocalHttps.Reply;
import io.identivyr.app.accessverifier.LocalHttps.Request;
import io.identivyr.testsupport.CommandOutput;
import io.identivyr.testsupport.TestServicePki;
import io.identivyr.testsupport.TestServicePki.Store;
import io.identivyr.testsupport.TestServicePki.Usage;
import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.util.ArrayDeque;
import java.util.Arrays;
import java.util.Deque;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

/** The whole command, over real TLS, between a stand-in for the core and one for the cluster. */
class AccessVerifierApplicationTest {

    private static final JsonMapper JSON = JsonMapper.builder().build();
    private static final String CORE_IDENTITY = "spiffe://identivyr.lab/core";
    private static final String UID = "c0a80001-0000-4000-8000-000000000001";
    private static final String TOKEN = "cluster-token-" + UUID.randomUUID();
    private static final UUID OPERATION = UUID.fromString("e0a80001-0000-4000-8000-000000000009");
    private static final String ALLOWED = "{\"kind\":\"SubjectAccessReview\",\"status\":{\"allowed\":true,\"reason\":\"RBAC\"}}";
    private static final String DENIED = "{\"kind\":\"SubjectAccessReview\",\"status\":{\"allowed\":false}}";
    private static final String NOT_EVALUATED = "{\"kind\":\"SubjectAccessReview\",\"status\":{\"allowed\":false,\"evaluationError\":\"x\"}}";

    @TempDir
    static Path files;
    private static TestServicePki pki;
    private static Store coreKey;
    private static Store clusterKey;
    private static Store clientKey;

    private LocalHttps core;
    private LocalHttps cluster;
    private final Map<String, String> settings = new LinkedHashMap<>();
    private final Deque<Reply> clusterAnswers = new ArrayDeque<>();
    private String reviews = "[]";
    private int accepted = 204;
    /** Without the event. */
    private String printed;
    private CommandOutput event;

    @BeforeAll
    static void keys() throws Exception {
        pki = TestServicePki.create(files.resolve("pki"));
        coreKey = pki.issue(CORE_IDENTITY, Usage.SERVER);
        clusterKey = pki.issue(null, Usage.SERVER);
        clientKey = pki.issue("spiffe://identivyr.lab/verifier", Usage.CLIENT);
    }

    @BeforeEach
    void start() throws Exception {
        core = new LocalHttps(coreKey, pki.truststore(), r -> r.method().equals("GET") ? new Reply(200, "{\"reviews\":" + reviews + "}")
                : new Reply(accepted, ""));
        cluster = new LocalHttps(clusterKey, null, r -> {
            synchronized (clusterAnswers) {
                return clusterAnswers.size() > 1 ? clusterAnswers.poll() : clusterAnswers.peek();
            }
        });
        settings.putAll(Map.of("core.endpoint", core.endpoint().toString(), "core.identity", CORE_IDENTITY,
                "tls.keystore", clientKey.path().toString(), "tls.truststore", pki.truststore().path().toString(),
                "cluster.lab.uid", UID, "cluster.lab.api-server", cluster.endpoint().toString(),
                "cluster.lab.ca-file", pki.caCertificate().toString(), "verifier.pause", "PT0S", "verifier.attempts", "3",
                "verifier.timeout", "PT5S"));
    }

    @AfterEach
    void stop() {
        core.close();
        cluster.close();
    }

    @Test
    void theClusterIsAskedAsTheServiceAccountAndItsAnswersAreDelivered() throws Exception {
        reviews = "[" + review(OPERATION, "lab", UID, "\"apps\",\"deployments\",\"scale\",\"patch\",\"web\"", "\"\",\"pods\",\"\",\"get\",\"\"") + "]";
        cluster(new Reply(201, DENIED), new Reply(201, NOT_EVALUATED));
        Instant before = Instant.now();

        assertThat(run()).as(printed).isZero();

        assertThat(cluster.requests).hasSize(2).allSatisfy(r -> {
            assertThat(r.method() + " " + r.path()).isEqualTo("POST /apis/authorization.k8s.io/v1/subjectaccessreviews");
            assertThat(r.headers().get("Authorization")).containsExactly("Bearer " + TOKEN);
            assertThat(r.headers().get("Content-type")).containsExactly("application/json");
        });
        JsonNode asked = JSON.readTree(cluster.requests.getFirst().body());
        assertThat(asked).isEqualTo(JSON.readTree("""
                {"apiVersion":"authorization.k8s.io/v1","kind":"SubjectAccessReview","spec":{
                 "user":"system:serviceaccount:ci:deployer",
                 "groups":["system:serviceaccounts","system:serviceaccounts:ci","system:authenticated"],
                 "resourceAttributes":{"namespace":"payments","group":"apps","resource":"deployments","subresource":"scale",
                  "verb":"patch","name":"web"}}}"""));
        assertThat(core.requests).extracting(r -> r.method() + " " + r.path())
                .containsExactly("GET /service/v1/access-reviews", "PUT /service/v1/access-reviews/" + OPERATION);
        assertThat(core.requests).allSatisfy(r -> assertThat(r.headers()).doesNotContainKey("Authorization"));
        JsonNode delivered = JSON.readTree(core.requests.getLast().body());
        assertThat(delivered.propertyNames()).containsExactlyInAnyOrder("askedAt", "finishedAt", "answers");
        assertThat(delivered.get("answers")).isEqualTo(JSON.readTree("[{\"answer\":\"DENIED\",\"times\":1},{\"answer\":\"UNKNOWN\",\"times\":1}]"));
        assertThat(Instant.parse(delivered.get("askedAt").asString())).isBetween(before, Instant.parse(delivered.get("finishedAt").asString()));
        assertThat(printed).contains("1 answered, 0 left").doesNotContain(TOKEN);
        assertThat(event.get("event.outcome")).isEqualTo("success");
        assertThat(event.counts()).isEqualTo(Map.of("answered", 1L, "left", 0L));
    }

    @Test
    void aYesIsAskedAgainAndTheLastAnswerCounts() throws Exception {
        reviews = "[" + review(OPERATION, "lab", UID, "\"\",\"pods\",\"\",\"get\",\"\"", "\"\",\"pods\",\"\",\"list\",\"\"", "\"\",\"pods\",\"\",\"watch\",\"\"") + "]";
        // First round: yes, no, yes. Second: no for the first, yes for the third. Third: still yes.
        cluster(new Reply(201, ALLOWED), new Reply(201, DENIED), new Reply(201, ALLOWED), new Reply(201, DENIED), new Reply(201, ALLOWED));

        assertThat(run()).as(printed).isZero();

        assertThat(cluster.requests).extracting(r -> JSON.readTree(r.body()).at("/spec/resourceAttributes/verb").asString())
                .containsExactly("get", "list", "watch", "get", "watch", "watch");
        assertThat(JSON.readTree(answers())).isEqualTo(JSON.readTree(
                "[{\"answer\":\"DENIED\",\"times\":2},{\"answer\":\"DENIED\",\"times\":1},{\"answer\":\"ALLOWED\",\"times\":3}]"));
        assertThat(printed).contains("1 of 3 still allowed");

        // One question alone is asked again too.
        reviews = "[" + review(OPERATION, "lab", UID, "\"\",\"pods\",\"\",\"get\",\"\"") + "]";
        cluster(new Reply(201, ALLOWED), new Reply(201, DENIED));
        assertThat(run()).as(printed).isZero();
        assertThat(JSON.readTree(answers())).isEqualTo(JSON.readTree("[{\"answer\":\"DENIED\",\"times\":2}]"));
    }

    /** Silence, a refusal or something else is never delivered as an answer of the cluster. */
    @ParameterizedTest
    @CsvSource(delimiter = '|', nullValues = "drop", value = {"0|drop", "200|" + DENIED, "403|{}", "429|{}", "500|" + DENIED, "307|https://127.0.0.1:1/",
        "201|{}", "201|{\"kind\":\"SubjectAccessReview\",\"status\":{\"allowed\":\"false\"}}", "201|{\"kind\":\"SubjectAccessReview\",\"status\":{}}",
        "201|{\"kind\":\"Status\",\"status\":{\"allowed\":false}}", "201|{\"kind\":\"SubjectAccessReview\",\"status\":{\"allowed\":true,\"allowed\":false}}",
        "201|denied"})
    void withoutAUsableAnswerNothingIsDelivered(int status, String body) throws Exception {
        String question = "\"\",\"pods\",\"\",\"get\",\"\"";
        reviews = "[" + review(OPERATION, "lab", UID, question, question) + "]";
        cluster(new Reply(201, DENIED), new Reply(status, body));

        assertThat(run()).as(printed).isEqualTo(AccessVerifierApplication.LEFT);

        assertThat(core.requests).extracting(Request::method).containsExactly("GET");
        assertThat(printed).contains("0 answered, 1 left").doesNotContain(TOKEN);
        assertThat(event.get("event.outcome")).isEqualTo("failure");
        assertThat(event.counts()).isEqualTo(Map.of("answered", 0L, "left", 1L));
    }

    @Test
    void anErrorWithoutTextIsAPlainNo() throws Exception {
        reviews = "[" + review(OPERATION, "lab", UID, "\"\",\"pods\",\"\",\"get\",\"\"") + "]";
        cluster(new Reply(201, "{\"kind\":\"SubjectAccessReview\",\"status\":{\"allowed\":false,\"evaluationError\":\"\"}}"));
        assertThat(run()).isZero();
        assertThat(answers()).contains("DENIED");
        cluster(new Reply(201, "{\"kind\":\"SubjectAccessReview\",\"status\":{\"allowed\":false,\"evaluationError\":7}}"));
        assertThat(run()).isZero();
        assertThat(answers()).contains("UNKNOWN");
    }

    @Test
    void anotherClusterIsNeverAskedAndTheOtherReviewsGoOn() throws Exception {
        String question = "\"\",\"pods\",\"\",\"get\",\"\"";
        UUID unknown = UUID.randomUUID();
        UUID replaced = UUID.randomUUID();
        reviews = "[" + review(unknown, "other", UID, question) + "," + review(replaced, "lab", "another-uid", question) + ","
                + review(OPERATION, "lab", UID, question) + "]";
        cluster(new Reply(201, DENIED));

        assertThat(run()).isEqualTo(AccessVerifierApplication.LEFT);

        assertThat(cluster.requests).hasSize(1);
        assertThat(core.requests).extracting(Request::path).endsWith("/service/v1/access-reviews/" + OPERATION).hasSize(2);
        assertThat(printed).contains(unknown + " left: this cluster is not configured", replaced + " left: another cluster is configured", "1 answered, 2 left");
    }

    @Test
    void anAnswerThatTheCoreRefusesIsLeft() throws Exception {
        reviews = "[" + review(OPERATION, "lab", UID, "\"\",\"pods\",\"\",\"get\",\"\"") + "]";
        cluster(new Reply(201, DENIED));
        accepted = 409;
        assertThat(run()).isEqualTo(AccessVerifierApplication.LEFT);
        assertThat(printed).contains("left: status 409");
    }

    @Test
    void nothingToAskIsASuccess() throws Exception {
        assertThat(run()).isZero();
        assertThat(cluster.requests).isEmpty();
    }

    @ParameterizedTest
    @ValueSource(strings = {"", "[]", "{}", "{\"reviews\":{}}", "{\"reviews\":[{}]}", "{\"reviews\":[],\"reviews\":[]}", "{\"reviews\":[]}{}"})
    void aCoreThatIsNotUnderstoodIsNotObeyed(String body) throws Exception {
        core.answers = r -> new Reply(200, body);
        assertThat(run()).as(printed).isEqualTo(AccessVerifierApplication.CORE_UNAVAILABLE);
        assertThat(event.get("event.reason")).isEqualTo("core-unavailable");
        assertThat(cluster.requests).isEmpty();
    }

    @Test
    void onlyACompleteReviewIsAsked() throws Exception {
        String good = review(OPERATION, "lab", UID, "\"\",\"pods\",\"\",\"get\",\"\"");
        core.answers = r -> new Reply(200, "{\"reviews\":[" + good.replace("\"payments\"", "7") + "]}");
        assertThat(run()).as(printed).isEqualTo(AccessVerifierApplication.CORE_UNAVAILABLE);
        for (int status : new int[] {201, 500}) {
            core.answers = r -> new Reply(status, "{\"reviews\":[" + good + "]}");
            assertThat(run()).as(printed).isEqualTo(AccessVerifierApplication.CORE_UNAVAILABLE);
        }
        assertThat(cluster.requests).isEmpty();
    }

    @Test
    void anAnswerWithoutEndIsNotRead() throws Exception {
        String empty = "{\"reviews\":[]}";
        core.answers = r -> new Reply(200, empty + " ".repeat(1024 * 1024 - empty.length()));
        assertThat(run()).as(printed).isZero();
        core.answers = r -> new Reply(200, "{\"reviews\":[" + " ".repeat(1024 * 1024) + "]}");
        assertThat(run()).isEqualTo(AccessVerifierApplication.CORE_UNAVAILABLE);
        assertThat(printed).contains("too long");
    }

    @Test
    void onlyTheNamedCoreIsHeard() throws Exception {
        settings.put("core.identity", "spiffe://identivyr.lab/other");
        assertThat(run()).isEqualTo(AccessVerifierApplication.CORE_UNAVAILABLE);
        assertThat(core.requests).isEmpty();
        settings.put("core.identity", CORE_IDENTITY);
        core.answers = r -> new Reply(403, "");
        assertThat(run()).isEqualTo(AccessVerifierApplication.CORE_UNAVAILABLE);
    }

    /** The token goes only to a server that shows a certificate of the configured authority. */
    @Test
    void aClusterThatIsNotTheConfiguredOneGetsNoToken() throws Exception {
        reviews = "[" + review(OPERATION, "lab", UID, "\"\",\"pods\",\"\",\"get\",\"\"") + "]";
        try (LocalHttps impostor = new LocalHttps(pki.issue(null, Usage.SERVER, TestServicePki.Validity.VALID, false), null, r -> new Reply(201, DENIED))) {
            settings.put("cluster.lab.api-server", impostor.endpoint().toString());
            assertThat(run()).isEqualTo(AccessVerifierApplication.LEFT);
            assertThat(impostor.requests).isEmpty();
        }
    }

    @ParameterizedTest
    @CsvSource({"core.endpoint,", "core.endpoint,http://127.0.0.1:1", "core.endpoint,https://127.0.0.1:1/x", "core.endpoint,https://u@127.0.0.1:1",
        "core.endpoint,https://127.0.0.1:1?q", "core.endpoint,https://127.0.0.1:1#f", "core.endpoint,https://no_host:1",
        "core.endpoint,not a url", "core.identity,core", "tls.keystore,/none", "cluster.lab.uid,", "cluster.lab.uid,a b", "cluster.lab.ca-file,/none",
        "cluster.lab.api-server,http://127.0.0.1:1", "cluster.lab.token,x", "cluster.LAB.uid,x", "cluster.other.uid,x", "verifier.attempts,0",
        "verifier.attempts,21", "verifier.attempts,x", "verifier.pause,PT31S", "verifier.pause,PT-1S", "verifier.pause,x", "verifier.timeout,PT0S",
        "verifier.timeout,PT61S"})
    void aWrongConfigurationStopsBeforeAnyRequest(String name, String value) throws Exception {
        settings.put(name, value == null ? "" : value);
        assertThat(run()).as(printed).isEqualTo(AccessVerifierApplication.CONFIGURATION_ERROR);
        assertThat(core.requests).isEmpty();
        assertThat(printed).contains("configuration error").doesNotContain(clientKey.passwordText());
        assertThat(event.get("event.reason")).isEqualTo("configuration-error");
    }

    @Test
    void namesAndTokenHaveALength() throws Exception {
        String uid = "a".repeat(64);
        String name = "a".repeat(63);
        for (String part : new String[] {"api-server", "ca-file"}) {
            settings.put("cluster." + name + "." + part, settings.get("cluster.lab." + part));
        }
        settings.put("cluster." + name + ".uid", uid);
        VerifierConfiguration read = VerifierConfiguration.load(Map.of("IDENTIVYR_VERIFIER_CONFIG", configuration(files).toString()));
        assertThat(read.clusters().get(name).uid()).isEqualTo(uid);
        settings.keySet().removeIf(k -> k.startsWith("cluster." + name));

        assertThat(run("t".repeat(8192))).as(printed).isZero();
        for (String attempts : new String[] {"1", "20"}) {
            settings.put("verifier.attempts", attempts);
            assertThat(run()).as(printed).isZero();
        }
        assertThat(run("t".repeat(8193))).isEqualTo(AccessVerifierApplication.CONFIGURATION_ERROR);
        assertThat(run("t\u007f")).isEqualTo(AccessVerifierApplication.CONFIGURATION_ERROR);
        settings.put("cluster.lab.uid", uid + "a");
        assertThat(run()).isEqualTo(AccessVerifierApplication.CONFIGURATION_ERROR);
        settings.put("cluster.lab.uid", UID);
        settings.put("cluster." + name + "a.uid", UID);
        assertThat(run()).isEqualTo(AccessVerifierApplication.CONFIGURATION_ERROR);
        assertThat(printed).contains("unknown configuration property for a cluster");
    }

    @Test
    void secretsAndFileAreNeeded() throws Exception {
        assertThat(run(Map.of())).isEqualTo(AccessVerifierApplication.CONFIGURATION_ERROR);
        assertThat(run(Map.of("IDENTIVYR_VERIFIER_CONFIG", "/none"))).isEqualTo(AccessVerifierApplication.CONFIGURATION_ERROR);
        for (String token : new String[] {"", "a b", "a\nb"}) {
            assertThat(run(token)).as(printed).isEqualTo(AccessVerifierApplication.CONFIGURATION_ERROR);
        }
        settings.keySet().removeIf(name -> name.startsWith("cluster."));
        assertThat(run()).isEqualTo(AccessVerifierApplication.CONFIGURATION_ERROR);
        assertThat(printed).contains("no cluster is configured");
        assertThat(core.requests).isEmpty();
    }

    // --- Help ------------------------------------------------------------------------------------------

    private void cluster(Reply... replies) {
        synchronized (clusterAnswers) {
            clusterAnswers.clear();
            clusterAnswers.addAll(Arrays.asList(replies));
        }
    }

    private String answers() {
        return JSON.readTree(core.requests.getLast().body()).get("answers").toString();
    }

    /** @param questions each as the five JSON strings of a question, in order */
    private static String review(UUID id, String source, String uid, String... questions) {
        List<String> asked = Arrays.stream(questions).map(q -> {
            JsonNode part = JSON.readTree("[" + q + "]");
            return "{\"apiGroup\":" + part.get(0) + ",\"resource\":" + part.get(1) + ",\"subresource\":" + part.get(2) + ",\"verb\":"
                    + part.get(3) + ",\"name\":" + part.get(4) + "}";
        }).toList();
        return "{\"operationId\":\"" + id + "\",\"source\":\"" + source + "\",\"clusterUid\":\"" + uid + "\",\"namespace\":\"payments\","
                + "\"serviceAccountNamespace\":\"ci\",\"serviceAccountName\":\"deployer\",\"questions\":[" + String.join(",", asked) + "]}";
    }

    private int run() throws Exception {
        return run(TOKEN);
    }

    private int run(String token) throws Exception {
        Path secrets = Files.createTempDirectory(files, "secrets");
        Files.writeString(secrets.resolve("service_keystore_password"), clientKey.passwordText() + "\n");
        Files.writeString(secrets.resolve("service_truststore_password"), pki.truststore().passwordText());
        Files.writeString(secrets.resolve("kubernetes_token_lab"), token);
        return run(Map.of("IDENTIVYR_VERIFIER_CONFIG", configuration(secrets).toString(), "IDENTIVYR_VERIFIER_SECRETS_DIR", secrets.toString()));
    }

    private Path configuration(Path directory) throws Exception {
        StringBuilder text = new StringBuilder();
        settings.forEach((k, v) -> text.append(k).append('=').append(v).append('\n'));
        return Files.writeString(directory.resolve("verifier.properties"), text);
    }

    private int run(Map<String, String> environment) {
        ByteArrayOutputStream bytes = new ByteArrayOutputStream();
        PrintStream out = new PrintStream(bytes, true, StandardCharsets.UTF_8);
        int status = AccessVerifierApplication.run(environment, out, out);
        CommandOutput output = CommandOutput.of(status, bytes.toString(StandardCharsets.UTF_8));
        assertThat(output.event()).containsEntry("event.action", "verify-access").containsEntry("service.name", "identivyr-access-verifier");
        assertThat(output.line()).doesNotContain(TOKEN, clientKey.passwordText());
        printed = output.text();
        event = output;
        return status;
    }
}
