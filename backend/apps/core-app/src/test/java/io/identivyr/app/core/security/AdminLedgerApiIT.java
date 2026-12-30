package io.identivyr.app.core.security;

import static org.assertj.core.api.Assertions.assertThat;

import io.identivyr.app.core.persistence.PlatformTestDatabase;
import io.identivyr.evidence.Actor;
import io.identivyr.evidence.ActorType;
import io.identivyr.evidence.LedgerEvent;
import io.identivyr.evidence.LedgerHash;
import io.identivyr.evidence.LedgerHashing;
import io.identivyr.evidence.Outcome;
import io.identivyr.evidence.Provenance;
import io.identivyr.evidence.RecordClass;
import io.identivyr.evidence.Target;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.function.UnaryOperator;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.system.CapturedOutput;
import org.springframework.boot.test.system.OutputCaptureExtension;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

/**
 * Audit recording and the ledger read API, through the full HTTP stack of the core runtime with a
 * real platform database (M0.3; SR-027–SR-031, ST24, ST25). Requirement and test identifiers:
 * docs/08-engineering/m0.3-traceability.md
 */
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
@ExtendWith(OutputCaptureExtension.class)
class AdminLedgerApiIT {

    private static final String SESSION = "/api/v1/admin/session";
    private static final String EVENTS = "/api/v1/admin/audit-events";
    private static final String VERIFICATION = "/api/v1/admin/ledger/verification";
    private static final String SUBJECT = "8a0c2a1e-7d65-4d0b-9e57-3f6f1d6f2b10";
    private static final LocalIssuer ISSUER = new LocalIssuer();
    private static final PlatformTestDatabase DB = PlatformTestDatabase.shared();
    private static final JsonMapper JSON = JsonMapper.builder().build();

    private final HttpClient http = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(5)).build();

    @Value("${local.server.port}")
    private int port;

    @DynamicPropertySource
    static void configure(DynamicPropertyRegistry registry) {
        DB.register(registry);
        registry.add("identivyr.security.admin-oidc.issuer-uri", ISSUER::issuer);
        registry.add("identivyr.security.admin-oidc.jwk-set-uri", ISSUER::jwkSetUri);
    }

    @AfterAll
    static void stopIssuer() {
        ISSUER.close();
    }

    // --- Recording (SR-029, SR-031) -----------------------------------------------------------

    @Test
    @DisplayName("SR-029/SR-031: an admin operation is recorded with actor, time, correlation id, provenance, target and outcome")
    void adminOperationIsRecorded() throws Exception {
        long before = headSequence();
        Instant start = Instant.now().minusSeconds(1);
        String token = adminToken();

        var response = send("GET", SESSION, token, Map.of("X-Correlation-Id", "it-corr-0001"));

        assertThat(response.statusCode()).isEqualTo(200);
        assertThat(response.headers().firstValue("X-Correlation-Id")).hasValue("it-corr-0001");
        JsonNode event = eventsAfter(before).getFirst();
        assertThat(event.get("sequence").asLong()).isEqualTo(before + 1);
        assertThat(event.get("recordClass").asString()).isEqualTo("AUDIT");
        assertThat(event.get("eventType").asString()).isEqualTo("admin.session.read");
        assertThat(event.get("actorType").asString()).isEqualTo("HUMAN");
        assertThat(event.get("actorId").asString()).isEqualTo(SUBJECT);
        assertThat(event.get("correlationId").asString()).isEqualTo("it-corr-0001");
        assertThat(event.get("sourceComponent").asString()).isEqualTo("identivyr-core");
        assertThat(event.get("sourceChannel").asString()).isEqualTo("admin-api");
        assertThat(event.get("targetType").asString()).isEqualTo("admin_session");
        assertThat(event.get("outcome").asString()).isEqualTo("SUCCESS");
        assertThat(event.get("payload").asString()).isEqualTo("{}");
        assertThat(Instant.parse(event.get("occurredAt").asString())).isAfter(start).isBefore(Instant.now().plusSeconds(1));
    }

    @Test
    @DisplayName("SR-027/SR-028/ST25: no token, credential or display name reaches the ledger or the log")
    void noSecretsInTheLedger(CapturedOutput output) throws Exception {
        String token = adminToken();
        send("GET", SESSION, token, Map.of());
        send("GET", EVENTS + "?limit=1", token, Map.of());

        String everything = DB.superuser("SELECT string_agg(row_to_json(e)::text, ' ') FROM identivyr.ledger_event e");
        String signature = token.substring(token.lastIndexOf('.') + 1);
        assertThat(everything).doesNotContain(token, signature, "local-admin", "Bearer");
        for (String secret : DB.secrets()) {
            assertThat(everything).doesNotContain(secret);
            assertThat(output.getAll()).doesNotContain(secret);
        }
        assertThat(output.getAll()).doesNotContain(signature);
    }

    @ParameterizedTest(name = "\"{0}\"")
    @ValueSource(strings = {"has space", "semi;colon", "0123456789012345678901234567890123456789012345678901234567890123456789"})
    @DisplayName("Invalid client correlation ids are replaced by a generated one")
    void invalidCorrelationIdIsReplaced(String supplied) throws Exception {
        long before = headSequence();

        var response = send("GET", SESSION, adminToken(), Map.of("X-Correlation-Id", supplied));

        String used = response.headers().firstValue("X-Correlation-Id").orElseThrow();
        assertThat(used).isNotEqualTo(supplied);
        assertThat(UUID.fromString(used)).isNotNull();
        assertThat(eventsAfter(before).getFirst().get("correlationId").asString()).isEqualTo(used);
    }

    @Test
    @DisplayName("SR-029: an authenticated caller without the role is refused (403) and the denial is recorded")
    void denialIsRecorded() throws Exception {
        long before = headSequence();
        String viewer = ISSUER.token(c -> c.claim("resource_access", Map.of(LocalIssuer.AUDIENCE, Map.of("roles", List.of("viewer")))));

        assertThat(send("GET", EVENTS, viewer, Map.of()).statusCode()).isEqualTo(403);

        JsonNode denied = eventsAfter(before).getFirst();
        assertThat(denied.get("eventType").asString()).isEqualTo("admin.access.denied");
        assertThat(denied.get("outcome").asString()).isEqualTo("DENIED");
        assertThat(denied.get("actorId").asString()).isEqualTo(SUBJECT);
        assertThat(denied.get("targetType").asString()).isEqualTo("admin_api_endpoint");
        assertThat(denied.get("targetId").asString()).isEqualTo(EVENTS);
        assertThat(denied.get("payload").asString()).isEqualTo("{\"method\":\"GET\"}");
    }

    @ParameterizedTest(name = "{0}")
    @ValueSource(strings = {"DELETE", "PUT", "POST", "PATCH"})
    @DisplayName("ST24: no role can delete or change audit records through the API; the attempt is refused and recorded")
    void auditRecordsCannotBeDeletedOrChanged(String method) throws Exception {
        long before = headSequence();

        var response = send(method, EVENTS, adminToken(), Map.of());

        assertThat(response.statusCode()).isEqualTo(403);
        List<JsonNode> recorded = eventsAfter(before);
        assertThat(recorded.getFirst().get("eventType").asString()).isEqualTo("admin.access.denied");
        assertThat(recorded.getFirst().get("payload").asString()).isEqualTo("{\"method\":\"" + method + "\"}");
        assertThat(recorded.getFirst().get("sequence").asLong()).isEqualTo(before + 1);
    }

    @Test
    @DisplayName("Paths outside the API are not stored: an unknown path is recorded as 'unmapped'")
    void unknownPathIsNotStored() throws Exception {
        long before = headSequence();

        assertThat(send("GET", "/api/v1/admin/%3Cscript%3E", adminToken(), Map.of()).statusCode()).isIn(400, 403);
        assertThat(send("GET", "/api/v1/admin/secret-thing", adminToken(), Map.of()).statusCode()).isEqualTo(403);

        String recorded = DB.superuser("SELECT string_agg(target_id, ',') FROM identivyr.ledger_event WHERE sequence > " + before
                + " AND event_type = 'admin.access.denied'");
        assertThat(recorded).contains("unmapped").doesNotContain("secret-thing", "script");
    }

    @Test
    @DisplayName("ST01: unauthenticated requests are refused (401) and write nothing to the ledger")
    void unauthenticatedRequestsAreNotRecorded() throws Exception {
        long before = Long.parseLong(DB.superuser("SELECT last_sequence FROM identivyr.ledger_head"));

        assertThat(send("GET", EVENTS, null, Map.of()).statusCode()).isEqualTo(401);
        assertThat(send("GET", VERIFICATION, "not-a-token", Map.of()).statusCode()).isEqualTo(401);
        assertThat(send("DELETE", EVENTS, null, Map.of()).statusCode()).isEqualTo(401);

        assertThat(Long.parseLong(DB.superuser("SELECT last_sequence FROM identivyr.ledger_head"))).isEqualTo(before);
    }

    // --- Read API -------------------------------------------------------------------------------

    @Test
    @DisplayName("Audit events are paged in order; every hash can be recomputed from the API response alone")
    void eventsArePagedAndIndependentlyVerifiable() throws Exception {
        String token = adminToken();
        for (int i = 0; i < 3; i++) {
            send("GET", SESSION, token, Map.of());
        }

        JsonNode page1 = json(send("GET", EVENTS + "?after=0&limit=2", token, Map.of()));
        JsonNode page2 = json(send("GET", EVENTS + "?after=" + page1.get("nextAfter").asLong() + "&limit=2", token, Map.of()));

        assertThat(page1.get("events")).hasSize(2);
        assertThat(page2.get("events").get(0).get("sequence").asLong()).isGreaterThan(page1.get("nextAfter").asLong());
        List<JsonNode> all = new ArrayList<>();
        page1.get("events").forEach(all::add);
        page2.get("events").forEach(all::add);
        for (JsonNode e : all) {
            LedgerEvent event = fromView(e);
            assertThat(LedgerHashing.recompute(event).hex()).as("hash of sequence %s", e.get("sequence")).isEqualTo(e.get("hash").asString());
        }
        assertThat(all.get(1).get("prevHash").asString()).isEqualTo(all.get(0).get("hash").asString());
    }

    @Test
    @DisplayName("Reading and verifying are themselves recorded")
    void readsAreRecorded() throws Exception {
        long before = headSequence();
        String token = adminToken();

        send("GET", EVENTS + "?after=" + before + "&limit=5", token, Map.of());
        send("GET", VERIFICATION, token, Map.of());

        List<String> types = eventsAfter(before).stream().map(e -> e.get("eventType").asString()).toList();
        assertThat(types).containsSubsequence("admin.audit.read", "admin.ledger.verify");
        JsonNode read = eventsAfter(before).getFirst();
        assertThat(read.get("payload").asString()).isEqualTo("{\"afterSequence\":" + before + ",\"limit\":5,\"returned\":0}");
    }

    @Test
    @DisplayName("The last position that the ledger can hold is a good one: nothing is after it, and the reading is recorded")
    void theLastPosition() throws Exception {
        long before = headSequence();
        JsonNode page = json(send("GET", EVENTS + "?after=9007199254740991", adminToken(), Map.of()));
        assertThat(page.get("events")).isEmpty();
        assertThat(page.get("nextAfter").asLong()).isEqualTo(9007199254740991L);
        assertThat(eventsAfter(before).getFirst().get("payload").asString())
                .isEqualTo("{\"afterSequence\":9007199254740991,\"limit\":50,\"returned\":0}");
    }

    @ParameterizedTest(name = "{0}")
    @ValueSource(strings = {"?limit=0", "?limit=101", "?limit=abc", "?after=-1", "?after=1e3",
            "?after=9007199254740992", "?after=9223372036854775807", "?after=9223372036854775808"})
    @DisplayName("Invalid paging parameters are refused with 400 and no body")
    void invalidParameters(String query) throws Exception {
        var response = send("GET", EVENTS + query, adminToken(), Map.of());

        assertThat(response.statusCode()).isEqualTo(400);
        assertThat(response.body()).isEmpty();
    }

    @Test
    @DisplayName("SR-030: verification reports VERIFIED, matches a checkpoint taken earlier, and fails a wrong checkpoint")
    void verification() throws Exception {
        String token = adminToken();
        // A checkpoint needs an event: without this one, the test passed only after another class had written to the ledger.
        send("GET", SESSION, token, Map.of());
        JsonNode first = json(send("GET", VERIFICATION, token, Map.of()));
        assertThat(first.get("status").asString()).isEqualTo("VERIFIED");
        assertThat(first.get("checkpoint").asString()).isEqualTo("NOT_PROVIDED");
        assertThat(first.get("headSequence").asLong()).isEqualTo(first.get("lastSequence").asLong());
        assertThat(first.get("limitations").toString()).contains("cannot be detected");
        long sequence = first.get("lastSequence").asLong();
        String hash = first.get("lastHash").asString();

        JsonNode matched = json(send("GET", VERIFICATION + "?checkpointSequence=" + sequence + "&checkpointHash=" + hash, token, Map.of()));
        assertThat(matched.get("status").asString()).isEqualTo("VERIFIED");
        assertThat(matched.get("checkpoint").asString()).isEqualTo("MATCHED");

        JsonNode wrong = json(send("GET", VERIFICATION + "?checkpointSequence=" + sequence + "&checkpointHash=" + "ab".repeat(32), token, Map.of()));
        assertThat(wrong.get("status").asString()).isEqualTo("FAILED");
        assertThat(wrong.get("findings").get(0).get("kind").asString()).isEqualTo("CHECKPOINT_MISMATCH");

        assertThat(send("GET", VERIFICATION + "?checkpointSequence=1", token, Map.of()).statusCode()).isEqualTo(400);
        assertThat(send("GET", VERIFICATION + "?checkpointSequence=1&checkpointHash=xyz", token, Map.of()).statusCode()).isEqualTo(400);
    }

    // --- Helpers --------------------------------------------------------------------------------

    private static String adminToken() {
        return ISSUER.token(UnaryOperator.identity());
    }

    private static long headSequence() {
        return Long.parseLong(DB.superuser("SELECT last_sequence FROM identivyr.ledger_head"));
    }

    private List<JsonNode> eventsAfter(long sequence) throws Exception {
        // Read through the database, not the API, so that the check does not record more events.
        String rows = DB.superuser("SELECT coalesce(json_agg(e ORDER BY e.sequence), '[]') FROM ("
                + "SELECT sequence, record_class AS \"recordClass\", event_type AS \"eventType\", actor_type AS \"actorType\", "
                + "actor_id AS \"actorId\", correlation_id AS \"correlationId\", source_component AS \"sourceComponent\", "
                + "source_channel AS \"sourceChannel\", target_type AS \"targetType\", target_id AS \"targetId\", outcome, payload, "
                + "to_char(occurred_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"') AS \"occurredAt\" "
                + "FROM identivyr.ledger_event WHERE sequence > " + sequence + ") e");
        List<JsonNode> events = new ArrayList<>();
        JSON.readTree(rows).forEach(events::add);
        assertThat(events).as("events recorded after sequence %s", sequence).isNotEmpty();
        return events;
    }

    private static LedgerEvent fromView(JsonNode e) {
        List<UUID> related = new ArrayList<>();
        e.get("relatedEventIds").forEach(id -> related.add(UUID.fromString(id.asString())));
        Target target = e.get("targetType").isNull() ? null : new Target(e.get("targetType").asString(), e.get("targetId").asString());
        return new LedgerEvent(e.get("sequence").asLong(), UUID.fromString(e.get("eventId").asString()),
                RecordClass.valueOf(e.get("recordClass").asString()), e.get("eventType").asString(), e.get("schemaVersion").asInt(),
                Instant.parse(e.get("occurredAt").asString()),
                new Actor(ActorType.valueOf(e.get("actorType").asString()), e.get("actorId").asString()),
                e.get("correlationId").asString(),
                new Provenance(e.get("sourceComponent").asString(), e.get("sourceChannel").asString()), target,
                Outcome.valueOf(e.get("outcome").asString()), e.get("payload").asString(), related,
                e.get("hashVersion").asInt(), LedgerHash.ofHex(e.get("prevHash").asString()), LedgerHash.ofHex(e.get("hash").asString()));
    }

    private static JsonNode json(HttpResponse<String> response) {
        assertThat(response.statusCode()).as(response.body()).isEqualTo(200);
        return JSON.readTree(response.body());
    }

    private HttpResponse<String> send(String method, String path, String token, Map<String, String> headers) throws Exception {
        var builder = HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + port + path))
                .timeout(Duration.ofSeconds(30))
                .method(method, HttpRequest.BodyPublishers.noBody());
        if (token != null) {
            builder.header("Authorization", "Bearer " + token);
        }
        headers.forEach(builder::header);
        return http.send(builder.build(), HttpResponse.BodyHandlers.ofString());
    }
}
