package io.identivyr.app.core.security;

import static org.assertj.core.api.Assertions.assertThat;

import io.identivyr.app.core.persistence.JdbcLedger;
import io.identivyr.app.core.persistence.PlatformTestDatabase;
import io.identivyr.evidence.Actor;
import io.identivyr.evidence.LedgerEventDraft;
import io.identivyr.evidence.Outcome;
import io.identivyr.evidence.Payload;
import io.identivyr.evidence.Provenance;
import io.identivyr.evidence.Target;
import io.identivyr.testsupport.api.ShowsApi;
import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.function.UnaryOperator;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.system.CapturedOutput;
import org.springframework.boot.test.system.OutputCaptureExtension;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

/** The search in the ledger (UIR-013), through the full HTTP stack of the core with a real platform database. */
@ShowsApi(also = {"AuditEvents/properties/search", "AuditSearch/*"})
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
@ExtendWith(OutputCaptureExtension.class)
class LedgerSearchIT {

    private static final String EVENTS = "/api/v1/admin/audit-events";
    private static final LocalIssuer ISSUER = new LocalIssuer();
    private static final PlatformTestDatabase DB = PlatformTestDatabase.dedicated();
    private static final JsonMapper JSON = JsonMapper.builder().build();
    private static final HttpClient HTTP = HttpClient.newHttpClient();
    private static final String REPLICA = "SET session_replication_role = replica; ";

    @Autowired
    private JdbcLedger ledger;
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

    /** Eight events. Number 8 declares an earlier time than number 7: a clock can go back. */
    @BeforeEach
    void eightEvents() {
        DB.resetLedger();
        audit("lab.binding.read", "alice", "role_binding", "b-1", "c-1", Outcome.SUCCESS, "2026-01-01T08:00:00Z");
        audit("lab.binding.read", "bob", "role_binding", "b-2", "c-2", Outcome.DENIED, "2026-01-02T08:00:00Z");
        evidence("lab.evaluation.recorded", "alice", "role_binding", "b-1", "c-1", Outcome.SUCCESS, "2026-01-03T08:00:00Z");
        audit("lab.binding.delete", "alice", "role_binding", "b-1", "c-3", Outcome.FAILURE, "2026-01-04T08:00:00Z");
        audit("lab.binding.read", "alice", "finding", "b-1", "c-4", Outcome.SUCCESS, "2026-01-05T08:00:00Z");
        audit("lab.binding.read_all", "alicey", "role_binding", "b-1x", "c-1.2", Outcome.SUCCESS, "2026-01-06T08:00:00Z");
        audit("lab.binding.read", "Alice", "role_binding", "B-1", "C-1", Outcome.SUCCESS, "2026-01-08T08:00:00Z");
        audit("lab.binding.read", "a,b", "role_binding", "100%", "c-5", Outcome.SUCCESS, "2026-01-07T08:00:00Z");
    }

    @ParameterizedTest(name = "{0}")
    @CsvSource(delimiter = '|', value = {
            "eventType=lab.binding.read | 1 2 5 7 8", "outcome=DENIED | 2", "outcome=FAILURE | 4", "actorId=alice | 1 4 5",
            "targetType=finding | 5", "targetId=b-1 | 1 4 5", "correlationId=c-1 | 1", "occurredFrom=2026-01-06T08:00:00Z | 6 7 8",
            "occurredBefore=2026-01-02T08:00:00Z | 1", "occurredFrom=2026-01-07T00:00:00Z&occurredBefore=2026-01-08T00:00:00Z | 8",
            "occurredFrom=2026-01-06T08:00:00.000001Z | 7 8", "recordClass=EVIDENCE | 3", "recordClass=AUDIT | 1 2 4 5 6 7 8",
            "recordClass=EVIDENCE&actorId=alice | 3", "recordClass=EVIDENCE&actorId=bob | ''", "actorId=a%2Cb | 8", "targetId=100%25 | 8",
            "eventType=lab.binding.read&outcome=SUCCESS&actorId=alice&targetType=role_binding&targetId=b-1&correlationId=c-1"
                    + "&occurredFrom=2026-01-01T08:00:00Z&occurredBefore=2026-01-01T08:00:01Z&recordClass=AUDIT | 1",
            "actorId=alice&outcome=DENIED | ''"})
    @DisplayName("Each filter finds the events with exactly that value, and an event has to match all of them")
    void filters(String query, String expected) throws Exception {
        JsonNode page = ok("?" + query);

        assertThat(numbers(page)).isEqualTo(expected);
        List<String> asked = List.of(query.replaceAll("=[^&]*", "").split("&"));
        JsonNode search = page.get("search");
        assertThat(search.propertyNames()).containsExactlyInAnyOrder("filters", "recordClass", "through", "lastSequence", "complete");
        assertThat(texts(search.get("filters"))).containsExactlyInAnyOrderElementsOf(asked.stream().filter(n -> !n.equals("recordClass")).toList());
        assertThat(search.get("recordClass").asString()).isEqualTo(query.contains("EVIDENCE") ? "EVIDENCE" : "AUDIT");
        assertThat(search.get("through").asLong()).isEqualTo(8).isEqualTo(search.get("lastSequence").asLong())
                .isEqualTo(page.get("nextAfter").asLong());
        assertThat(search.get("complete").asBoolean()).isTrue();
    }

    @Test
    @DisplayName("A search for an object also says how many readings it could not tell apart (ViewedObjectsIT)")
    void anObject() throws Exception {
        JsonNode search = ok("?objectSource=corp-ad&objectType=ad.user&objectNativeId=u-1").get("search");
        assertThat(search.propertyNames()).containsExactlyInAnyOrder("filters", "recordClass", "through", "lastSequence", "complete", "otherKeys", "unnamed");
        assertThat(search.get("otherKeys").asLong() + search.get("unnamed").asLong()).isZero();
    }

    @Test
    @DisplayName("Without a filter the answer, and what is recorded of it, are those of before")
    void withoutAFilter() throws Exception {
        JsonNode page = ok("?after=1&limit=3");

        assertThat(page.propertyNames()).containsExactlyInAnyOrder("events", "nextAfter");
        assertThat(numbers(page)).isEqualTo("2 4 5");
        assertThat(page.get("nextAfter").asLong()).isEqualTo(5);
        assertThat(recorded(9)).isEqualTo("{\"afterSequence\":1,\"limit\":3,\"returned\":3}");
        // A page that is empty stays where it was asked.
        assertThat(ok("?after=500")).isEqualTo(JSON.readTree("{\"events\":[],\"nextAfter\":500}"));
        assertThat(ok("?after=8").get("events").get(0)).isEqualTo(ok("?after=8&recordClass=AUDIT").get("events").get(0));
    }

    @Test
    @DisplayName("The search is recorded with the names of its filters and never their values")
    void theNamesAreRecorded(CapturedOutput output) throws Exception {
        ok("?after=2&limit=7&actorId=sought-person&targetId=sought-object&correlationId=sought-correlation&recordClass=EVIDENCE");

        assertThat(recorded(9)).isEqualTo("{\"afterSequence\":2,\"filters\":[\"actorId\",\"targetId\",\"correlationId\"],\"limit\":7,"
                + "\"recordClass\":\"EVIDENCE\",\"returned\":0,\"through\":8}");
        assertThat(DB.superuser("SELECT string_agg(e::text, ' ') FROM identivyr.ledger_event e")).doesNotContain("sought");
        assertThat(output.getAll()).doesNotContain("sought");
    }

    @Test
    @DisplayName("A search finds the reading before it and not its own")
    void theOwnReading() throws Exception {
        assertThat(numbers(ok("?eventType=admin.audit.read"))).isEmpty();
        assertThat(numbers(ok("?eventType=admin.audit.read"))).isEqualTo("9");
    }

    @Test
    @DisplayName("A full page ends at its last event, and going on from there gives every event once, also when the ledger grows")
    void pagesWhileTheLedgerGrows() throws Exception {
        JsonNode first = ok("?actorId=alice&limit=2");
        assertThat(numbers(first)).isEqualTo("1 4");
        assertThat(first.get("nextAfter").asLong()).isEqualTo(4);
        assertThat(first.get("search")).isEqualTo(JSON.readTree(
                "{\"filters\":[\"actorId\"],\"recordClass\":\"AUDIT\",\"through\":4,\"lastSequence\":8,\"complete\":false}"));

        audit("lab.binding.read", "alice", "role_binding", "b-9", "c-9", Outcome.SUCCESS, "2025-01-01T08:00:00Z"); // number 10
        JsonNode second = ok("?actorId=alice&limit=2&after=4");
        assertThat(numbers(second)).isEqualTo("5 10");
        // The page is full and its last event is the end of the ledger: nothing is left to examine.
        assertThat(second.get("search").get("complete").asBoolean()).isTrue();

        JsonNode third = ok("?actorId=alice&limit=2&after=10"); // only the reading before it
        assertThat(numbers(third)).isEmpty();
        assertThat(third.get("search").get("through").asLong()).isEqualTo(11);
    }

    @Test
    @DisplayName("100,000 events: each request examines 25,000 and says so, an empty one is not the end, and each takes much less than 10 s")
    void aLongLedger() throws Exception {
        // Not a chain: the search does not verify it.
        DB.superuser(REPLICA + "INSERT INTO identivyr.ledger_event SELECT n, gen_random_uuid(), 'AUDIT', 'lab.binding.read', 1, "
                + "now(), 'HUMAN', CASE WHEN n >= 80000 AND n % 5000 = 0 THEN 'rare' ELSE 'person-' || n % 100 END, 'c-' || n, 'identivyr-core', "
                + "'test', 'role_binding', 'b-' || n, 'SUCCESS', '{\"text\":\"' || repeat(md5(n::text), 20) || '\"}', '{}', 1, "
                + "decode(repeat('00', 32), 'hex'), decode(repeat('00', 32), 'hex') FROM generate_series(9, 100000) n; "
                + "UPDATE identivyr.ledger_head SET last_sequence = 100000");
        List<String> stretches = new ArrayList<>();
        long after = 0;
        JsonNode search;
        do {
            Instant start = Instant.now();
            JsonNode page = ok("?actorId=rare&after=" + after);
            assertThat(Duration.between(start, Instant.now())).isLessThan(Duration.ofSeconds(5));
            search = page.get("search");
            after = page.get("nextAfter").asLong();
            stretches.add(after + ": " + numbers(page) + (search.get("complete").asBoolean() ? "" : " and more"));
        } while (!search.get("complete").asBoolean() && stretches.size() < 10);

        assertThat(stretches).containsExactly("25000:  and more", "50000:  and more", "75000:  and more",
                "100000: 80000 85000 90000 95000 100000 and more", "100004: ");
    }

    @ParameterizedTest(name = "{0}")
    @ValueSource(strings = {"actorId=", "targetId=", "eventType=", "targetType=", "correlationId=", "outcome=", "recordClass=", "occurredFrom=",
            "eventType=read", "eventType=Lab.read", "eventType=lab.binding.read%0A", "outcome=success", "outcome=DENIED%20", "recordClass=ALL",
            "targetType=Role-Binding", "actorId=a%00b", "targetId=a%0Ab", "actorId=%7F", "correlationId=a%20b", "correlationId=c%27--",
            "occurredFrom=2026-01-01", "occurredFrom=2026-01-01T08:00:00", "occurredFrom=2026-01-01T08:00:00%2B01:00",
            "occurredFrom=2026-02-30T08:00:00Z", "occurredFrom=2026-01-01T25:00:00Z", "occurredFrom=2026-01-01T08:00:00.0000001Z",
            "occurredBefore=%2B12026-01-01T08:00:00Z", "occurredFrom=2026-01-02T00:00:00Z&occurredBefore=2026-01-01T00:00:00Z",
            "occurredFrom=2026-01-02T00:00:00Z&occurredBefore=2026-01-02T00:00:00Z", "actorId=alice&actorId=alice", "outcome=DENIED&outcome=DENIED",
            "actorId=alice&after=1&after=1", "outcome=DENIED&actorID=alice", "outcome=DENIED&payload=x", "actorId=alice&limit=0",
            "actorId=alice&after=9007199254740992", "actorId=alice&after=9223372036854775807", "actorId=alice&after=-1"})
    @DisplayName("A value that no event can have, a repeated or unknown parameter and an empty period are a 400 without a body")
    void refused(String query) throws Exception {
        var response = get("?" + query, ISSUER.token(UnaryOperator.identity()));

        assertThat(response.statusCode()).isEqualTo(400);
        assertThat(response.body()).isEmpty();
        assertThat(DB.superuser("SELECT last_sequence FROM identivyr.ledger_head")).isEqualTo("8");
    }

    @ParameterizedTest(name = "{0}")
    @ValueSource(strings = {"' OR 1=1 --", "%", "_____", "alice'; DROP TABLE ledger_event; --", "\\", "<script>", "alice ", "\u202eecila", "🙂"})
    @DisplayName("Text is a value and nothing else")
    void hostileText(String value) throws Exception {
        String encoded = URLEncoder.encode(value, StandardCharsets.UTF_8);
        assertThat(numbers(ok("?actorId=" + encoded))).isEmpty();
        assertThat(numbers(ok("?targetId=" + encoded))).isEmpty();
    }

    @Test
    @DisplayName("At most 256 characters, as in the ledger")
    void theLongestText() throws Exception {
        assertThat(numbers(ok("?actorId=" + "a".repeat(256)))).isEmpty();
        assertThat(get("?actorId=" + "a".repeat(257), ISSUER.token(UnaryOperator.identity())).statusCode()).isEqualTo(400);
        assertThat(get("?targetId=" + "a".repeat(257), ISSUER.token(UnaryOperator.identity())).statusCode()).isEqualTo(400);
    }

    @Test
    @DisplayName("After the end nothing is examined, and the answer says where the ledger ends")
    void afterTheEnd() throws Exception {
        for (long after : new long[] {500, 9007199254740991L}) {
            JsonNode page = ok("?actorId=alice&after=" + after);
            assertThat(page.get("events")).isEmpty();
            assertThat(page.get("search").get("through").asLong()).isEqualTo(after);
            assertThat(page.get("search").get("lastSequence").asLong()).isLessThan(after);
            assertThat(page.get("search").get("complete").asBoolean()).isTrue();
        }
    }

    @Test
    @DisplayName("Without its last event the ledger is not searched (503): nothing there would look like nothing recorded")
    void theLastEventIsMissing() throws Exception {
        DB.superuser(REPLICA + "DELETE FROM identivyr.ledger_event WHERE sequence = 8");
        assertThat(get("?actorId=alice", ISSUER.token(UnaryOperator.identity())).statusCode()).isEqualTo(503);
        assertThat(numbers(ok("?after=6"))).isEqualTo("7"); // as before
    }

    @Test
    @DisplayName("An event that cannot be read is a 503 if it matches; one that does not match is left to the verification")
    void anEventThatCannotBeRead() throws Exception {
        DB.superuser(REPLICA + "ALTER TABLE identivyr.ledger_event DROP CONSTRAINT ledger_event_target_ck; "
                + "UPDATE identivyr.ledger_event SET target_type = NULL WHERE sequence = 2");
        try {
            assertThat(get("?actorId=bob", ISSUER.token(UnaryOperator.identity())).statusCode()).isEqualTo(503);
            assertThat(numbers(ok("?actorId=alice"))).isEqualTo("1 4 5");
        } finally {
            DB.superuser("ALTER TABLE identivyr.ledger_event ADD CONSTRAINT ledger_event_target_ck CHECK (true)");
        }
    }

    @Test
    @DisplayName("Without a token or without the role a search shows nothing, not even whether its parameters are good")
    void withoutTheRole() throws Exception {
        String viewer = ISSUER.token(c -> c.claim("resource_access", Map.of(LocalIssuer.AUDIENCE, Map.of("roles", List.of("viewer")))));
        for (String query : List.of("?actorId=alice", "?recordClass=EVIDENCE", "?outcome=none")) {
            for (var expected : Map.of(401, "", 403, viewer).entrySet()) {
                var response = get(query, expected.getValue());
                assertThat(response.statusCode()).isEqualTo(expected.getKey());
                assertThat(response.body()).doesNotContain("lab.", "search");
            }
        }
        // The refusals are recorded, with the path and without what was sought.
        assertThat(DB.superuser("SELECT count(*) || ' ' || min(target_id) || ' ' || max(target_id) FROM identivyr.ledger_event "
                + "WHERE event_type = 'admin.access.denied'")).isEqualTo("3 " + EVENTS + " " + EVENTS);
    }

    // --- Helpers --------------------------------------------------------------------------------

    private void audit(String type, String actor, String targetType, String target, String correlation, Outcome outcome, String time) {
        append(LedgerEventDraft.audit(type), actor, targetType, target, correlation, outcome, time);
    }

    private void evidence(String type, String actor, String targetType, String target, String correlation, Outcome outcome, String time) {
        append(LedgerEventDraft.evidence(type), actor, targetType, target, correlation, outcome, time);
    }

    private void append(LedgerEventDraft.Builder draft, String actor, String targetType, String target, String correlation, Outcome outcome, String time) {
        ledger.append(draft.occurredAt(Instant.parse(time)).actor(Actor.human(actor)).correlationId(correlation)
                .provenance(new Provenance("identivyr-core", "test")).target(new Target(targetType, target)).outcome(outcome)
                .payload(Payload.empty()).build());
    }

    private static String recorded(long sequence) {
        return DB.superuser("SELECT payload FROM identivyr.ledger_event WHERE event_type = 'admin.audit.read' AND sequence = " + sequence);
    }

    private static String numbers(JsonNode page) {
        List<String> out = new ArrayList<>();
        page.get("events").forEach(e -> out.add(e.get("sequence").asString()));
        return String.join(" ", out);
    }

    private static List<String> texts(JsonNode list) {
        List<String> out = new ArrayList<>();
        list.forEach(t -> out.add(t.asString()));
        return out;
    }

    private JsonNode ok(String query) throws Exception {
        var response = get(query, ISSUER.token(UnaryOperator.identity()));
        assertThat(response.statusCode()).as(query).isEqualTo(200);
        return JSON.readTree(response.body());
    }

    private HttpResponse<String> get(String query, String token) throws Exception {
        var request = HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + port + EVENTS + query)).timeout(Duration.ofSeconds(30));
        if (!token.isEmpty()) {
            request.header("Authorization", "Bearer " + token);
        }
        return HTTP.send(request.build(), HttpResponse.BodyHandlers.ofString());
    }
}
