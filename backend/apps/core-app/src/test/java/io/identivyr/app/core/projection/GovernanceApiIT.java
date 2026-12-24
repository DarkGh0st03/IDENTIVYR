package io.identivyr.app.core.projection;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.identivyr.app.core.governance.GovernanceEvaluator;
import io.identivyr.app.core.governance.GovernanceHistory;
import io.identivyr.app.core.governance.GovernanceReader;
import io.identivyr.app.core.governance.GovernanceReader.Filter;
import io.identivyr.app.core.governance.GovernanceReader.State;
import io.identivyr.app.core.persistence.PlatformTestDatabase;
import io.identivyr.app.core.projection.GovernanceEvaluatorIT.Enterprise;
import io.identivyr.app.core.security.LocalIssuer;
import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.TreeSet;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.annotation.DirtiesContext;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

/** The read-only API of the governance findings (M3-C) through the full HTTP stack, on evaluations that really ran. */
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
@DirtiesContext
class GovernanceApiIT {

    private static final String BASE = "/api/v1/admin/governance/";
    private static final String FINDINGS = BASE + "findings";
    private static final String LATEST = BASE + "evaluations/latest";
    private static final String CHANGES = BASE + "changes";
    private static final String EVALUATIONS = BASE + "evaluations";
    private static final String UNKNOWN = "G01:" + "0".repeat(64);
    private static final LocalIssuer ISSUER = new LocalIssuer();
    private static final PlatformTestDatabase DB = PlatformTestDatabase.dedicated();
    private static final JsonMapper JSON = JsonMapper.builder().build();

    private final HttpClient http = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(5)).build();

    @Value("${local.server.port}")
    private int port;
    @Autowired
    private JdbcCurrentStateProjection projection;
    private Enterprise x;

    @DynamicPropertySource
    static void configure(DynamicPropertyRegistry registry) {
        DB.register(registry);
        registry.add("identivyr.security.admin-oidc.issuer-uri", ISSUER::issuer);
        registry.add("identivyr.security.admin-oidc.jwk-set-uri", ISSUER::jwkSetUri);
        registry.add("identivyr.observation-ingest.clients[0].identity", () -> ProjectionLab.PEER);
        connector(registry, 0, "hr", "hr-csv", null, "source", List.of("hr.employee"), List.of());
        connector(registry, 1, "ad", "active-directory", "dom-1", GovernanceEvaluatorIT.OU, List.of("ad.user", "ad.computer", "ad.group"), List.of());
        connector(registry, 2, "k8s", "kubernetes", "uid-a", GovernanceEvaluatorIT.NS,
                List.of("k8s.service-account", "k8s.role-binding", "k8s.binding-subject"), List.of("k8s.has-subject"));
    }

    private static void connector(DynamicPropertyRegistry registry, int index, String source, String type, String identity, String partition,
            List<String> objects, List<String> relationships) {
        String c = "identivyr.observation-ingest.clients[0].connector-instances[" + index + "].";
        registry.add(c + "id", () -> source + "-1");
        registry.add(c + "source", () -> source);
        registry.add(c + "connector-type", () -> type);
        registry.add(c + "modes[0]", () -> "FULL");
        registry.add(c + "capabilities[0]", () -> "FULL_DISCOVERY");
        registry.add(c + "grants[0].partitions[0]", () -> partition);
        for (int i = 0; i < objects.size(); i++) {
            String value = objects.get(i);
            registry.add(c + "grants[0].object-types[" + i + "]", () -> value);
        }
        for (int i = 0; i < relationships.size(); i++) {
            String value = relationships.get(i);
            registry.add(c + "grants[0].relationship-types[" + i + "]", () -> value);
        }
        if (identity != null) {
            registry.add(c + "source-identity", () -> identity);
        }
    }

    @AfterAll
    static void stop() {
        ISSUER.close();
        DB.close();
    }

    @BeforeEach
    void anEnterprise() {
        DB.superuser("SET session_replication_role = replica; DELETE FROM identivyr.governance_finding_event; "
                + "DELETE FROM identivyr.governance_evaluation");
        x = GovernanceEvaluatorIT.divergent(new Enterprise(new ProjectionLab(DB), "hr", "ad", "k8s"));
        x.lab.now = Instant.now();
        x.hrRun().publish();
        directory();
        cluster();
    }

    private void directory() {
        x.lab.now = Instant.now();
        assertThat(x.adRun().publish()).isEqualTo("PUBLISHED");
    }

    private void cluster() {
        x.lab.now = Instant.now();
        assertThat(x.k8sRun().publish()).isEqualTo("PUBLISHED");
    }

    /** With the projection of the application itself, whose configuration the epochs depend on. */
    private void evaluate() throws Exception {
        new GovernanceHistory(x.lab.dataSource).record(() ->
                new GovernanceEvaluator(projection, x.identity(), GovernanceEvaluatorIT.BOUNDS).evaluate(x.declarations()));
    }

    private HttpResponse<String> send(String method, String path, String token) throws Exception {
        var builder = HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + port + path)).timeout(Duration.ofSeconds(30))
                .method(method, HttpRequest.BodyPublishers.noBody());
        if (token != null) {
            builder.header("Authorization", "Bearer " + token);
        }
        return http.send(builder.build(), HttpResponse.BodyHandlers.ofString());
    }

    private int status(String path) throws Exception {
        HttpResponse<String> r = send("GET", path, ISSUER.adminToken());
        assertThat(r.statusCode() == 200 || r.body().isEmpty()).as("an error has no body").isTrue();
        return r.statusCode();
    }

    private JsonNode get(String path) throws Exception {
        HttpResponse<String> r = send("GET", path, ISSUER.adminToken());
        assertThat(r.statusCode()).as(path).isEqualTo(200);
        return JSON.readTree(r.body());
    }

    private JsonNode only(String query) throws Exception {
        JsonNode findings = get(FINDINGS + query).get("findings");
        assertThat(findings).as(query).hasSize(1);
        return findings.get(0);
    }

    private JsonNode of(String rule, String object) throws Exception {
        return get(FINDINGS + "?state=all&limit=200&rule=" + rule).get("findings").valueStream()
                .filter(f -> f.at("/object/nativeId").asString().equals(object)).findFirst().orElseThrow();
    }

    private static String enc(String s) {
        return URLEncoder.encode(s, StandardCharsets.UTF_8);
    }

    private static String events(long after) {
        return DB.superuser("SELECT coalesce(string_agg(event_type || ' ' || outcome || ' ' || coalesce(target_id, '') || ' ' || payload::text, E'\\n' "
                + "ORDER BY sequence), '') FROM identivyr.ledger_event WHERE sequence > " + after);
    }

    private static long head() {
        return Long.parseLong(DB.superuser("SELECT last_sequence FROM identivyr.ledger_head"));
    }

    @Test
    @DisplayName("Only platform administrators read; every other method is refused; a denied path is not recorded as written")
    void access() throws Exception {
        String viewer = ISSUER.token(c -> c.claim("resource_access", Map.of("identivyr-core-api", Map.of("roles", List.of("viewer")))));
        for (String path : List.of(FINDINGS, FINDINGS + "/" + UNKNOWN, LATEST, CHANGES, EVALUATIONS, EVALUATIONS + "/1")) {
            assertThat(send("GET", path, null).statusCode()).as(path).isEqualTo(401);
            assertThat(send("GET", path, viewer).statusCode()).as(path).isEqualTo(403);
            for (String method : List.of("POST", "PUT", "DELETE", "PATCH")) {
                long last = head();
                assertThat(send(method, path, ISSUER.adminToken()).statusCode()).as(method + " " + path).isEqualTo(403);
                // Refused by the access rules, and not only because nothing answers this method.
                assertThat(events(last)).as(method + " " + path).contains("admin.access.denied").contains("\"" + method + "\"");
            }
        }
        long before = head();
        for (String id : List.of(UNKNOWN, UNKNOWN.replace(":", "%3A"), UNKNOWN.replace(":", "%3a"))) {
            before = head();
            send("GET", FINDINGS + "/" + id, viewer);
            assertThat(events(before)).contains("admin.access.denied").contains("/governance/findings/{id}").doesNotContain(id);
        }
        before = head();
        send("GET", EVALUATIONS + "/chosen-by-caller", viewer);
        assertThat(events(before)).contains("admin.access.denied").contains("/governance/evaluations/{sequence}").doesNotContain("chosen-by-caller");
        for (String path : List.of(EVALUATIONS, LATEST)) {
            before = head();
            send("GET", path, viewer);
            assertThat(events(before)).as("recorded by its own name").contains("DENIED " + path + " ");
        }
        for (String odd : List.of(UNKNOWN + "0", "G01:chosen-by-caller", "G09:" + "0".repeat(64), "chosen:by-caller")) {
            before = head();
            assertThat(send("GET", FINDINGS + "/" + odd, viewer).statusCode()).isEqualTo(403);
            assertThat(events(before)).as(odd).contains("unmapped").doesNotContain(odd);
        }
    }

    @Test
    @DisplayName("Never evaluated is said, and is not an empty list alone")
    void neverEvaluated() throws Exception {
        JsonNode list = get(FINDINGS);
        assertThat(list.has("evaluation")).isTrue();
        assertThat(list.get("evaluation").isNull()).isTrue();
        assertThat(list.get("findings")).isEmpty();
        assertThat(get(LATEST).toString())
                .isEqualTo("{\"evaluation\":null,\"controls\":[],\"notEvaluable\":[],\"notEvaluableComplete\":true}");
        assertThat(status(FINDINGS + "/" + UNKNOWN)).isEqualTo(404);
        assertThat(get(EVALUATIONS).toString()).isEqualTo("{\"latestSequence\":null,\"evaluations\":[],\"next\":null}");
        assertThat(status(EVALUATIONS + "/1")).isEqualTo(404);
    }

    private static JsonNode row(String sql) {
        return JSON.readTree(DB.superuser("SELECT row_to_json(q) FROM (" + sql + ") q"));
    }

    /** Every page of a listing, with {@code between} run after the first one. */
    private List<JsonNode> pages(String path, int limit, String list, Runnable between) throws Exception {
        List<JsonNode> out = new ArrayList<>();
        String cursor = null;
        int pages = 0;
        do {
            JsonNode page = get(path + "?limit=" + limit + (cursor == null ? "" : "&cursor=" + enc(cursor)));
            page.get(list).forEach(out::add);
            cursor = page.get("next").isNull() ? null : page.get("next").asString();
            if (++pages == 1) {
                between.run();
            }
            assertThat(pages).as("a listing ends").isLessThanOrEqualTo(20);
        } while (cursor != null);
        return out;
    }

    private void evaluateNow() {
        try {
            evaluate();
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    @Test
    @DisplayName("FR-103: the evaluations are listed newest first, as the database has them; one more in the middle moves no row")
    void theEvaluationsOfBefore() throws Exception {
        evaluate();
        JsonNode one = get(EVALUATIONS);
        assertThat(one.get("evaluations")).hasSize(1);
        assertThat(one.at("/evaluations/0/latest").asBoolean()).isTrue();
        x.user("u-unknown", "E9");
        directory();
        x.rules.add(Map.of("rule", "G03", "enabled", false, "reason", "r", "approvedBy", "a"));
        evaluate();
        x.rules.clear();
        for (int i = 0; i < 3; i++) {
            evaluate();
        }
        JsonNode all = get(EVALUATIONS);
        assertThat(all.get("latestSequence").asLong()).isEqualTo(5);
        assertThat(all.get("next").isNull()).isTrue();
        assertThat(all.get("evaluations").valueStream().map(e -> e.get("sequence").asLong())).containsExactly(5L, 4L, 3L, 2L, 1L);
        assertThat(all.get("evaluations").valueStream().filter(e -> e.get("latest").asBoolean()).map(e -> e.get("sequence").asLong())).containsExactly(5L);
        for (JsonNode e : all.get("evaluations")) {
            JsonNode db = row("SELECT evaluation_id, evaluated_at, recorded_at, rules_version, declarations_id, declarations_version, declarations_digest, "
                    + "open_count, event_count FROM identivyr.governance_evaluation WHERE evaluation_sequence = " + e.get("sequence"));
            assertThat(e.get("id")).isEqualTo(db.get("evaluation_id"));
            assertThat(Instant.parse(e.get("evaluatedAt").asString())).isEqualTo(java.time.OffsetDateTime.parse(db.get("evaluated_at").asString()).toInstant());
            assertThat(Instant.parse(e.get("recordedAt").asString())).isEqualTo(java.time.OffsetDateTime.parse(db.get("recorded_at").asString()).toInstant());
            assertThat(e.get("rulesVersion")).isEqualTo(db.get("rules_version"));
            assertThat(e.at("/declarations/id")).isEqualTo(db.get("declarations_id"));
            assertThat(e.at("/declarations/version")).isEqualTo(db.get("declarations_version"));
            assertThat(e.at("/declarations/digest")).isEqualTo(db.get("declarations_digest"));
            assertThat(e.get("openFindings")).isEqualTo(db.get("open_count"));
            assertThat(e.get("events")).isEqualTo(db.get("event_count"));
            assertThat(e.get("readable").asBoolean()).isTrue();
            // The counts of the list are made by the database, those of one evaluation by the application.
            JsonNode header = get(EVALUATIONS + "/" + e.get("sequence")).get("evaluation");
            for (String count : List.of("controls", "controlsNotEvaluable", "controlsDisabled", "objectsNotEvaluable")) {
                assertThat(e.get(count)).as(count + " of " + e.get("sequence")).isEqualTo(header.get(count));
            }
        }
        assertThat(all.at("/evaluations/3/controlsDisabled").asInt()).as("the second evaluation").isEqualTo(1);
        assertThat(all.at("/evaluations/3/controlsNotEvaluable").asInt()).isEqualTo(2);
        assertThat(all.at("/evaluations/3/objectsNotEvaluable").asInt()).isEqualTo(1);

        List<Long> expected = new ArrayList<>(List.of(5L, 4L, 3L, 2L, 1L));
        for (int limit : List.of(1, 2, 4)) {
            assertThat(pages(EVALUATIONS, limit, "evaluations", this::evaluateNow).stream().map(e -> e.get("sequence").asLong()))
                    .as("pages of " + limit).isEqualTo(expected);
            expected.addFirst(expected.getFirst() + 1);
        }
        JsonNode first = get(EVALUATIONS + "?limit=8");
        assertThat(first.get("evaluations")).hasSize(8);
        assertThat(first.get("next").isNull()).as("no empty last page").isTrue();
        String next = enc(get(EVALUATIONS + "?limit=3").get("next").asString());
        evaluate();
        JsonNode later = get(EVALUATIONS + "?cursor=" + next);
        assertThat(later.get("latestSequence").asLong()).as("a page always says which is the last now").isEqualTo(9);
        assertThat(later.get("evaluations").valueStream()).noneMatch(e -> e.get("latest").asBoolean());
    }

    @Test
    @DisplayName("FR-103: one evaluation is what the last one was when it was the last, says that it is not any more, and has all its events")
    void oneEvaluationOfBefore() throws Exception {
        evaluate();
        x.user("u-unknown", "E9");
        x.user("u-leaver", "E2", "account_disabled", "true");
        x.bindings.remove("rb-new");
        x.subjects.remove("rb-new");
        x.exceptions.clear();
        directory();
        cluster();
        evaluate();
        JsonNode then = get(LATEST);
        x.rules.add(Map.of("rule", "G01", "enabled", false, "reason", "r", "approvedBy", "a"));
        evaluate();

        JsonNode past = get(EVALUATIONS + "/2");
        assertThat(past.at("/evaluation/latest").asBoolean()).isFalse();
        assertThat(past.at("/evaluation/latestSequence").asLong()).isEqualTo(3);
        for (String field : then.propertyNames()) {
            if (!field.equals("evaluation")) {
                assertThat(past.get(field)).as(field).isEqualTo(then.get(field));
            }
        }
        for (String field : then.get("evaluation").propertyNames()) {
            assertThat(past.get("evaluation").get(field)).as(field).isEqualTo(then.get("evaluation").get(field));
        }
        assertThat(new TreeSet<>(past.get("evaluation").propertyNames())).as("nothing else is added").hasSize(then.get("evaluation").size() + 3);
        assertThat(get(LATEST).get("evaluation").has("latest")).as("the answer of before is not changed").isFalse();
        JsonNode last = get(EVALUATIONS + "/3");
        assertThat(last.at("/evaluation/latest").asBoolean()).isTrue();
        assertThat(last.at("/evaluation/controlsDisabled").asInt()).isEqualTo(2);

        for (int sequence = 1; sequence <= 3; sequence++) {
            List<JsonNode> events = pages(EVALUATIONS + "/" + sequence, 2, "events", () -> { });
            JsonNode db = row("SELECT json_agg(json_build_object('finding', finding_key, 'rule', rule, 'severity', severity, 'change', change, "
                    + "'openedSequence', opened_sequence, 'object', json_build_object('source', object_source, 'type', object_type, 'nativeId', object_id), "
                    + "'condition', condition, 'document', document::json) ORDER BY ordinal) AS events, count(*) AS n "
                    + "FROM identivyr.governance_finding_event WHERE evaluation_sequence = " + sequence);
            assertThat(events).hasSize(db.get("n").asInt());
            assertThat(get(EVALUATIONS + "/" + sequence).at("/evaluation/events").asInt()).isEqualTo(events.size());
            for (int i = 0; i < events.size(); i++) {
                var expected = (tools.jackson.databind.node.ObjectNode) db.get("events").get(i);
                expected.setAll((tools.jackson.databind.node.ObjectNode) expected.remove("document"));
                assertThat(events.get(i)).as(sequence + " " + i).isEqualTo(expected);
            }
        }
        assertThat(past.get("events").valueStream().map(e -> e.get("change").asString())).contains("CLOSED_COMPLIANT", "CLOSED_ABSENT", "UNCHANGED");
        assertThat(last.get("events").valueStream().filter(e -> e.get("change").asString().equals("NOT_VERIFIABLE")).map(e -> e.at("/reasons/0/code").asString()))
                .contains("rule-disabled");
        int events = past.at("/evaluation/events").asInt();
        assertThat(get(EVALUATIONS + "/2?limit=" + events).get("next").isNull()).as("no empty last page").isTrue();
        assertThat(get(EVALUATIONS + "/2?limit=" + (events - 1)).get("next").isNull()).as("a shorter list says so").isFalse();
    }

    @Test
    @DisplayName("FR-103: an evaluation without controls is listed as not readable, without counts, and is refused by its number")
    void anEvaluationOfAnOlderBuild() throws Exception {
        evaluate();
        evaluate();
        evaluate();
        String older = "SET session_replication_role = replica; UPDATE identivyr.governance_evaluation SET document = replace(document, '\"controls\"', "
                + "'\"older\"') WHERE evaluation_sequence = ";
        DB.superuser(older + 2);
        JsonNode e = get(EVALUATIONS).at("/evaluations/1");
        assertThat(e.get("sequence").asLong()).isEqualTo(2);
        assertThat(e.get("readable").asBoolean()).isFalse();
        for (String count : List.of("controls", "controlsNotEvaluable", "controlsDisabled", "objectsNotEvaluable")) {
            assertThat(e.has(count) && e.get(count).isNull()).as(count).isTrue();
        }
        assertThat(e.get("openFindings").asInt()).isEqualTo(9);
        long before = head();
        assertThat(status(EVALUATIONS + "/2")).isEqualTo(422);
        assertThat(events(before)).startsWith("admin.governance.read FAILURE 2 ").contains("recorded-by-an-older-build");
        assertThat(status(EVALUATIONS + "/1")).isEqualTo(200);
        DB.superuser(older + 3);
        assertThat(status(LATEST)).as("as before").isEqualTo(503);
        assertThat(get(EVALUATIONS).get("evaluations").valueStream().map(v -> v.get("readable").asBoolean())).containsExactly(false, false, true);
        assertThat(get(EVALUATIONS + "/1").at("/evaluation/latestSequence").asLong()).isEqualTo(3);
        DB.superuser("SET session_replication_role = replica; UPDATE identivyr.governance_evaluation SET document = replace(document, '\"older\"', '\"controls\"')");
    }

    @Test
    @DisplayName("FR-103: what is asked is checked, each read is recorded first and with counts only, and a failure gives no answer")
    void pastEvaluationsAreGuarded() throws Exception {
        for (int i = 0; i < 3; i++) {
            evaluate();
        }
        String list = get(EVALUATIONS + "?limit=1").get("next").asString();
        String events = get(EVALUATIONS + "/2?limit=1").get("next").asString();
        String findings = get(FINDINGS + "?limit=1").get("next").asString();
        String tampered = list.substring(0, list.indexOf('.') - 2) + "xx" + list.substring(list.indexOf('.'));
        List<String> bad = List.of("?limit=0", "?limit=201", "?limit=x", "?limit=", "?limit=1&limit=1", "?rule=G01", "?cursor=", "?cursor=x.y",
                "?cursor=" + enc(tampered), "?cursor=" + enc(findings));
        bad.forEach(q -> {
            for (String path : List.of(EVALUATIONS, EVALUATIONS + "/2")) {
                assertThat(statusOf(path + q)).as(path + q).isEqualTo(400);
            }
        });
        assertThat(status(EVALUATIONS + "?cursor=" + enc(events))).isEqualTo(400);
        assertThat(status(EVALUATIONS + "/2?cursor=" + enc(list))).isEqualTo(400);
        assertThat(status(EVALUATIONS + "/1?cursor=" + enc(events))).as("the events of another evaluation").isEqualTo(400);
        assertThat(status(FINDINGS + "?cursor=" + enc(list))).isEqualTo(400);
        for (String number : List.of("0", "-1", "01", "1.0", "x", "%31x", "1234567890123456789", "LATEST")) {
            assertThat(status(EVALUATIONS + "/" + number)).as(number).isEqualTo(400);
        }
        long before = head();
        for (String number : List.of("4", "123456789012345678")) {
            assertThat(status(EVALUATIONS + "/" + number)).as(number).isEqualTo(404);
        }
        assertThat(events(before).lines()).hasSize(2).allMatch(l -> l.startsWith("admin.governance.read FAILURE") && l.contains("unknown-evaluation"));

        String history = DB.superuser("SELECT md5(string_agg(e::text, '' ORDER BY e::text)) FROM identivyr.governance_evaluation e");
        before = head();
        get(EVALUATIONS + "?limit=2");
        get(EVALUATIONS + "/2?limit=4");
        List<String> recorded = events(before).lines().toList();
        assertThat(recorded).hasSize(2);
        assertThat(recorded.get(0)).startsWith("admin.governance.read SUCCESS evaluations ").contains("\"view\":\"evaluations\"", "\"returned\":2", "\"evaluation\":3");
        assertThat(recorded.get(1)).startsWith("admin.governance.read SUCCESS 2 ").contains("\"view\":\"evaluation\"", "\"returned\":4", "\"evaluation\":2");
        assertThat(events(before)).doesNotContain("u-leaver", "E2", "\"ad\"", "G01");
        assertThat(DB.superuser("SELECT md5(string_agg(e::text, '' ORDER BY e::text)) FROM identivyr.governance_evaluation e")).isEqualTo(history);

        List<String> paths = List.of(EVALUATIONS, EVALUATIONS + "/2", EVALUATIONS + "/3");
        DB.superuser("REVOKE INSERT ON identivyr.ledger_event FROM identivyr_app");
        try {
            for (String path : paths) {
                assertThat(status(path)).as("not recorded: " + path).isEqualTo(503);
            }
        } finally {
            DB.superuser("GRANT INSERT ON identivyr.ledger_event TO identivyr_app");
        }
        DB.superuser("ALTER TABLE identivyr.governance_evaluation RENAME TO hidden");
        try {
            for (String path : paths) {
                assertThat(status(path)).as("not readable: " + path).isEqualTo(503);
            }
        } finally {
            DB.superuser("ALTER TABLE identivyr.hidden RENAME TO governance_evaluation");
        }
    }

    private int statusOf(String path) {
        try {
            return status(path);
        } catch (Exception e) {
            throw new IllegalStateException(path, e);
        }
    }

    @Test
    @DisplayName("FR-097: the changes, newest first, each with what is known of its path; audited, bounded, and never silent about no evaluation")
    void changes() throws Exception {
        assertThat(get(CHANGES).toString()).isEqualTo("{\"evaluation\":null,\"changes\":[],\"next\":null}");
        evaluate();
        x.binding("rb-hand", List.of(Enterprise.subject("sa-ok")));
        cluster();
        evaluate();
        long before = head();
        JsonNode all = get(CHANGES);
        assertThat(events(before)).contains("admin.governance.read SUCCESS changes").contains("\"view\":\"changes\"").contains("\"evaluation\":2");
        assertThat(all.at("/evaluation/sequence").asInt()).isEqualTo(2);
        assertThat(all.at("/evaluation/clustersNotEvaluable").toString()).isEqualTo("[]");
        JsonNode hand = all.at("/changes/0");
        assertThat(hand.get("uid").asString()).isEqualTo("rb-hand");
        assertThat(hand.get("path").toString()).isEqualTo("{\"verdict\":\"OUTSIDE_REMEDIATION\",\"reason\":\"created-or-changed\","
                + "\"operation\":null,\"madeBy\":\"NOT_OBSERVED\"}");
        String finding = hand.get("finding").asString();
        assertThat(get(CHANGES + "?finding=" + finding).get("changes")).hasSize(1);
        assertThat(get(CHANGES + "?finding=G03:" + "0".repeat(64)).get("changes")).isEmpty();

        JsonNode page = get(CHANGES + "?limit=1");
        assertThat(page.get("changes")).hasSize(1);
        String next = enc(page.get("next").asString());
        assertThat(get(CHANGES + "?limit=200&cursor=" + next).get("changes")).hasSize(all.get("changes").size() - 1);
        assertThat(status(CHANGES + "?cursor=" + next + "&finding=" + finding)).as("a cursor of another listing").isEqualTo(400);
        for (String bad : List.of("?finding=" + UNKNOWN, "?finding=", "?limit=0", "?limit=201", "?limit=x", "?limit=1&limit=2", "?path=x", "?cursor=x.y")) {
            assertThat(status(CHANGES + bad)).as(bad).isEqualTo(400);
        }
    }

    @Test
    @DisplayName("Filters select, unknown or repeated ones are refused, and the default is what is open")
    void filters() throws Exception {
        evaluate();
        JsonNode all = get(FINDINGS);
        assertThat(all.at("/evaluation/openFindings").asInt()).isEqualTo(9);
        assertThat(all.get("findings")).hasSize(9);
        assertThat(all.get("findings").valueStream().map(f -> f.get("severity").asString()).toList()).as("the gravest first")
                .isEqualTo(List.of("HIGH", "HIGH", "HIGH", "HIGH", "MEDIUM", "MEDIUM", "MEDIUM", "MEDIUM", "LOW"));
        assertThat(only("?rule=G01").toString()).contains("\"kind\":\"leaver-account\",\"problem\":null,\"namespace\":null,\"name\":null");
        assertThat(get(FINDINGS + "?severity=MEDIUM").get("findings")).hasSize(4);
        assertThat(get(FINDINGS + "?source=ad").get("findings")).hasSize(3);
        assertThat(only("?severity=LOW&rule=G03&source=k8s&state=all").at("/problem").asString()).isEqualTo("SUBJECT_MISSING");
        assertThat(get(FINDINGS + "?state=closed").get("findings")).isEmpty();
        assertThat(get(FINDINGS + "?source=nowhere").get("findings")).isEmpty();
        for (String bad : List.of("?rule=G06", "?rule=", "?severity=high", "?state=OPEN", "?source=A", "?limit=0", "?limit=201", "?limit=x",
                "?rules=G01", "?rule=G01&rule=G02", "?cursor=", "?cursor=x.y")) {
            assertThat(status(FINDINGS + bad)).as(bad).isEqualTo(400);
        }
        assertThat(status(LATEST + "?x=1")).isEqualTo(400);
        assertThat(status(FINDINGS + "/" + UNKNOWN + "?x=1")).isEqualTo(400);
        assertThat(status(FINDINGS + "/G01")).isEqualTo(400);
    }

    @Test
    @DisplayName("Pages follow a signed cursor bound to the filters, and end when another evaluation is recorded")
    void paging() throws Exception {
        evaluate();
        List<String> whole = get(FINDINGS).get("findings").valueStream().map(f -> f.get("id").asString()).toList();
        for (int limit : List.of(1, 3, 4, 9)) {
            List<String> ids = new ArrayList<>();
            String cursor = null;
            int pages = 0;
            do {
                JsonNode page = get(FINDINGS + "?limit=" + limit + (cursor == null ? "" : "&cursor=" + enc(cursor)));
                page.get("findings").forEach(f -> ids.add(f.get("id").asString()));
                cursor = page.get("next").isNull() ? null : page.get("next").asString();
                assertThat(++pages).as("a listing ends").isLessThanOrEqualTo(9);
            } while (cursor != null);
            assertThat(ids).isEqualTo(whole);
            assertThat(pages).as("no empty last page").isEqualTo((9 + limit - 1) / limit);
        }
        String next = get(FINDINGS + "?limit=2").get("next").asString();
        String tampered = next.substring(0, next.indexOf('.') - 2) + "xx" + next.substring(next.indexOf('.'));
        assertThat(status(FINDINGS + "?cursor=" + enc(tampered))).isEqualTo(400);
        for (String other : List.of("&rule=G03", "&severity=HIGH", "&state=all", "&source=k8s")) {
            assertThat(status(FINDINGS + "?cursor=" + enc(next) + other)).as(other).isEqualTo(400);
        }
        assertThat(status("/api/v1/admin/projection/sources/hr/objects?cursor=" + enc(next))).as("a cursor of another view").isEqualTo(400);
        evaluate();
        long before = head();
        assertThat(status(FINDINGS + "?cursor=" + enc(next))).isEqualTo(409);
        assertThat(events(before)).contains("admin.governance.read FAILURE").contains("another-evaluation");
    }

    @Test
    @DisplayName("Open, not verifiable, closed and reopened: the state, what was wrong and what proves the change")
    void theLifeOfAFinding() throws Exception {
        evaluate();
        String id = of("G01", "u-leaver").get("id").asString();
        x.lab.now = Instant.now();
        x.adRun().fail();
        evaluate();
        JsonNode weak = get(FINDINGS + "/" + id).get("finding");
        assertThat(weak.get("state").asString() + " " + weak.get("change").asString()).isEqualTo("OPEN NOT_VERIFIABLE");
        assertThat(get(FINDINGS + "?limit=200").get("findings").valueStream().map(f -> f.get("id").asString())).as("open is the default").contains(id);
        assertThat(weak.at("/shown/sequence").asInt()).isEqualTo(1);
        assertThat(weak.at("/shown/detail/person/nativeId").asString()).isEqualTo("E2");
        assertThat(weak.at("/latest/sequence").asInt()).isEqualTo(2);
        assertThat(weak.at("/latest/reasons")).isNotEmpty();
        assertThat(weak.get("lastShownAt").asString()).isEqualTo(weak.get("openedAt").asString()).isNotEqualTo(weak.get("changedAt").asString());

        x.user("u-leaver", "E2", "account_disabled", "true");
        x.bindings.remove("rb-new");
        x.subjects.remove("rb-new");
        directory();
        cluster();
        evaluate();
        assertThat(get(FINDINGS + "?limit=200").get("findings").valueStream().map(f -> f.get("id").asString()))
                .as("not even just after it was closed").doesNotContain(id);
        evaluate();
        JsonNode closed = get(FINDINGS + "?state=closed").get("findings");
        assertThat(closed.valueStream().filter(f -> !f.get("rule").asString().equals("G05"))
                .map(f -> f.at("/object/nativeId").asString() + " " + f.get("state").asString() + " " + f.get("change").asString()))
                .containsExactlyInAnyOrder("u-leaver CLOSED CLOSED_COMPLIANT", "rb-new CLOSED CLOSED_ABSENT");
        assertThat(get(FINDINGS + "?limit=200").get("findings").valueStream().map(f -> f.get("id").asString())).doesNotContain(id);
        JsonNode compliant = get(FINDINGS + "/" + id.replace(":", "%3A")).get("finding");
        assertThat(compliant.at("/latest/evidence/0/values/enabled").asString()).isEqualTo("false");
        assertThat(compliant.at("/latest/sequence").asInt()).isEqualTo(3);
        assertThat(get(FINDINGS + "/" + of("G03", "rb-new").get("id").asString()).at("/finding/latest/coverage/0/runId").asString()).isNotEmpty();

        x.user("u-leaver", "E2");
        directory();
        evaluate();
        evaluate();
        JsonNode body = get(FINDINGS + "/" + id);
        assertThat(body.at("/finding/state").asString()).isEqualTo("OPEN");
        assertThat(body.at("/finding/reopened").asBoolean()).isTrue();
        assertThat(body.at("/finding/latest").isNull()).isTrue();
        assertThat(of("G02", "msa").get("reopened").asBoolean()).isFalse();
        assertThat(body.get("history").valueStream().map(h -> h.get("change").asString() + " " + h.at("/from/sequence") + "-"
                + h.at("/to/sequence") + " " + h.get("evaluations"))).containsExactly("UNCHANGED 6-6 1", "OPENED 5-5 1", "CLOSED_COMPLIANT 3-3 1",
                "NOT_VERIFIABLE 2-2 1", "OPENED 1-1 1");
        assertThat(get(FINDINGS + "/" + of("G02", "sa-none").get("id").asString()).get("history").valueStream()
                .map(h -> h.get("change").asString() + " " + h.at("/from/sequence") + "-" + h.at("/to/sequence") + " " + h.get("evaluations")))
                .as("evaluations that say the same are one entry").containsExactly("UNCHANGED 2-6 5", "OPENED 1-1 1");
        assertThat(body.get("historyComplete").asBoolean()).isTrue();
    }

    @Test
    @DisplayName("A binding shows what a correction needs; an accepted one stays listed, also when the exception has expired")
    void bindingsAndExceptions() throws Exception {
        evaluate();
        JsonNode before = of("G03", "rb-new");
        assertThat(before.get("exception").isNull()).isTrue();
        assertThat(before.get("namespace").asString() + "/" + before.get("name").asString()).isEqualTo("a/rb-new");
        JsonNode finding = get(FINDINGS + "/" + before.get("id").asString()).get("finding");
        JsonNode observed = finding.at("/shown/detail/observed");
        assertThat(observed.get("uid").asString()).isEqualTo("rb-new");
        assertThat(observed.at("/subjects/0/name").asString()).isEqualTo("sa-ok");
        assertThat(observed.get("observationId").asString()).isNotEmpty();

        Instant expiry = Instant.now().plus(1, ChronoUnit.HOURS).truncatedTo(ChronoUnit.SECONDS);
        x.exceptions.add(Map.of("findingKey", finding.get("id").asString(), "condition", finding.get("condition").asString(),
                "reason", "<b>until the move</b>", "approvedBy", "security", "expiresAt", expiry.toString()));
        evaluate();
        JsonNode accepted = of("G03", "rb-new");
        assertThat(accepted.get("state").asString()).isEqualTo("OPEN");
        assertThat(accepted.get("exception").toString()).isEqualTo("{\"reason\":\"<b>until the move</b>\",\"approvedBy\":\"security\",\"expiresAt\":\""
                + expiry + "\",\"expired\":false}");
        assertThat(get(FINDINGS + "/" + finding.get("id").asString()).get("history").get(0).at("/exception/approvedBy").asString())
                .as("the acceptance is an entry of its own").isEqualTo("security");
        for (var expected : Map.of(expiry.minusMillis(1), false, expiry, true).entrySet()) {
            GovernanceReader later = new GovernanceReader(x.lab.dataSource, Clock.fixed(expected.getKey(), ZoneOffset.UTC));
            assertThat(later.findings(new Filter(Optional.of("G03"), Optional.empty(), State.OPEN, Optional.empty()), Optional.empty(), 200)
                    .findings().stream().map(f -> f.get("exception")).filter(java.util.Objects::nonNull).toList().toString())
                    .contains("expired=" + expected.getValue());
        }

        // The cluster can no longer be read: only the declarations of today say whether it is still accepted.
        var binding = x.bindings.remove("rb-new");
        var subjects = x.subjects.remove("rb-new");
        x.lab.now = Instant.now();
        x.k8sRun().status(GovernanceEvaluatorIT.NS, "k8s.role-binding", io.identivyr.observation.CoverageStatus.PARTIAL).publish();
        evaluate();
        JsonNode unseen = of("G03", "rb-new");
        assertThat(unseen.get("change").asString()).isEqualTo("NOT_VERIFIABLE");
        assertThat(unseen.at("/exception/approvedBy").asString()).as("still accepted").isEqualTo("security");
        var withdrawn = x.exceptions.removeLast();
        evaluate();
        unseen = of("G03", "rb-new");
        assertThat(unseen.get("change").asString()).isEqualTo("NOT_VERIFIABLE");
        assertThat(unseen.get("exception").isNull()).as("withdrawn while nobody could look").isTrue();
        JsonNode history = get(FINDINGS + "/" + finding.get("id").asString()).get("history");
        assertThat(history.get(0).get("exception").isNull()).isTrue();
        assertThat(history.get(1).at("/exception/approvedBy").asString()).isEqualTo("security");

        x.exceptions.add(withdrawn);
        x.bindings.put("rb-new", binding);
        x.subjects.put("rb-new", subjects);
        cluster();
        evaluate();
        assertThat(of("G03", "rb-new").at("/exception/approvedBy").asString()).isEqualTo("security");
        x.bindings.remove("rb-new");
        x.subjects.remove("rb-new");
        cluster();
        evaluate();
        assertThat(of("G03", "rb-new").get("state").asString()).isEqualTo("CLOSED");
        assertThat(of("G03", "rb-new").get("exception").isNull()).as("nothing is accepted any more").isTrue();
    }

    @Test
    @DisplayName("The last evaluation names every control, the blind ones and their objects, and what changed since")
    void latestEvaluation() throws Exception {
        x.user("u-unknown", "E9");
        directory();
        evaluate();
        JsonNode body = get(LATEST);
        JsonNode e = body.get("evaluation");
        assertThat(e.get("controls").asInt()).isEqualTo(body.get("controls").size()).isEqualTo(6);
        assertThat(e.get("controlsNotEvaluable").asInt()).isEqualTo(1);
        assertThat(e.get("objectsNotEvaluable").asInt()).isEqualTo(1);
        assertThat(e.get("sourcesChangedSince")).isEmpty();
        assertThat(e.at("/declarations/digest").asString()).isEqualTo(x.declarations().digest());
        assertThat(e.at("/changes/OPENED").asInt()).isEqualTo(10);
        assertThat(new TreeSet<>(e.get("epochs").propertyNames())).contains("ad", "hr", "k8s");
        JsonNode blind = body.get("controls").valueStream().filter(c -> !c.get("evaluable").asBoolean()).findFirst().orElseThrow();
        assertThat(blind.get("rule").asString() + " " + blind.get("source").asString()).isEqualTo("G01 ad");
        assertThat(blind.at("/outcomes/NOT_EVALUABLE").asInt()).isEqualTo(1);
        assertThat(blind.get("finding").asString()).isEqualTo(only("?rule=G05").get("id").asString());
        assertThat(body.get("controls").valueStream().filter(c -> c.get("evaluable").asBoolean())).allMatch(c -> c.get("finding").isNull());
        JsonNode cluster = body.get("controls").valueStream().filter(c -> c.get("rule").asString().equals("G02")
                && c.get("source").asString().equals("k8s")).findFirst().orElseThrow();
        assertThat(cluster.get("outcomes").valueStream().mapToInt(JsonNode::asInt).sum()).as("the objects of this source alone")
                .isEqualTo(x.serviceAccounts.size());
        assertThat(body.at("/notEvaluable/0/object/nativeId").asString()).isEqualTo("u-unknown");

        x.lab.now = Instant.now();
        x.k8sRun().fail();
        assertThat(get(FINDINGS).at("/evaluation/sourcesChangedSince").toString()).as("a failed discovery too").isEqualTo("[\"k8s\"]");
        evaluate();
        assertThat(get(LATEST).at("/evaluation/sourcesChangedSince")).isEmpty();
    }

    @Test
    @DisplayName("A disabled rule is named by the evaluation and by its findings, which stay open; a chosen severity is the one shown")
    void configuredRules() throws Exception {
        evaluate();
        JsonNode before = get(LATEST);
        assertThat(before.at("/evaluation/controlsDisabled").asInt()).isZero();
        assertThat(before.get("controls").valueStream()).allMatch(c -> c.get("enabled").asBoolean());
        String leaver = of("G01", "u-leaver").get("id").asString();

        x.rules.add(java.util.Map.of("rule", "G01", "enabled", false, "reason", "r", "approvedBy", "a"));
        x.rules.add(java.util.Map.of("rule", "G03", "enabled", true, "severity", "MEDIUM", "reason", "r", "approvedBy", "a"));
        evaluate();
        JsonNode body = get(LATEST);
        assertThat(body.at("/evaluation/controls").asInt()).isEqualTo(before.at("/evaluation/controls").asInt());
        assertThat(body.at("/evaluation/controlsDisabled").asInt()).as("the directory and HR").isEqualTo(2);
        assertThat(body.at("/evaluation/controlsNotEvaluable").asInt()).as("disabled ones too").isEqualTo(2);
        assertThat(body.get("controls").valueStream()).allMatch(c -> c.get("enabled").asBoolean() == !c.get("rule").asString().equals("G01")
                && c.get("evaluable").asBoolean() == c.get("enabled").asBoolean());
        assertThat(get(FINDINGS).at("/evaluation/controlsDisabled").asInt()).as("every answer says it").isEqualTo(2);
        JsonNode finding = get(FINDINGS + "/" + leaver).get("finding");
        assertThat(finding.get("state").asString()).isEqualTo("OPEN");
        assertThat(finding.at("/latest/change").asString()).isEqualTo("NOT_VERIFIABLE");
        assertThat(finding.at("/latest/reasons/0/code").asString()).isEqualTo("rule-disabled");
        assertThat(finding.at("/shown/evidence")).isNotEmpty();
        assertThat(only("?rule=G03&severity=LOW").at("/object/nativeId").asString()).as("it only grants less").isEqualTo("rb-less");
        assertThat(get(FINDINGS + "?rule=G03&severity=MEDIUM").get("findings")).hasSize(3);
        assertThat(get(FINDINGS + "?rule=G03&severity=HIGH").get("findings")).isEmpty();
        assertThat(get(FINDINGS + "/" + of("G03", "rb-new").get("id").asString()).get("history").valueStream()
                .map(h -> h.get("change").asString() + " " + h.get("severity").asString())).containsExactly("UNCHANGED MEDIUM", "OPENED HIGH");
    }

    @Test
    @DisplayName("Each read is recorded with counts and no content, changes nothing, and an unreadable history is a 503")
    void auditAndFailure() throws Exception {
        evaluate();
        String id = of("G01", "u-leaver").get("id").asString();
        String history = DB.superuser("SELECT md5(string_agg(e::text, '' ORDER BY e::text)) FROM identivyr.governance_finding_event e");
        long before = head();
        get(FINDINGS + "?source=ad");
        get(FINDINGS + "/" + id);
        get(LATEST);
        assertThat(events(before).lines().toList()).hasSize(3).allMatch(l -> l.startsWith("admin.governance.read SUCCESS"));
        assertThat(events(before)).contains("\"returned\":3").contains(id).doesNotContain("u-leaver", "E2", "\"ad\"");
        assertThat(DB.superuser("SELECT md5(string_agg(e::text, '' ORDER BY e::text)) FROM identivyr.governance_finding_event e")).isEqualTo(history);

        String document = "UPDATE identivyr.governance_evaluation SET document = replace(document, '%s', '%s')";
        DB.superuser("SET session_replication_role = replica; " + document.formatted("\"controls\"", "\"older\""));
        for (String path : List.of(FINDINGS, FINDINGS + "/" + id, LATEST)) {
            assertThat(status(path)).as("without controls: " + path).isEqualTo(503);
        }
        DB.superuser("SET session_replication_role = replica; " + document.formatted("\"older\"", "\"controls\""));

        DB.superuser("ALTER TABLE identivyr.governance_evaluation RENAME TO hidden");
        try {
            for (String path : List.of(FINDINGS, FINDINGS + "/" + id, LATEST)) {
                assertThat(status(path)).as(path).isEqualTo(503);
            }
        } finally {
            DB.superuser("ALTER TABLE identivyr.hidden RENAME TO governance_evaluation");
        }
        assertThatThrownBy(() -> new GovernanceReader(new org.springframework.jdbc.datasource.DriverManagerDataSource("jdbc:postgresql://127.0.0.1:1/x"),
                Clock.systemUTC()).latestEvaluation()).hasMessageStartingWith("the governance history cannot be read: SQL state");
    }
}
