package io.identivyr.app.core.projection;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.identivyr.app.core.api.GovernanceController;
import io.identivyr.app.core.governance.GovernanceEvaluator;
import io.identivyr.app.core.governance.GovernanceHistory;
import io.identivyr.app.core.governance.GovernanceReader;
import io.identivyr.app.core.governance.GovernanceReader.Filter;
import io.identivyr.app.core.governance.GovernanceReader.State;
import io.identivyr.app.core.persistence.PlatformTestDatabase;
import io.identivyr.app.core.projection.GovernanceEvaluatorIT.Enterprise;
import io.identivyr.app.core.remediation.RecordedRemediations;
import io.identivyr.app.core.security.LocalIssuer;
import io.identivyr.governance.Rule;
import io.identivyr.testsupport.api.ShowsApi;
import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.TreeSet;
import java.util.stream.Collectors;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.annotation.DirtiesContext;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

/** The read-only API of the governance findings (M3-C) through the full HTTP stack, on evaluations that really ran. */
@ShowsApi(value = {"GET /api/v1/admin/governance/attempts",
        "GET /api/v1/admin/governance/changes",
        "GET /api/v1/admin/governance/evaluations",
        "GET /api/v1/admin/governance/evaluations/latest",
        "GET /api/v1/admin/governance/evaluations/{sequence}",
        "GET /api/v1/admin/governance/findings",
        "GET /api/v1/admin/governance/findings/{id}"},
        also = {"GET /api/v1/admin/governance/* 404", "GET /api/v1/admin/governance/* 406", "GET /api/v1/admin/governance/* 409", "GET /api/v1/admin/governance/* 422"},
        except = "Coverage/properties/runId as null")
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
@DirtiesContext
class GovernanceApiIT {

    private static final String BASE = "/api/v1/admin/governance/";
    private static final String FINDINGS = BASE + "findings";
    private static final String LATEST = BASE + "evaluations/latest";
    private static final String CHANGES = BASE + "changes";
    private static final String EVALUATIONS = BASE + "evaluations";
    private static final String ATTEMPTS = BASE + "attempts";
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
        connector(registry, 1, "ad", "active-directory", "dom-1", GovernanceEvaluatorIT.OU, List.of("ad.user", "ad.computer", "ad.group"),
                List.of("ad.member-of", "ad.primary-group"));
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
        x.lab.configure("ad", "ad-1", "active-directory", "dom-1", ProjectionLab.grant(GovernanceEvaluatorIT.OU,
                List.of("ad.user", "ad.computer", "ad.group"), List.of("ad.member-of", "ad.primary-group")));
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

    /** Who accepts no JSON gets no answer, and no refusal either. */
    private void onlyJson(String path) throws Exception {
        HttpResponse<String> r = http.send(HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + port + path)).timeout(Duration.ofSeconds(30))
                .header("Authorization", "Bearer " + ISSUER.adminToken()).header("Accept", "application/xml").build(),
                HttpResponse.BodyHandlers.ofString());
        assertThat(r.statusCode()).as(path).isEqualTo(406);
        assertThat(r.body()).as(path).isEmpty();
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
        for (String path : List.of(FINDINGS, FINDINGS + "/" + UNKNOWN, LATEST, CHANGES, EVALUATIONS, EVALUATIONS + "/1", ATTEMPTS)) {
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
        for (String path : List.of(EVALUATIONS, LATEST, ATTEMPTS)) {
            before = head();
            send("GET", path, viewer);
            assertThat(events(before)).as("recorded by its own name").contains("DENIED " + path + " ");
        }
        for (Rule rule : Rule.values()) {
            before = head();
            send("GET", FINDINGS + "/" + rule + ":" + "0".repeat(64), viewer);
            assertThat(events(before)).as("a finding of " + rule).contains("/governance/findings/{id}").doesNotContain("unmapped");
        }
        for (String odd : List.of(UNKNOWN + "0", "G01:chosen-by-caller", "G11:" + "0".repeat(64), "G00:" + "0".repeat(64), "chosen:by-caller")) {
            before = head();
            assertThat(send("GET", FINDINGS + "/" + odd, viewer).statusCode()).isEqualTo(403);
            assertThat(events(before)).as(odd).contains("unmapped").doesNotContain(odd);
        }
    }

    @Test
    @DisplayName("JSON is the only format: who accepts none gets 406, on every route")
    void jsonOnly() throws Exception {
        evaluate();
        String latest = get(LATEST).at("/evaluation/sequence").asString();
        String finding = get(FINDINGS).at("/findings/0/id").asString();
        for (String path : List.of(FINDINGS, FINDINGS + "/" + finding, LATEST, CHANGES, EVALUATIONS, EVALUATIONS + "/" + latest, ATTEMPTS, GovernanceController.NON_HUMAN_IDENTITIES_PATH)) {
            onlyJson(path);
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
        DB.resetLedger();
        assertThat(get(ATTEMPTS).toString()).isEqualTo("{\"attempts\":[],\"next\":null}");
    }

    @Test
    @DisplayName("FR-103: the attempts, newest first, also those without an evaluation; audited, bounded, and one more in the middle moves no row")
    void attempts(@TempDir Path directory) throws Exception {
        DB.resetLedger();
        evaluate();
        for (int i = 0; i < 5; i++) {
            assertThat(GovernanceCommand.run(DB, Map.of()).status()).isEqualTo(3);
        }
        // The first attempt that is still here is one that nobody finished.
        DB.superuser("SET session_replication_role = replica; DELETE FROM identivyr.ledger_event WHERE sequence = 3");
        long before = head();
        JsonNode all = get(ATTEMPTS);
        assertThat(events(before)).startsWith("admin.governance.read SUCCESS attempts ").contains("\"view\":\"attempts\"", "\"returned\":5")
                .doesNotContain("declarations-file-not-configured");
        assertThat(all.propertyNames()).containsExactly("attempts", "next");
        assertThat(all.get("next").isNull()).isTrue();
        assertThat(all.get("attempts").valueStream().map(a -> a.get("state").asString()))
                .containsExactly("REFUSED", "REFUSED", "REFUSED", "REFUSED", "OUTCOME_NOT_RECORDED");
        JsonNode last = all.at("/attempts/0");
        JsonNode db = row("SELECT s.target_id AS id, s.occurred_at AS started, e.occurred_at AS ended FROM identivyr.ledger_event s, identivyr.ledger_event e "
                + "WHERE s.event_type = 'governance.evaluation_started' AND e.event_type = 'governance.evaluation_refused' AND e.target_id = s.target_id "
                + "ORDER BY s.sequence DESC LIMIT 1");
        assertThat(last.get("id")).isEqualTo(db.get("id"));
        assertThat(Instant.parse(last.get("startedAt").asString())).isEqualTo(java.time.OffsetDateTime.parse(db.get("started").asString()).toInstant());
        assertThat(Instant.parse(last.get("endedAt").asString())).isEqualTo(java.time.OffsetDateTime.parse(db.get("ended").asString()).toInstant());
        assertThat(last.get("reason").asString()).isEqualTo("declarations-file-not-configured");
        assertThat(all.at("/attempts/4").toString()).endsWith(
                "\"state\":\"OUTCOME_NOT_RECORDED\",\"endedAt\":null,\"reason\":null,\"declarations\":null,\"evaluation\":null}");

        List<JsonNode> expected = all.get("attempts").valueStream().toList();
        for (int limit : List.of(1, 2, 4, 5)) {
            int known = expected.size();
            List<JsonNode> seen = pages(ATTEMPTS, limit, "attempts", () -> GovernanceCommand.run(DB, Map.of()));
            assertThat(seen).as("pages of " + limit).hasSize(known).isEqualTo(expected);
            expected = get(ATTEMPTS).get("attempts").valueStream().toList();
            assertThat(expected).hasSize(known + 1);
        }
        assertThat(get(ATTEMPTS + "?limit=9").get("next").isNull()).as("no empty last page").isTrue();

        Path declarations = Files.writeString(directory.resolve("declarations.json"), GovernanceCommand.DECLARATIONS.formatted("hr"));
        assertThat(GovernanceCommand.run(DB, GovernanceCommand.environment(declarations)).status()).isZero();
        JsonNode recorded = get(ATTEMPTS).at("/attempts/0");
        assertThat(recorded.get("state").asString()).isEqualTo("RECORDED");
        assertThat(recorded.get("evaluation")).isEqualTo(get(EVALUATIONS).get("latestSequence"));
        assertThat(GovernanceCommand.run(DB, GovernanceCommand.environment(declarations), GovernanceCommand.RULE_WITHOUT_SOURCE).status())
                .isEqualTo(3);
        assertThat(GovernanceCommand.run(DB, GovernanceCommand.environment(directory.resolve("none"))).status()).isEqualTo(1);
        JsonNode ended = get(ATTEMPTS + "?limit=2").get("attempts");
        assertThat(ended.valueStream().map(a -> a.get("state").asString() + " " + a.get("reason").asString()))
                .containsExactly("FAILED declarations-not-readable", "REFUSED configuration:rule-source");
        assertThat(ended.get(1).get("declarations")).as("the same document").isEqualTo(recorded.get("declarations"));
        String other = "SET session_replication_role = replica; UPDATE identivyr.governance_evaluation SET ledger_event_id = %s WHERE evaluation_id = '"
                + recorded.get("id").asString() + "'";
        String event = DB.superuser("SELECT ledger_event_id FROM identivyr.governance_evaluation ORDER BY evaluation_sequence DESC LIMIT 1");
        DB.superuser(other.formatted("gen_random_uuid()"));
        assertThat(status(ATTEMPTS)).as("an evaluation of the ledger that is not in the history").isEqualTo(503);
        DB.superuser(other.formatted("'" + event + "'"));
        assertThat(status(ATTEMPTS)).isEqualTo(200);

        String next = get(ATTEMPTS + "?limit=1").get("next").asString();
        for (String bad : List.of("?limit=0", "?limit=201", "?limit=x", "?limit=1&limit=1", "?state=FAILED", "?cursor=", "?cursor=x.y")) {
            assertThat(status(ATTEMPTS + bad)).as(bad).isEqualTo(400);
        }
        assertThat(status(EVALUATIONS + "?cursor=" + enc(next))).as("a cursor of another listing").isEqualTo(400);
        assertThat(status(ATTEMPTS + "?cursor=" + enc(next))).isEqualTo(200);
        evaluate();
        assertThat(status(ATTEMPTS + "?cursor=" + enc(get(EVALUATIONS + "?limit=1").get("next").asString()))).isEqualTo(400);

        for (String change : List.of("REVOKE INSERT ON identivyr.ledger_event FROM identivyr_app;GRANT INSERT ON identivyr.ledger_event TO identivyr_app",
                "ALTER TABLE identivyr.governance_evaluation RENAME TO hidden;ALTER TABLE identivyr.hidden RENAME TO governance_evaluation")) {
            String[] and = change.split(";");
            DB.superuser(and[0]);
            try {
                assertThat(status(ATTEMPTS)).as(and[0]).isEqualTo(503);
            } finally {
                DB.superuser(and[1]);
            }
        }
        DB.resetLedger();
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
        assertThat(get(CHANGES).at("/evaluation/clustersNotEvaluable").isNull()).as("not known").isTrue();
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

        var remediations = new RecordedRemediations(x.lab.dataSource, projection, x.k8s, Clock.systemUTC());
        String corrected = of("G03", "rb-new").get("id").asString();
        x.lab.now = Instant.now();
        java.util.UUID operation = remediations.propose(corrected);
        remediations.concluded(operation, "APPLIED", x.lab.now);
        for (String binding : List.of("rb-hand", "rb-new")) {
            x.bindings.remove(binding);
            x.subjects.remove(binding);
        }
        cluster();
        evaluate();
        assertThat(get(CHANGES + "?finding=" + corrected).at("/changes/0/path/operation").asString()).isEqualTo(operation.toString());
        JsonNode gone = get(CHANGES + "?finding=" + finding).at("/changes/0");
        assertThat(gone.at("/path/reason").asString()).isEqualTo("deleted-without-an-operation");
        assertThat(gone.get("after").isString()).as("the discovery that last saw it").isTrue();
        all = get(CHANGES);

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
        for (String bad : List.of("?rule=G11", "?rule=G00", "?rule=", "?severity=high", "?state=OPEN", "?source=A", "?limit=0", "?limit=201", "?limit=x",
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
        String identities = GovernanceController.NON_HUMAN_IDENTITIES_PATH + "?limit=1&cursor=";
        String nextIdentity = get(identities.substring(0, identities.indexOf('&'))).get("next").asString();
        evaluate();
        assertThat(status(identities + enc(nextIdentity))).isEqualTo(409);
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
    @DisplayName("Every binding of a cluster: one that nobody approved, and an approved one that is not there, each with its name")
    void everyBindingOfACluster() throws Exception {
        var lab = new ProjectionLab(DB);
        lab.now = Instant.now();
        Enterprise y = new Enterprise(lab).wholeCluster(Enterprise.clusterApproval("gone", "view", "sa"));
        y.serviceAccount("sa").clusterBinding("crb-new", "ops", "cluster-admin", List.of(Enterprise.subject("sa"))).discover();
        new GovernanceHistory(y.lab.dataSource).record(() -> y.evaluated(y.declarations(), GovernanceEvaluatorIT.BOUNDS));

        JsonNode observed = of("G03", "crb-new");
        assertThat(observed.get("kind").asString() + " " + observed.get("problem").asString() + " " + observed.get("namespace").asString() + "/"
                + observed.get("name").asString()).isEqualTo("cluster-binding-divergence NOT_APPROVED /ops");
        assertThat(get(FINDINGS + "/" + observed.get("id").asString()).at("/finding/shown/detail/observed/uid").asString()).isEqualTo("crb-new");
        JsonNode missing = of("G03", "gone");
        assertThat(missing.get("kind").asString() + " " + missing.get("problem").asString() + " " + missing.get("severity").asString() + " "
                + missing.get("namespace").asString() + "/" + missing.get("name").asString()).isEqualTo("approved-binding-missing MISSING LOW /gone");
        assertThat(get(FINDINGS + "/" + missing.get("id").asString()).at("/finding/shown/detail/expected").toString())
                .isEqualTo("{\"type\":\"k8s.cluster-role-binding\",\"namespace\":\"\",\"name\":\"gone\"}");
    }

    @Test
    @DisplayName("G06 and G07: selected by rule, with the account or the person, what was found, and no value of an attribute")
    void accountsAndPeople() throws Exception {
        assertThat(get(FINDINGS + "?rule=G06").get("findings")).as("no such finding yet").isEmpty();
        x.user("u-none", "-").user("u-strange", "E-nobody-has");
        x.accountsWithoutPerson = List.of(Map.of("source", "ad", "allowed", List.of()));
        directory();
        evaluate();
        assertThat(get(FINDINGS + "?rule=G06").get("findings").valueStream().map(f -> f.at("/object/nativeId").asString() + " " + f.get("problem").asString()
                + " " + f.get("severity").asString() + " " + f.get("kind").asString())).contains("u-none NO_IDENTIFIER MEDIUM account-without-person",
                        "u-strange UNKNOWN_PERSON MEDIUM account-without-person");
        String id = of("G06", "u-strange").get("id").asString();
        assertThat(id).startsWith("G06:");
        JsonNode orphan = get(FINDINGS + "/" + id);
        assertThat(orphan.at("/finding/shown/detail").toString()).isEqualTo("{\"kind\":\"account-without-person\",\"problem\":\"UNKNOWN_PERSON\",\"declaredOwner\":null}");
        assertThat(orphan.toString()).as("neither the number nor the login name").doesNotContain("E-nobody-has", "login-u-strange");
        assertThat(get(LATEST).get("controls").valueStream().map(c -> c.get("rule").asString())).contains("G06").doesNotContain("G07");
        x.owner(x.ad, "ad.user", "", "login-u-none", "E2");
        evaluate();
        JsonNode left = of("G06", "u-none");
        assertThat(left.get("problem").asString()).as("who answered for it has left").isEqualTo("OWNER_TERMINATED");
        assertThat(get(FINDINGS + "/" + left.get("id").asString()).at("/finding/shown/detail/declaredOwner/nativeId").asString()).isEqualTo("E2");

        var lab = new ProjectionLab(DB);
        lab.now = Instant.now();
        var company = new PersonRulesIT.Company(new Enterprise(lab));
        company.run().publish();
        lab.advance(Duration.ofMinutes(5));
        new GovernanceHistory(x.lab.dataSource).record(() -> company.p.x.evaluated(company.p.x.declarations(), GovernanceEvaluatorIT.BOUNDS));
        JsonNode conflict = only("?rule=G07");
        assertThat(conflict.at("/object/type").asString() + conflict.at("/object/nativeId").asString() + conflict.get("severity").asString()
                + conflict.get("kind").asString()).isEqualTo("hr.employeeE3HIGHincompatible-membership");
        assertThat(conflict.get("problem").isNull()).isTrue();
        assertThat(conflict.get("related").toString()).as("which pair").isEqualTo("{\"source\":\"" + conflict.at("/object/source").asString()
                + "\",\"type\":\"governance.incompatible-groups\",\"nativeId\":\"sod\"}");
        JsonNode detail = get(FINDINGS + "/" + conflict.get("id").asString()).at("/finding/shown/detail");
        assertThat(detail.get("policy").asString()).isEqualTo("sod");
        assertThat(detail.get("memberships").valueStream().map(m -> m.at("/group/nativeId").asString() + " " + m.at("/account/nativeId").asString() + " "
                + m.get("outcome").asString())).containsExactly(GovernanceEvaluatorIT.guid("admins") + " " + GovernanceEvaluatorIT.guid("eve") + " CONFIRMED",
                        GovernanceEvaluatorIT.guid("team") + " " + GovernanceEvaluatorIT.guid("eve") + " CONFIRMED");
        long before = head();
        get(FINDINGS + "?rule=G07");
        assertThat(events(before)).as("the audit has counts, no person").doesNotContain("E3");

        // The document must not grow with the people times the pairs: one entry for the same person and the same reasons.
        company.p.x.incompatibleGroups = List.of(company.pair("sod", "admins", "team"), company.pair("other", "admins", "everybody"),
                company.pair("gone", "admins", "nowhere"));
        company.run().status(GovernanceEvaluatorIT.OU, "ad.member-of", io.identivyr.observation.CoverageStatus.PARTIAL).publish();
        lab.advance(Duration.ofMinutes(5));
        new GovernanceHistory(x.lab.dataSource).record(() -> company.p.x.evaluated(company.p.x.declarations(), GovernanceEvaluatorIT.BOUNDS));
        JsonNode latest = get(LATEST);
        List<JsonNode> open = latest.get("notEvaluable").valueStream().filter(n -> n.get("rule").asString().equals("G07")
                && n.at("/object/nativeId").asString().equals("E3")).toList();
        assertThat(open.stream().map(n -> n.get("related").isNull() ? "several" : n.at("/related/nativeId").asString())).containsExactlyInAnyOrder("several", "gone");
        assertThat(open.stream().filter(n -> n.get("related").isNull()).flatMap(n -> n.get("reasons").valueStream()).map(r -> r.get("code").asString()))
                .contains("membership-not-established").doesNotContain("incompatible-group-not-current");
        assertThat(only("?rule=G07").get("change").asString()).isEqualTo("NOT_VERIFIABLE");
        // The number counts every answer that was not given, like the controls. The list has fewer entries, and says so.
        int count = latest.at("/evaluation/objectsNotEvaluable").asInt();
        assertThat(latest.get("notEvaluable").size()).isLessThan(count);
        assertThat(latest.get("notEvaluableComplete").asBoolean()).isFalse();
        assertThat(count).isGreaterThanOrEqualTo(latest.get("controls").valueStream().mapToInt(c -> c.at("/outcomes/NOT_EVALUABLE").asInt(0)).sum());
        assertThat(get(EVALUATIONS).at("/evaluations/0/objectsNotEvaluable").asInt()).isEqualTo(count);
    }

    @Test
    @DisplayName("G08: every kind of finding about a server and a group, by rule, with its name and without a password or a grantor")
    void databasePrivileges() throws Exception {
        assertThat(get(FINDINGS + "?rule=G08").get("findings")).as("no such finding yet").isEmpty();
        var lab = new ProjectionLab(DB);
        lab.now = Instant.now();
        var s = new DatabasePrivilegesIT.Server(new Enterprise(lab).discover()).asApproved();
        s.grant("relation", "16387", "INSERT,SELECT", "INSERT");
        s.grant("schema", "public", "USAGE", "");
        s.membership("901", "owner", "bob", true, true, false);
        s.approveMembership("owner", "ann", false, true, true).approveGrant(DatabasePrivilegesIT.Server.ORDERS, "ann", List.of("SELECT"), List.of())
                .approveGrant(Map.of("kind", "database", "name", "shop"), "", List.of("CREATE"), List.of());
        s.grant("database", "public", "CONNECT", "");
        s.role("16388", "carl").grant("relation", "16388", "DELETE,SELECT", "");
        s.membership("902", "owner", "carl", true, true, true);
        s.approveMembership("owner", "carl", false, true, true).approveGrant(DatabasePrivilegesIT.Server.ORDERS, "carl", List.of("SELECT"), List.of());
        s.read().declare();
        new GovernanceHistory(x.lab.dataSource).record(() -> s.x.evaluated(s.x.declarations(), GovernanceEvaluatorIT.BOUNDS));
        JsonNode page = get(FINDINGS + "?rule=G08&source=" + s.pg);
        assertThat(page.get("findings").valueStream().map(f -> f.get("kind").asString() + " " + f.get("problem").asString() + " "
                + f.get("severity").asString() + " " + f.get("name").asString())).containsExactlyInAnyOrder(
                        "database-grant-divergence NOT_APPROVED HIGH relation \"shop\".\"sales\".\"orders\" to \"bob\"",
                        "database-grant-divergence NOT_APPROVED HIGH schema \"shop\".\"sales\" to public",
                        "database-membership-divergence NOT_APPROVED HIGH \"owner\" to \"bob\"",
                        "database-grant-divergence MORE_THAN_APPROVED HIGH relation \"shop\".\"sales\".\"orders\" to \"carl\"",
                        "database-membership-divergence MORE_THAN_APPROVED HIGH \"owner\" to \"carl\"",
                        "approved-database-membership-missing MISSING LOW \"owner\" to \"ann\"",
                        "approved-database-grant-missing PARTIAL LOW database \"shop\" to public",
                        "approved-database-grant-missing MISSING LOW relation \"shop\".\"sales\".\"orders\" to \"ann\"");
        for (JsonNode f : page.get("findings")) {
            String id = f.get("id").asString();
            assertThat(id).startsWith("G08:");
            assertThat(get(FINDINGS + "/" + id).at("/finding/shown/detail/kind")).isEqualTo(f.get("kind"));
            assertThat(get(FINDINGS + "/" + id.replace(":", "%3A")).at("/finding/id").asString()).isEqualTo(id);
        }
        assertThat(get(LATEST).get("controls").valueStream().map(c -> c.get("rule").asString())).contains("G08");

        s.run().status("schema:shop.sales", "pg.acl-entry", io.identivyr.observation.CoverageStatus.PARTIAL).publish();
        lab.advance(Duration.ofMinutes(5));
        new GovernanceHistory(x.lab.dataSource).record(() -> s.x.evaluated(s.x.declarations(), GovernanceEvaluatorIT.BOUNDS));
        JsonNode latest = get(LATEST);
        assertThat(latest.get("notEvaluable").valueStream().filter(n -> n.get("rule").asString().equals("G08") && n.has("count")).toList()).isNotEmpty();
        assertThat(latest.get("notEvaluableComplete").asBoolean()).isFalse();
        assertThat(get(EVALUATIONS + "/" + latest.at("/evaluation/sequence").asInt()).get("notEvaluable")).isEqualTo(latest.get("notEvaluable"));

        var p = new GovernanceEvaluatorIT.Privileged(new Enterprise(lab));
        p.run("0.2.0").publish();
        lab.advance(Duration.ofMinutes(5));
        p.x.privileged.add(Map.of("source", p.x.ad, "name", "admins", "complete", true, "members",
                List.of(Map.of("type", "ad.user", "name", "bob", "id", GovernanceEvaluatorIT.guid("bob")),
                        Map.of("type", "ad.user", "name", "gone", "id", GovernanceEvaluatorIT.guid("gone")))));
        new GovernanceHistory(x.lab.dataSource).record(() -> p.x.evaluated(p.x.declarations(), GovernanceEvaluatorIT.BOUNDS));
        Map<String, JsonNode> absent = get(FINDINGS + "?rule=G04&source=" + p.x.ad).get("findings").valueStream()
                .filter(f -> f.get("kind").asString().equals("approved-member-missing"))
                .collect(Collectors.toMap(f -> f.at("/object/nativeId").asString(), f -> f));
        JsonNode missing = absent.get("admins/ad.user/" + GovernanceEvaluatorIT.guid("bob"));
        assertThat(absent).as("one that nobody observed is not missing").hasSize(1);
        assertThat(missing.get("problem").asString() + " " + missing.at("/related/nativeId").asString()).isEqualTo("MISSING " + GovernanceEvaluatorIT.guid("admins"));
        assertThat(get(FINDINGS + "/" + missing.get("id").asString()).at("/finding/shown/detail/member/nativeId").asString())
                .isEqualTo(GovernanceEvaluatorIT.guid("bob"));
    }

    @Test
    @DisplayName("G09: every kind of finding about a group entrusted to a midPoint, by rule and by source, with whose it is and nobody's name")
    void entrustedGroups() throws Exception {
        assertThat(get(FINDINGS + "?rule=G09").get("findings")).as("no such finding yet").isEmpty();
        var lab = new ProjectionLab(DB);
        lab.now = Instant.now();
        var c = new EntrustedGroupsIT.Company(new Enterprise(lab).discover());
        c.members.addAll(List.of("bob", "dan", "carl", "hal"));
        c.accounts.putAll(Map.of("dan", true, "carl", true, "fay", false, "gus", true, "hal", true));
        for (String p : List.of("dan", "eve", "carl", "fay", "gus")) {
            c.people.put(p, !p.equals("carl"));
            c.changed.put(p, c.changed.get("ann"));
        }
        c.withoutAccount.add("eve");
        c.origins.putAll(Map.of("dan", "from-directory", "eve", "given", "carl", "given", "fay", "given", "gus", "by-rule"));
        c.members.add("fay");
        c.read();
        new GovernanceHistory(x.lab.dataSource).record(() -> c.x.evaluated(c.x.declarations(), GovernanceEvaluatorIT.BOUNDS));
        JsonNode page = get(FINDINGS + "?rule=G09");
        assertThat(page.get("findings").valueStream().map(f -> f.get("kind").asString() + " " + f.get("problem").asString() + " " + f.get("severity").asString()
                + " " + f.at("/object/type").asString() + " " + f.at("/related/type").asString() + " " + f.get("name"))).containsExactlyInAnyOrder(
                        "entrusted-membership NOT_GIVEN_BY_MIDPOINT HIGH ad.user ad.group null",
                        "entrusted-membership NOT_GIVEN_BY_MIDPOINT HIGH ad.user ad.group null",
                        "entrusted-membership COPIED_FROM_DIRECTORY HIGH ad.user ad.group null",
                        "entrusted-membership GIVEN_BUT_MISSING MEDIUM ad.user ad.group null",
                        "entrusted-membership GIVEN_BUT_MISSING MEDIUM midpoint.person ad.group null",
                        "entrusted-account ENABLED_AGAINST_MIDPOINT HIGH ad.user  null",
                        "entrusted-account DISABLED_AGAINST_MIDPOINT MEDIUM ad.user  null");
        assertThat(get(FINDINGS + "?rule=G09&source=" + c.mp).get("findings")).as("who has no account is midPoint's").hasSize(1);
        for (JsonNode f : page.get("findings")) {
            String id = f.get("id").asString();
            assertThat(id).startsWith("G09:");
            assertThat(get(FINDINGS + "/" + id).at("/finding/shown/detail/kind")).isEqualTo(f.get("kind"));
        }
        assertThat(get(LATEST).get("controls").valueStream().filter(k -> k.get("rule").asString().equals("G09"))).hasSize(2);

        c.midpoint().status("source", "midpoint.person", io.identivyr.observation.CoverageStatus.PARTIAL).publish();
        lab.advance(Duration.ofMinutes(5));
        new GovernanceHistory(x.lab.dataSource).record(() -> c.x.evaluated(c.x.declarations(), GovernanceEvaluatorIT.BOUNDS));
        JsonNode latest = get(LATEST);
        assertThat(latest.get("notEvaluable").valueStream().filter(n -> n.get("rule").asString().equals("G09") && n.has("count")).toList()).isNotEmpty();
    }

    @Test
    @DisplayName("G10: an expired account is read by rule with its axis and state, and no date of the credential is in the document or the audit")
    void credentialsRule() throws Exception {
        assertThat(get(FINDINGS + "?rule=G10").get("findings")).as("no such finding yet").isEmpty();
        // An enabled account whose expiry is long past and observed before the reading started: an account-expiry violation.
        x.user("u-g10", "E1", "account_expires_at", "2020-01-01T00:00:00Z", "sign_in_key_expires_at", "2099-01-01T00:00:00Z");
        // Another account whose key was last set long ago, so the password-age axis is older than the maximum age the policy sets.
        x.user("u-g10-age", "E1", "account_expires_at", "2099-01-01T00:00:00Z", "sign_in_key_expires_at", "2099-01-01T00:00:00Z",
                "sign_in_key_changed_at", "2000-01-01T00:00:00Z");
        x.accountsWithoutPerson = List.of(Map.of("source", x.ad, "allowed", List.of()));
        directory();
        // A database role whose password has expired, under a policy that sets neither a maximum age nor a warning window.
        String pg = ProjectionLab.key("pg");
        x.lab.configure(pg, "pg-1", "postgresql", "sys-1", ProjectionLab.grant("cluster", List.of("pg.role"), List.of()));
        x.lab.now = Instant.now();
        x.lab.run(pg).observed("cluster", "pg.role", "16390", Map.of("name", "app-role", "can_login", "true",
                "valid_until", "2020-06-01T00:00:00Z")).publish();
        x.databaseServers = List.of(Map.of("source", pg, "personalRoles", List.of()));
        x.credentialPolicy = List.of(
                Map.of("source", x.ad, "type", "ad.user", "expiryRequired", true, "maxAgeDays", 90, "warnBeforeDays", 14,
                        "reason", "every account must expire and rotate", "approvedBy", "ciso"),
                Map.of("source", pg, "type", "pg.role", "expiryRequired", true, "reason", "database roles must expire",
                        "approvedBy", "dba"));
        x.lab.advance(Duration.ofMinutes(5));
        // A new source was added, so the evaluation uses a fresh projection that knows it (as the other multi-source tests do).
        new GovernanceHistory(x.lab.dataSource).record(() -> x.evaluated(x.declarations(), GovernanceEvaluatorIT.BOUNDS));

        JsonNode f = get(FINDINGS + "?rule=G10&source=" + x.ad).get("findings").valueStream()
                .filter(n -> n.at("/object/nativeId").asString().equals("u-g10")
                        && n.get("kind").asString().equals("credential-out-of-policy"))
                .findFirst().orElseThrow();
        assertThat(f.get("kind").asString() + " " + f.get("severity").asString()).isEqualTo("credential-out-of-policy MEDIUM");
        // The list item names its axis, so two findings of one account (account-expiry and password-age) do not look the same.
        assertThat(f.at("/related/source").asString() + " " + f.at("/related/type").asString() + " " + f.at("/related/nativeId").asString())
                .isEqualTo("governance credential-axis account-expiry");
        String id = f.get("id").asString();
        assertThat(id).startsWith("G10:");
        JsonNode body = get(FINDINGS + "/" + id.replace(":", "%3A"));
        assertThat(body.at("/finding/id").asString()).isEqualTo(id);
        assertThat(body.at("/finding/shown/detail/kind").asString() + " " + body.at("/finding/shown/detail/axis").asString()
                + " " + body.at("/finding/shown/detail/state").asString()).isEqualTo("credential-out-of-policy ACCOUNT_EXPIRY EXPIRED");
        // The date of the credential is personal data and must not reach the document (correction 1): only the state and the policy.
        assertThat(body.toString()).as("no date of the credential in the document").doesNotContain("2020-01-01");
        long before = head();
        get(FINDINGS + "?rule=G10&source=" + x.ad);
        assertThat(events(before)).as("no date of the credential in the audit").doesNotContain("2000-01-01").doesNotContain("2020-01-01");
        assertThat(get(LATEST).get("controls").valueStream().map(c -> c.get("rule").asString())).contains("G10");

        // The age violation echoes the policy it broke (the maximum age and the warning window), and still carries no date of the credential.
        JsonNode age = get(FINDINGS + "/" + get(FINDINGS + "?rule=G10&source=" + x.ad).get("findings").valueStream()
                .filter(n -> n.at("/object/nativeId").asString().equals("u-g10-age")
                        && n.get("kind").asString().equals("credential-out-of-policy"))
                .findFirst().orElseThrow().get("id").asString());
        assertThat(age.at("/finding/shown/detail/axis").asString() + " " + age.at("/finding/shown/detail/state").asString() + " "
                + age.at("/finding/shown/detail/maxAgeDays").asInt() + " " + age.at("/finding/shown/detail/warnBeforeDays").asInt())
                .isEqualTo("PASSWORD_AGE OLDER_THAN_MAX_AGE 90 14");
        assertThat(age.toString()).as("no date of the credential in the age finding").doesNotContain("2000-01-01");

        // A database role whose password expired, under a policy with no age and no warning window: those fields are null.
        JsonNode role = get(FINDINGS + "/" + only("?rule=G10&source=" + pg).get("id").asString());
        assertThat(role.at("/finding/shown/detail/axis").asString() + " " + role.at("/finding/shown/detail/state").asString()
                + " " + role.at("/finding/shown/detail/maxAgeDays").isNull() + " " + role.at("/finding/shown/detail/warnBeforeDays").isNull())
                .isEqualTo("PASSWORD_EXPIRY EXPIRED true true");
    }

    @Test
    @DisplayName("A role declared to be of a person who left: its kind and the person's number; without the person it closes, and the history says why")
    void aRoleOfAPersonWhoLeft() throws Exception {
        String pg = ProjectionLab.key("pg");
        x.lab.configure(pg, "pg-1", "postgresql", "sys-1", ProjectionLab.grant("cluster", List.of("pg.role"), List.of()));
        x.lab.now = Instant.now();
        x.lab.run(pg).observed("cluster", "pg.role", "16385", Map.of("name", "ann", "can_login", "true", "predefined", "false")).publish();
        x.lab.advance(Duration.ofMinutes(5));
        x.databaseServers = List.of(Map.of("source", pg, "personalRoles", List.of(Map.of("name", "ann", "person", "E2"))));
        new GovernanceHistory(x.lab.dataSource).record(() -> x.evaluated(x.declarations(), GovernanceEvaluatorIT.BOUNDS));
        JsonNode listed = only("?rule=G02&source=" + pg);
        assertThat(listed.get("kind").asString() + " " + listed.get("problem").asString() + " " + listed.get("severity").asString() + " "
                + listed.at("/object/nativeId").asString() + " " + listed.get("related").isNull())
                .isEqualTo("personal-role-without-person PERSON_TERMINATED HIGH 16385 true");
        String id = listed.get("id").asString();
        JsonNode body = get(FINDINGS + "/" + id);
        assertThat(body.at("/finding/shown/detail").toString()).isEqualTo("{\"kind\":\"personal-role-without-person\","
                + "\"problem\":\"PERSON_TERMINATED\",\"declaredPerson\":{\"source\":\"hr\",\"type\":\"hr.employee\",\"nativeId\":\"E2\"}}");
        assertThat(body.toString()).as("no name of the person").doesNotContain("Employee");
        long before = head();
        get(FINDINGS + "?rule=G02&source=" + pg);
        assertThat(events(before)).as("the audit has no person").doesNotContain("E2");

        // Nobody lost access: only the document changed. The history keeps who was named and the reason of the end.
        x.databaseServers = List.of(Map.of("source", pg, "personalRoles", List.of("ann")));
        new GovernanceHistory(x.lab.dataSource).record(() -> x.evaluated(x.declarations(), GovernanceEvaluatorIT.BOUNDS));
        JsonNode closed = get(FINDINGS + "/" + id);
        assertThat(closed.at("/finding/state").asString()).isEqualTo("CLOSED");
        assertThat(closed.at("/history/0/change").asString()).isEqualTo("CLOSED_COMPLIANT");
        assertThat(closed.at("/finding/latest/reasons").toString()).isEqualTo("[{\"code\":\"declared-personal\",\"detail\":\"\"}]");
        assertThat(closed.at("/finding/shown/detail/declaredPerson/nativeId").asString()).isEqualTo("E2");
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
        assertThat(get(EVALUATIONS + "/2?limit=200").get("events").valueStream().filter(e -> !e.get("exception").isNull())
                .map(e -> e.at("/exception/approvedBy").asString())).as("the event has it too").contains("security");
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
        x.lab.now = Instant.now();
        ProjectionLab.Run open = x.k8sRun().delivered();
        String run = open.id.toString();
        evaluate();
        open.complete();
        for (JsonNode under : List.of(get(LATEST), get(EVALUATIONS + "/3"))) {
            assertThat(under.at("/evaluation/runsInProgress")).as("said by the evaluation that met it").hasSize(1);
            assertThat(under.at("/evaluation/runsInProgress/0/source").asString()).isEqualTo("k8s");
            assertThat(under.at("/evaluation/runsInProgress/0/runId").asString()).isEqualTo(run);
        }
    }

    @Test
    @DisplayName("A member that nobody admitted: the finding, its list and the object that cannot be judged name the group")
    void privilegedGroup() throws Exception {
        String group = GovernanceEvaluatorIT.guid("admins");
        String member = GovernanceEvaluatorIT.guid("eve");
        x.lab.now = Instant.now();
        x.users.clear();
        x.computers.clear();
        ProjectionLab.Run run = x.adRun().connectorVersion("0.3.0");
        List.of("ad.user", "ad.computer", "ad.group", "ad.member-of", "ad.primary-group")
                .forEach(t -> run.consistency(GovernanceEvaluatorIT.OU, t, io.identivyr.observation.ConsistencyClass.BRACKETED));
        run.observed(GovernanceEvaluatorIT.OU, "ad.user", member, Map.of("sam_account_name", "eve", "account_disabled", "false",
                "has_service_principal_name", "false"));
        run.observed(GovernanceEvaluatorIT.OU, "ad.group", group, Map.of("sam_account_name", "Admins"));
        for (String of : List.of(member, GovernanceEvaluatorIT.guid("gone"))) {
            run.relationship(GovernanceEvaluatorIT.OU, "ad.member-of", "ad.user", of, "ad.group", group);
        }
        assertThat(run.publish()).isEqualTo("PUBLISHED");
        x.privileged.add(Map.of("source", "ad", "name", "admins", "members", List.of(Map.of("type", "ad.user", "name", "ann"))));
        evaluate();
        JsonNode listed = of("G04", member);
        assertThat(listed.at("/related/nativeId").asString()).isEqualTo(group);
        JsonNode finding = get(FINDINGS + "/" + listed.get("id").asString()).get("finding");
        assertThat(finding.at("/shown/detail/kind").asString()).isEqualTo("member-not-admitted");
        assertThat(finding.at("/shown/detail/group/nativeId").asString()).isEqualTo(group);
        for (JsonNode evaluation : List.of(get(LATEST), get(EVALUATIONS + "/1"))) {
            assertThat(evaluation.get("notEvaluable").valueStream().filter(n -> n.get("rule").asString().equals("G04"))
                    .map(n -> n.at("/related/nativeId").asString())).contains(group);
        }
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
