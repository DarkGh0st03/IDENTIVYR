package io.identivyr.app.core.projection;

import static io.identivyr.app.core.projection.ProjectionLab.grant;
import static org.assertj.core.api.Assertions.assertThat;

import io.identivyr.app.core.persistence.PlatformTestDatabase;
import io.identivyr.app.core.security.LocalIssuer;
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
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

/**
 * The read-only admin API of the projection through the full HTTP stack (M1.4b, ADR-042 §13): the
 * platform-admin role, an audit record per read (fail closed), signed page cursors that never mix two
 * projections, and no write of any kind.
 */
@ShowsApi(also = {"GET /api/v1/admin/projection/sources/{source}/objects 409", "GET /api/v1/admin/projection/sources/{source}/relationships 409"})
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
class ProjectionApiIT {

    static final String BASE = "/api/v1/admin/projection/sources";
    static final LocalIssuer ISSUER = new LocalIssuer();
    static final PlatformTestDatabase DB = PlatformTestDatabase.shared();
    static final JsonMapper JSON = JsonMapper.builder().build();
    static final String SOURCE = ProjectionLab.key("api-hr");
    static final String EMP = "hr.employee";
    static ProjectionLab lab;

    private final HttpClient http = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(5)).build();

    @Value("${local.server.port}")
    private int port;

    @DynamicPropertySource
    static void configure(DynamicPropertyRegistry registry) {
        DB.register(registry);
        registry.add("identivyr.security.admin-oidc.issuer-uri", ISSUER::issuer);
        registry.add("identivyr.security.admin-oidc.jwk-set-uri", ISSUER::jwkSetUri);
        String i = "identivyr.observation-ingest.clients[0].";
        registry.add(i + "identity", () -> ProjectionLab.PEER);
        registry.add(i + "connector-instances[0].id", () -> "hr-1");
        registry.add(i + "connector-instances[0].source", () -> SOURCE);
        registry.add(i + "connector-instances[0].connector-type", () -> "hr-csv");
        registry.add(i + "connector-instances[0].modes[0]", () -> "FULL");
        registry.add(i + "connector-instances[0].capabilities[0]", () -> "FULL_DISCOVERY");
        registry.add(i + "connector-instances[0].grants[0].partitions[0]", () -> "source");
        registry.add(i + "connector-instances[0].grants[0].object-types[0]", () -> EMP);
    }

    @BeforeAll
    static void history() {
        lab = new ProjectionLab(DB).configure(SOURCE, "hr-1", "hr-csv", null, grant("source", List.of(EMP), List.of()));
        lab.now = Instant.now().minusSeconds(60);
        ProjectionLab.Run run = lab.run(SOURCE);
        for (int n = 1; n <= 5; n++) {
            run.object("source", EMP, "e" + n);
        }
        assertThat(run.publish()).isEqualTo("PUBLISHED");
    }

    @AfterAll
    static void stopIssuer() {
        ISSUER.close();
    }

    @Test
    @DisplayName("Only platform administrators read the projection; every other method is refused")
    void accessControl() throws Exception {
        String viewer = ISSUER.token(c -> c.claim("resource_access",
                Map.of("identivyr-core-api", Map.of("roles", List.of("viewer")))));
        for (String path : List.of(BASE, BASE + "/" + SOURCE, BASE + "/" + SOURCE + "/objects",
                BASE + "/" + SOURCE + "/relationships")) {
            assertThat(send("GET", path, null).statusCode()).as(path).isEqualTo(401);
            assertThat(send("GET", path, viewer).statusCode()).as(path).isEqualTo(403);
            for (String method : List.of("POST", "PUT", "DELETE", "PATCH")) {
                assertThat(send(method, path, ISSUER.adminToken()).statusCode()).as(method + " " + path).isIn(403, 405);
            }
        }
    }

    @Test
    @DisplayName("Each read is recorded before it is answered; the record holds no observed content")
    void readsAreAudited() throws Exception {
        long before = headSequence();
        var response = send("GET", BASE, ISSUER.adminToken());
        assertThat(response.statusCode()).isEqualTo(200);
        JsonNode body = JSON.readTree(response.body());
        JsonNode source = find(body.get("sources"), SOURCE);
        assertThat(source.get("health").asString()).isEqualTo("SUCCEEDING");
        assertThat(source.get("configured").asBoolean()).isTrue();

        String events = DB.superuser("SELECT string_agg(event_type || ' ' || outcome || ' ' || payload::text, E'\\n' "
                + "ORDER BY sequence) FROM identivyr.ledger_event WHERE sequence > " + before);
        assertThat(events).contains("admin.projection.read SUCCESS").contains("\"view\":\"sources\"");
        assertThat(events).doesNotContain("e1", "e2", "hr.employee");
    }

    @Test
    @DisplayName("A source and its coverage; unknown and malformed sources are refused")
    void sourceAndCoverage() throws Exception {
        var response = send("GET", BASE + "/" + SOURCE, ISSUER.adminToken());
        assertThat(response.statusCode()).isEqualTo(200);
        JsonNode body = JSON.readTree(response.body());
        assertThat(body.get("source").get("source").asString()).isEqualTo(SOURCE);
        assertThat(body.get("coverage").get(0).get("latestResult").asString()).isEqualTo("COMPLETE_ELIGIBLE");
        assertThat(send("GET", BASE + "/no-such-source-x", ISSUER.adminToken()).statusCode()).isEqualTo(404);
        assertThat(send("GET", BASE + "/Not_A_Key", ISSUER.adminToken()).statusCode()).isEqualTo(400);
        assertThat(send("GET", BASE + "/" + SOURCE + "/objects?limit=0", ISSUER.adminToken()).statusCode()).isEqualTo(400);
        assertThat(send("GET", BASE + "/" + SOURCE + "/objects?limit=100000", ISSUER.adminToken()).statusCode()).isEqualTo(400);
    }

    @Test
    @DisplayName("Pages follow a signed cursor, at one evaluation time; a tampered cursor is refused")
    void paging() throws Exception {
        String token = ISSUER.adminToken();
        List<String> ids = new ArrayList<>();
        String cursor = null;
        String evaluatedAt = null;
        int pages = 0;
        do {
            String path = BASE + "/" + SOURCE + "/objects?limit=2" + (cursor == null ? "" : "&cursor=" + enc(cursor));
            var response = send("GET", path, token);
            assertThat(response.statusCode()).as(path).isEqualTo(200);
            JsonNode body = JSON.readTree(response.body());
            String at = body.get("context").get("evaluatedAt").asString();
            if (evaluatedAt == null) {
                evaluatedAt = at;
            }
            assertThat(at).as("every page is evaluated at the first page's time").isEqualTo(evaluatedAt);
            body.get("objects").forEach(o -> {
                ids.add(o.get("nativeId").asString());
                assertThat(o.get("applicability").asString()).isEqualTo("CONTEMPORARY");
            });
            cursor = body.get("next").isNull() ? null : body.get("next").asString();
            pages++;
        } while (cursor != null && pages < 10);
        assertThat(ids).containsExactly("e1", "e2", "e3", "e4", "e5");

        var first = JSON.readTree(send("GET", BASE + "/" + SOURCE + "/objects?limit=2", token).body());
        String next = first.get("next").asString();
        String tampered = next.substring(0, next.indexOf('.') - 2) + "xx" + next.substring(next.indexOf('.'));
        assertThat(send("GET", BASE + "/" + SOURCE + "/objects?cursor=" + enc(tampered), token).statusCode()).isEqualTo(400);
        assertThat(send("GET", BASE + "/" + SOURCE + "/relationships?cursor=" + enc(next), token).statusCode()).isEqualTo(400);
        assertThat(send("GET", BASE + "/" + SOURCE + "/objects?cursor=not-a-cursor", token).statusCode()).isEqualTo(400);
    }

    @Test
    @DisplayName("A cursor is refused with 409 once a run of the source has closed since the first page")
    void changedProjection() throws Exception {
        String token = ISSUER.adminToken();
        String s = ProjectionLab.key("api-other");
        // A second, unconfigured source with history: closing one of its runs changes only its own epoch.
        ProjectionLab other = new ProjectionLab(DB).configure(s, "hr-9", "hr-csv", null, grant("source", List.of(EMP), List.of("hr.reports-to")));
        other.now = Instant.now().minusSeconds(30);
        ProjectionLab.Run r1 = other.run(s).object("source", EMP, "a1").object("source", EMP, "a2").object("source", EMP, "a3")
                .relationship("source", "hr.reports-to", EMP, "a2", EMP, "a1").relationship("source", "hr.reports-to", EMP, "a3", EMP, "a1");
        r1.publish();
        var first = JSON.readTree(send("GET", BASE + "/" + s + "/objects?limit=1", token).body());
        String next = first.get("next").asString();
        String relationships = BASE + "/" + s + "/relationships?limit=1";
        String nextRelationship = JSON.readTree(send("GET", relationships, token).body()).get("next").asString();
        other.now = Instant.now().minusSeconds(10);
        other.run(s).object("source", EMP, "a1").publish();
        assertThat(send("GET", BASE + "/" + s + "/objects?limit=1&cursor=" + enc(next), token).statusCode()).isEqualTo(409);
        assertThat(send("GET", relationships + "&cursor=" + enc(nextRelationship), token).statusCode()).isEqualTo(409);
        assertThat(send("GET", BASE + "/" + SOURCE + "/objects?limit=1", token).statusCode()).isEqualTo(200);
    }

    @Test
    @DisplayName("Reading the projection writes nothing outside the evidence ledger")
    void readsChangeNothing() throws Exception {
        String before = observationState();
        String token = ISSUER.adminToken();
        send("GET", BASE, token);
        send("GET", BASE + "/" + SOURCE, token);
        send("GET", BASE + "/" + SOURCE + "/objects", token);
        send("GET", BASE + "/" + SOURCE + "/relationships", token);
        assertThat(observationState()).isEqualTo(before);
    }

    /** A digest of every observation and inventory table, rows and contents. */
    static String observationState() {
        StringBuilder all = new StringBuilder();
        for (String table : List.of("observation_run", "observation_batch", "object_observation", "relationship_observation",
                "observation_coverage", "observation_problem", "source_object", "source_object_version",
                "source_relationship")) {
            all.append(DB.superuser("SELECT count(*) || ':' || coalesce(md5(string_agg(t::text, '|' ORDER BY t::text)), '-') "
                    + "FROM identivyr." + table + " t")).append(';');
        }
        return all.toString();
    }

    private static JsonNode find(JsonNode sources, String key) {
        for (JsonNode s : sources) {
            if (s.get("source").asString().equals(key)) {
                return s;
            }
        }
        throw new AssertionError("source " + key + " not listed");
    }

    private static String enc(String s) {
        return URLEncoder.encode(s, StandardCharsets.UTF_8);
    }

    private static long headSequence() {
        return Long.parseLong(DB.superuser("SELECT last_sequence FROM identivyr.ledger_head"));
    }

    private HttpResponse<String> send(String method, String path, String token) throws Exception {
        var builder = HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + port + path)).timeout(Duration.ofSeconds(30))
                .method(method, HttpRequest.BodyPublishers.noBody());
        if (token != null) {
            builder.header("Authorization", "Bearer " + token);
        }
        return http.send(builder.build(), HttpResponse.BodyHandlers.ofString());
    }
}
