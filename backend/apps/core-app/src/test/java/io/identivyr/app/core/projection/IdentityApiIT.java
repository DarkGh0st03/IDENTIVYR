package io.identivyr.app.core.projection;

import static io.identivyr.app.core.projection.ProjectionLab.grant;
import static org.assertj.core.api.Assertions.assertThat;

import io.identivyr.app.core.identity.IdentityService;
import io.identivyr.app.core.persistence.PlatformTestDatabase;
import io.identivyr.app.core.security.LocalIssuer;
import io.identivyr.identity.IdentityId;
import io.identivyr.testsupport.api.ShowsApi;
import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

/**
 * The read-only identity API through the full HTTP stack (M1.4c, ADR-043 §10; matrix C-55B): the
 * platform-admin role, an audit record per read (fail closed) holding no observed content, the listing
 * limit ({@code 422}) and the evaluation capacity ({@code 429}), and no write of any kind outside the ledger.
 */
@ShowsApi(except = "GET /api/v1/admin/identity/history *", // IdentityHistoryIT
        also = {"GET /api/v1/admin/identity/* 404", "GET /api/v1/admin/identity/* 429",
        "GET /api/v1/admin/identity/principal 406", "GET /api/v1/admin/identity/identity 406",
        "Identity/properties/employment/properties/* as absent"})
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
class IdentityApiIT {

    static final String BASE = "/api/v1/admin/identity";
    static final LocalIssuer ISSUER = new LocalIssuer();
    static final PlatformTestDatabase DB = PlatformTestDatabase.shared();
    static final JsonMapper JSON = JsonMapper.builder().build();
    static final String HR = ProjectionLab.key("api-hr");
    static final String AD = ProjectionLab.key("api-ad");
    static final String OU = "subtree:ou=a,dc=lab";
    static final int LISTING_LIMIT = 12;
    static ProjectionLab lab;

    private final HttpClient http = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(5)).build();

    @Value("${local.server.port}")
    private int port;

    @Autowired
    private IdentityService service;

    @DynamicPropertySource
    static void configure(DynamicPropertyRegistry registry) {
        DB.register(registry);
        registry.add("identivyr.security.admin-oidc.issuer-uri", ISSUER::issuer);
        registry.add("identivyr.security.admin-oidc.jwk-set-uri", ISSUER::jwkSetUri);
        String i = "identivyr.observation-ingest.clients[0].";
        registry.add(i + "identity", () -> ProjectionLab.PEER);
        String hr = i + "connector-instances[0].";
        registry.add(hr + "id", () -> "hr-1");
        registry.add(hr + "source", () -> HR);
        registry.add(hr + "connector-type", () -> "hr-csv");
        registry.add(hr + "modes[0]", () -> "FULL");
        registry.add(hr + "capabilities[0]", () -> "FULL_DISCOVERY");
        registry.add(hr + "grants[0].partitions[0]", () -> "source");
        registry.add(hr + "grants[0].object-types[0]", () -> "hr.employee");
        String ad = i + "connector-instances[1].";
        registry.add(ad + "id", () -> "ad-1");
        registry.add(ad + "source", () -> AD);
        registry.add(ad + "connector-type", () -> "active-directory");
        registry.add(ad + "modes[0]", () -> "FULL");
        registry.add(ad + "capabilities[0]", () -> "FULL_DISCOVERY");
        registry.add(ad + "source-identity", () -> "dom-1");
        registry.add(ad + "grants[0].partitions[0]", () -> OU);
        registry.add(ad + "grants[0].object-types[0]", () -> "ad.user");
        String id = "identivyr.identity.";
        registry.add(id + "authoritative-source", () -> HR);
        registry.add(id + "laboratory", () -> "true");
        registry.add(id + "rules[0].id", () -> "ad-employee-identifier");
        registry.add(id + "rules[0].enabled", () -> "true");
        registry.add(id + "rules[0].trusted", () -> "true");
        registry.add(id + "rules[0].source", () -> AD);
        registry.add(id + "rules[0].principal-type", () -> "ad.user");
        registry.add(id + "rules[0].attributes[0]", () -> "employee_id");
        registry.add(id + "rules[0].authoritative-source", () -> HR);
        registry.add(id + "rules[0].approval", () -> "TC authorization M1.4c (IT)");
        registry.add(id + "rules[0].approval-scope", () -> "synthetic-laboratory");
        registry.add(id + "api.max-concurrent-evaluations", () -> "1");
        registry.add(id + "api.max-listing-entries", () -> String.valueOf(LISTING_LIMIT));
    }

    @BeforeAll
    static void history() {
        lab = new ProjectionLab(DB)
                .configure(HR, "hr-1", "hr-csv", null, grant("source", List.of("hr.employee"), List.of()))
                .configure(AD, "ad-1", "active-directory", "dom-1", grant(OU, List.of("ad.user"), List.of()));
        lab.now = Instant.now().minusSeconds(120);
        assertThat(lab.run(HR).object("source", "hr.employee", "e7001").object("source", "hr.employee", "e7002").publish())
                .isEqualTo("PUBLISHED");
        assertThat(lab.run(AD).object(OU, "ad.user", "u-alice", "employee_id", "e7001")
                .object(OU, "ad.user", "u-bob", "employee_id", "e7002").publish()).isEqualTo("PUBLISHED");
    }

    @AfterAll
    static void stopIssuer() {
        ISSUER.close();
    }

    static String identity(String employee) {
        return IdentityId.of(HR, "hr.employee", employee);
    }

    @Test
    @DisplayName("Only platform administrators read identities; every other method is refused")
    void accessControl() throws Exception {
        String viewer = ISSUER.token(c -> c.claim("resource_access",
                Map.of("identivyr-core-api", Map.of("roles", List.of("viewer")))));
        for (String path : List.of(BASE + "/summary", BASE + "/inventory", BASE + "/principal", BASE + "/identity")) {
            assertThat(send("GET", path, null).statusCode()).as(path).isEqualTo(401);
            assertThat(send("GET", path, viewer).statusCode()).as(path).isEqualTo(403);
            for (String method : List.of("POST", "PUT", "DELETE", "PATCH")) {
                assertThat(send(method, path, ISSUER.adminToken()).statusCode()).as(method + " " + path).isIn(403, 405);
            }
        }
    }

    @Test
    @DisplayName("Summary, principal and identity views; each read is audited without observed content")
    void readsAreAuditedWithoutObservedContent() throws Exception {
        String token = ISSUER.adminToken();
        long before = headSequence();
        var summary = send("GET", BASE + "/summary", token);
        assertThat(summary.statusCode()).isEqualTo(200);
        JsonNode s = JSON.readTree(summary.body());
        assertThat(s.get("context").get("evaluatorVersion").asString()).isEqualTo("identity-correlation/3");
        assertThat(s.get("summary").get("definitiveCurrentAssociations").asInt()).isEqualTo(2);
        assertThat(s.get("authoritativeSource").get("source").asString()).isEqualTo(HR);

        var principal = send("GET", BASE + "/principal?source=" + AD + "&type=ad.user&nativeId=u-alice", token);
        assertThat(principal.statusCode()).isEqualTo(200);
        JsonNode p = JSON.readTree(principal.body()).get("principal");
        assertThat(p.get("association").get("outcome").asString()).isEqualTo("CONFIRMED");
        assertThat(p.get("association").get("identityId").asString()).isEqualTo(identity("e7001"));
        assertThat(p.get("ownership").get("state").asString()).isEqualTo("UNDETERMINED");

        var id = send("GET", BASE + "/identity?id=" + enc(identity("e7002")), token);
        assertThat(id.statusCode()).isEqualTo(200);
        assertThat(JSON.readTree(id.body()).get("principals").get(0).get("ref").get("nativeId").asString()).isEqualTo("u-bob");
        onlyJson(BASE + "/principal?source=" + AD + "&type=ad.user&nativeId=u-alice");
        onlyJson(BASE + "/identity?id=" + enc(identity("e7002")));

        String events = DB.superuser("SELECT string_agg(event_type || ' ' || outcome || ' ' || payload::text, E'\\n' "
                + "ORDER BY sequence) FROM identivyr.ledger_event WHERE sequence > " + before);
        assertThat(events).contains("admin.identity.read SUCCESS").contains("\"view\":\"summary\"")
                .contains("\"view\":\"principal\"").contains("\"view\":\"identity\"").contains("contentDigest");
        assertThat(Chance.without(events)).doesNotContain("e7001", "e7002", "u-alice", "u-bob");
    }

    @Test
    @DisplayName("Unknown and malformed subjects are refused")
    void unknownAndMalformed() throws Exception {
        String token = ISSUER.adminToken();
        assertThat(send("GET", BASE + "/principal?source=" + AD + "&type=ad.user&nativeId=nobody", token).statusCode())
                .isEqualTo(404);
        assertThat(send("GET", BASE + "/identity?id=" + enc(identity("e9999")), token).statusCode()).isEqualTo(404);
        assertThat(send("GET", BASE + "/principal?source=Bad_Source&type=ad.user&nativeId=x", token).statusCode())
                .isEqualTo(400);
        assertThat(send("GET", BASE + "/principal?source=" + AD, token).statusCode()).isEqualTo(400);
        assertThat(send("GET", BASE + "/identity?id=not-an-identity", token).statusCode()).isEqualTo(400);
        assertThat(send("GET", BASE + "/identity", token).statusCode()).isEqualTo(400);
    }

    @Test
    @DisplayName("C-55B: excess evaluations are refused with 429; an inventory beyond the listing limit with 422")
    void capacityAndListingLimit() throws Exception {
        String token = ISSUER.adminToken();
        // The only unit of capacity is held: a concurrent request is refused at once, not queued.
        for (String path : List.of("/summary", "/inventory", "/principal?source=" + AD + "&type=ad.user&nativeId=u-alice",
                "/identity?id=" + enc(IdentityId.of(HR, "hr.employee", "e7001")))) {
            int during = service.withCapacity(() -> {
                try {
                    return send("GET", BASE + path, token).statusCode();
                } catch (Exception e) {
                    throw new IllegalStateException(e);
                }
            });
            assertThat(during).as(path).isEqualTo(429);
        }
        assertThat(send("GET", BASE + "/summary", token).statusCode()).isEqualTo(200);

        // Every entry of the shared database's configured sources counts; this run keeps the listing within limit.
        var inventory = send("GET", BASE + "/inventory", token);
        assertThat(inventory.statusCode()).isEqualTo(200);
        JsonNode inv = JSON.readTree(inventory.body());
        assertThat(inv.get("principals")).hasSize(2);
        assertThat(inv.get("identities")).hasSize(2);

        long before = headSequence();
        lab.now = Instant.now().minusSeconds(30);
        assertThat(lab.run(AD).object(OU, "ad.user", "u-alice", "employee_id", "e7001")
                .object(OU, "ad.user", "u-bob", "employee_id", "e7002")
                .object(OU, "ad.user", "u-carol").object(OU, "ad.user", "u-dave").object(OU, "ad.user", "u-erin")
                .publish()).isEqualTo("PUBLISHED");
        assertThat(send("GET", BASE + "/inventory", token).statusCode()).isEqualTo(422);
        assertThat(send("GET", BASE + "/summary", token).statusCode()).isEqualTo(200);
        String events = DB.superuser("SELECT string_agg(event_type || ' ' || outcome || ' ' || payload::text, E'\\n' "
                + "ORDER BY sequence) FROM identivyr.ledger_event WHERE sequence > " + before);
        assertThat(events).contains("bound:max-listing-entries");
    }

    @Test
    @DisplayName("Reading identities writes nothing outside the evidence ledger")
    void readsChangeNothing() throws Exception {
        String before = ProjectionApiIT.observationState();
        String token = ISSUER.adminToken();
        send("GET", BASE + "/summary", token);
        send("GET", BASE + "/inventory", token);
        send("GET", BASE + "/principal?source=" + AD + "&type=ad.user&nativeId=u-alice", token);
        send("GET", BASE + "/identity?id=" + enc(identity("e7001")), token);
        assertThat(ProjectionApiIT.observationState()).isEqualTo(before);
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

    /** Who accepts no JSON gets no answer, and no refusal either. */
    private void onlyJson(String path) throws Exception {
        HttpResponse<String> r = http.send(HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + port + path)).timeout(Duration.ofSeconds(30))
                .header("Authorization", "Bearer " + ISSUER.adminToken()).header("Accept", "application/xml").build(),
                HttpResponse.BodyHandlers.ofString());
        assertThat(r.statusCode()).as(path).isEqualTo(406);
        assertThat(r.body()).as(path).isEmpty();
    }
}
