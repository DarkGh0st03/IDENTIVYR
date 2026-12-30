package io.identivyr.app.core.projection;

import static io.identivyr.app.core.projection.ProjectionLab.grant;
import static org.assertj.core.api.Assertions.assertThat;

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
import java.util.function.Supplier;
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
 * Concentrated claimant sets through the identity API (M1.4c corrective review, §3; matrix C-63): an admitted
 * large ambiguity is represented once, in a shared claimant group, in the inventory and the detail views; a
 * view beyond the listing limit and an evaluation beyond {@code max-nested-entries} are refused as a whole
 * ({@code 422}) and audited with the bound; no definitive association appears.
 */
@ShowsApi(also = {"GET /api/v1/admin/identity/* 422"})
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
class IdentityApiBoundsIT {

    static final String BASE = "/api/v1/admin/identity";
    static final LocalIssuer ISSUER = new LocalIssuer();
    static final PlatformTestDatabase DB = PlatformTestDatabase.shared();
    static final JsonMapper JSON = JsonMapper.builder().build();
    static final String HR = ProjectionLab.key("bounds-hr");
    static final String AD = ProjectionLab.key("bounds-ad");
    static final String OU = "subtree:ou=a,dc=lab";
    static final int MAX_NESTED = 50;
    static final int LISTING_LIMIT = 300;
    static ProjectionLab lab;

    private final HttpClient http = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(5)).build();

    @Value("${local.server.port}")
    private int port;

    /** The API configuration of an identity IT: one HR source, one AD source, one trusted rule, and extras. */
    static void register(DynamicPropertyRegistry registry, PlatformTestDatabase db, LocalIssuer issuer, String hrKey,
            String adKey, String ou, String... extra) {
        db.register(registry);
        registry.add("identivyr.security.admin-oidc.issuer-uri", issuer::issuer);
        registry.add("identivyr.security.admin-oidc.jwk-set-uri", issuer::jwkSetUri);
        String i = "identivyr.observation-ingest.clients[0].";
        registry.add(i + "identity", () -> ProjectionLab.PEER);
        String hr = i + "connector-instances[0].";
        registry.add(hr + "id", () -> "hr-1");
        registry.add(hr + "source", () -> hrKey);
        registry.add(hr + "connector-type", () -> "hr-csv");
        registry.add(hr + "modes[0]", () -> "FULL");
        registry.add(hr + "capabilities[0]", () -> "FULL_DISCOVERY");
        registry.add(hr + "grants[0].partitions[0]", () -> "source");
        registry.add(hr + "grants[0].object-types[0]", () -> "hr.employee");
        String ad = i + "connector-instances[1].";
        registry.add(ad + "id", () -> "ad-1");
        registry.add(ad + "source", () -> adKey);
        registry.add(ad + "connector-type", () -> "active-directory");
        registry.add(ad + "modes[0]", () -> "FULL");
        registry.add(ad + "capabilities[0]", () -> "FULL_DISCOVERY");
        registry.add(ad + "source-identity", () -> "dom-1");
        registry.add(ad + "grants[0].partitions[0]", () -> ou);
        registry.add(ad + "grants[0].object-types[0]", () -> "ad.user");
        String id = "identivyr.identity.";
        registry.add(id + "authoritative-source", () -> hrKey);
        registry.add(id + "laboratory", () -> "true");
        registry.add(id + "rules[0].id", () -> "ad-employee-identifier");
        registry.add(id + "rules[0].enabled", () -> "true");
        registry.add(id + "rules[0].trusted", () -> "true");
        registry.add(id + "rules[0].source", () -> adKey);
        registry.add(id + "rules[0].principal-type", () -> "ad.user");
        registry.add(id + "rules[0].attributes[0]", () -> "employee_id");
        registry.add(id + "rules[0].authoritative-source", () -> hrKey);
        registry.add(id + "rules[0].approval", () -> "TC authorization M1.4c (IT)");
        registry.add(id + "rules[0].approval-scope", () -> "synthetic-laboratory");
        for (int k = 0; k + 1 < extra.length; k += 2) {
            String value = extra[k + 1];
            Supplier<Object> v = () -> value;
            registry.add(id + extra[k], v);
        }
    }

    @DynamicPropertySource
    static void configure(DynamicPropertyRegistry registry) {
        register(registry, DB, ISSUER, HR, AD, OU, "bounds.max-nested-entries", String.valueOf(MAX_NESTED),
                "api.max-listing-entries", String.valueOf(LISTING_LIMIT));
    }

    @BeforeAll
    static void history() {
        lab = new ProjectionLab(DB)
                .configure(HR, "hr-1", "hr-csv", null, grant("source", List.of("hr.employee"), List.of()))
                .configure(AD, "ad-1", "active-directory", "dom-1", grant(OU, List.of("ad.user"), List.of()));
        lab.now = Instant.now().minusSeconds(300);
        assertThat(lab.run(HR).object("source", "hr.employee", "e8001").object("source", "hr.employee", "e8002").publish())
                .isEqualTo("PUBLISHED");
    }

    @AfterAll
    static void stopIssuer() {
        ISSUER.close();
    }

    /** Publishes a complete AD run: {@code n} users claiming e8001, and one user claiming e8002. */
    static void claimants(int n) {
        lab.now = lab.now.plusSeconds(30);
        ProjectionLab.Run run = lab.run(AD).object(OU, "ad.user", "u-solo", "employee_id", "e8002");
        for (int i = 0; i < n; i++) {
            run.object(OU, "ad.user", String.format("u%03d", i), "employee_id", "e8001");
        }
        assertThat(run.publish()).isEqualTo("PUBLISHED");
    }

    @Test
    @DisplayName("C-63: a concentrated claimant set is one shared group; oversized views and nested evidence are refused")
    void concentratedClaimants() throws Exception {
        String token = ISSUER.adminToken();
        String shared = IdentityId.of(HR, "hr.employee", "e8001");
        String key = AD + "/" + shared;

        // 40 claimants, within every bound: represented completely, once.
        claimants(40);
        var inventory = send(BASE + "/inventory", token);
        assertThat(inventory.statusCode()).isEqualTo(200);
        JsonNode inv = JSON.readTree(inventory.body());
        assertThat(inv.get("claimantGroups")).hasSize(1);
        assertThat(inv.get("claimantGroups").get(0).get("key").asString()).isEqualTo(key);
        assertThat(inv.get("claimantGroups").get(0).get("claimants")).hasSize(40);
        assertThat(inv.get("summary").get("definitiveCurrentAssociations").asInt()).isEqualTo(1);
        int ambiguous = 0;
        for (JsonNode p : inv.get("principals")) {
            JsonNode a = p.get("association");
            if (!p.get("ref").get("nativeId").asString().equals("u-solo")) {
                assertThat(a.get("outcome").asString()).isEqualTo("AMBIGUOUS");
                assertThat(a.get("definitiveCurrent").asBoolean()).isFalse();
                assertThat(a.get("claimantGroups")).hasSize(1);
                assertThat(a.has("otherClaimants")).isFalse();
                ambiguous++;
            }
        }
        assertThat(ambiguous).isEqualTo(40);
        var identity = send(BASE + "/identity?id=" + enc(shared), token);
        assertThat(identity.statusCode()).isEqualTo(200);
        JsonNode id = JSON.readTree(identity.body());
        assertThat(id.get("identity").get("associations")).hasSize(40);
        assertThat(id.get("principals")).hasSize(40);
        assertThat(id.get("claimantGroups")).hasSize(1);
        var principal = send(BASE + "/principal?source=" + AD + "&type=ad.user&nativeId=u007", token);
        assertThat(principal.statusCode()).isEqualTo(200);
        assertThat(JSON.readTree(principal.body()).get("claimantGroups").get(0).get("claimants")).hasSize(40);

        // 48 claimants: the evaluation is admitted, but the identity view and the inventory exceed the listing limit.
        claimants(48);
        long before = headSequence();
        assertThat(send(BASE + "/identity?id=" + enc(shared), token).statusCode()).isEqualTo(422);
        assertThat(send(BASE + "/inventory", token).statusCode()).isEqualTo(422);
        assertThat(send(BASE + "/principal?source=" + AD + "&type=ad.user&nativeId=u007", token).statusCode()).isEqualTo(200);
        assertThat(events(before)).contains("\"view\":\"identity\"").contains("\"view\":\"inventory\"")
                .contains("bound:max-listing-entries").contains("admin.identity.read FAILURE");

        // 51 claimants of one value: beyond max-nested-entries, every view is refused as a whole.
        claimants(MAX_NESTED + 1);
        before = headSequence();
        assertThat(send(BASE + "/summary", token).statusCode()).isEqualTo(422);
        assertThat(send(BASE + "/inventory", token).statusCode()).isEqualTo(422);
        assertThat(send(BASE + "/principal?source=" + AD + "&type=ad.user&nativeId=u-solo", token).statusCode())
                .isEqualTo(422);
        assertThat(events(before)).contains("\"refusal\":\"bound:max-nested-entries\"").doesNotContain("SUCCESS")
                .doesNotContain("u-solo", "e8001", "e8002");
    }

    static String events(long before) {
        return DB.superuser("SELECT string_agg(event_type || ' ' || outcome || ' ' || payload::text, E'\\n' "
                + "ORDER BY sequence) FROM identivyr.ledger_event WHERE sequence > " + before);
    }

    static String enc(String s) {
        return URLEncoder.encode(s, StandardCharsets.UTF_8);
    }

    static long headSequence() {
        return Long.parseLong(DB.superuser("SELECT last_sequence FROM identivyr.ledger_head"));
    }

    private HttpResponse<String> send(String path, String token) throws Exception {
        var builder = HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + port + path)).timeout(Duration.ofSeconds(30))
                .GET().header("Authorization", "Bearer " + token);
        return http.send(builder.build(), HttpResponse.BodyHandlers.ofString());
    }
}
