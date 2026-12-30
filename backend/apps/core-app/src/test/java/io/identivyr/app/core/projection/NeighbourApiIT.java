package io.identivyr.app.core.projection;

import static io.identivyr.app.core.projection.ProjectionLab.grant;
import static org.assertj.core.api.Assertions.assertThat;

import io.identivyr.app.core.api.NeighbourController;
import io.identivyr.app.core.audit.ViewedObjects;
import io.identivyr.app.core.persistence.PlatformTestDatabase;
import io.identivyr.app.core.security.LocalIssuer;
import io.identivyr.evidence.Target;
import io.identivyr.identity.IdentityId;
import io.identivyr.observation.ConsistencyClass;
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
import java.util.TreeSet;
import java.util.function.Consumer;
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

/** The neighbours of an object through the full HTTP stack (UIR-005): what is answered, refused and recorded. */
@ShowsApi(value = {"GET /api/v1/admin/projection/sources/{source}/neighbours"},
        // History of before V3 and items never dated: the lists of the projection show them, in the same schemas.
        except = {"CoveringEvidence/properties/*", "Freshness/properties/* as null", "ItemEvidence/properties/*", "ProjectedRelationship/properties/partition as null"},
        also = {"GET /api/v1/admin/projection/sources/{source}/neighbours 404", "GET /api/v1/admin/projection/sources/{source}/neighbours 409",
                "GET /api/v1/admin/projection/sources/{source}/neighbours 406"})
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
class NeighbourApiIT {

    static final LocalIssuer ISSUER = new LocalIssuer();
    static final PlatformTestDatabase DB = PlatformTestDatabase.shared();
    static final JsonMapper JSON = JsonMapper.builder().build();
    static final String AD = ProjectionLab.key("graph-ad");
    static final String HR = ProjectionLab.key("graph-hr");
    static final String GROUP = "ad.group";
    static final String USER = "ad.user";
    static final String MEMBER = "ad.member-of";
    static final String PRIMARY = "ad.primary-group";
    static final String EMP = "hr.employee";
    /** In every fact of every object: it must never come out. */
    static final String OLD_HR = ProjectionLab.key("graph-hr-old");
    static final String PERSON = "Rosalind Quillfeather";
    static final int PAGE_MAX = 60;

    private final HttpClient http = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(5)).build();

    @Value("${local.server.port}")
    private int port;

    @DynamicPropertySource
    static void configure(DynamicPropertyRegistry registry) {
        DB.register(registry);
        registry.add("identivyr.security.admin-oidc.issuer-uri", ISSUER::issuer);
        registry.add("identivyr.security.admin-oidc.jwk-set-uri", ISSUER::jwkSetUri);
        registry.add("identivyr.projection.max-page-size", () -> PAGE_MAX);
        registry.add("identivyr.identity.authoritative-source", () -> HR);
        registry.add("identivyr.observation-ingest.clients[0].identity", () -> ProjectionLab.PEER);
        instance(registry, 0, "ad-1", AD, "active-directory", "subtree:dc=lab", List.of(GROUP, USER), List.of(MEMBER, PRIMARY));
        instance(registry, 1, "hr-1", HR, "hr-csv", "source", List.of(EMP, "hr.org-unit"), List.of("hr.reports-to", "hr.part-of")); // the second never read
        instance(registry, 2, "hr-2", OLD_HR, "hr-csv", "source", List.of(EMP), List.of("hr.reports-to")); // not the authoritative one
        registry.add("identivyr.observation-ingest.clients[0].connector-instances[0].source-identity", () -> "domain-" + AD);
    }

    private static void instance(DynamicPropertyRegistry registry, int n, String id, String source, String type, String partition,
            List<String> objects, List<String> relationships) {
        String i = "identivyr.observation-ingest.clients[0].connector-instances[" + n + "].";
        Map.of("id", id, "source", source, "connector-type", type, "modes[0]", "FULL", "capabilities[0]", "FULL_DISCOVERY",
                "grants[0].partitions[0]", partition).forEach((k, v) -> registry.add(i + k, () -> v));
        for (int t = 0; t < objects.size(); t++) {
            String v = objects.get(t);
            registry.add(i + "grants[0].object-types[" + t + "]", () -> v);
        }
        for (int t = 0; t < relationships.size(); t++) {
            String v = relationships.get(t);
            registry.add(i + "grants[0].relationship-types[" + t + "]", () -> v);
        }
    }

    @BeforeAll
    static void history() {
        ProjectionLab lab = new ProjectionLab(DB)
                .configure(AD, "ad-1", "active-directory", "domain-" + AD, grant("subtree:dc=lab", List.of(GROUP, USER), List.of(MEMBER, PRIMARY)))
                .configure(HR, "hr-1", "hr-csv", null, grant("source", List.of(EMP, "hr.org-unit"), List.of("hr.reports-to")))
                .configure(OLD_HR, "hr-2", "hr-csv", null, grant("source", List.of(EMP), List.of("hr.reports-to")));
        lab.now = Instant.now().minusSeconds(120);
        // staff has 7 members, of which u7 was never published; staff is in top, and top in staff: a cycle.
        for (int run = 0; run < 2; run++) {
            ProjectionLab.Run ad = lab.run(AD);
            for (String g : List.of("staff", "top", "alone", "left")) {
                ad.object("subtree:dc=lab", GROUP, g, "sam_account_name", PERSON, "distinguished_name", "CN=" + PERSON);
            }
            for (int u = 1; u <= 6; u++) {
                ad.object("subtree:dc=lab", USER, "u" + u, "sam_account_name", PERSON, "user_principal_name", PERSON);
            }
            for (int u = 1; u <= 7; u++) {
                ad.relationship("subtree:dc=lab", MEMBER, USER, "u" + u, GROUP, "staff");
            }
            ad.relationship("subtree:dc=lab", PRIMARY, USER, "u1", GROUP, "staff");
            ad.relationship("subtree:dc=lab", MEMBER, GROUP, "staff", GROUP, "top").relationship("subtree:dc=lab", MEMBER, GROUP, "top", GROUP, "staff");
            if (run == 0) {
                ad.relationship("subtree:dc=lab", MEMBER, USER, "u6", GROUP, "left");
            }
            assertThat(ad.publish()).isEqualTo("PUBLISHED");
            lab.advance(Duration.ofSeconds(20));
        }
        assertThat(lab.run(HR).object("source", EMP, "7001", "display_name", PERSON).object("source", EMP, "7002", "display_name", PERSON)
                .object("source", "hr.org-unit", "7001")
                .relationship("source", "hr.reports-to", EMP, "7001", EMP, "7002").relationship("source", "hr.reports-to", EMP, "7001", EMP, "7003")
                .consistency("source", "hr.reports-to", ConsistencyClass.FUZZY).publish()).isEqualTo("PUBLISHED");
        assertThat(lab.run(OLD_HR).object("source", EMP, "7001").object("source", EMP, "7002")
                .relationship("source", "hr.reports-to", EMP, "7001", EMP, "7002").publish()).isEqualTo("PUBLISHED");
    }

    @AfterAll
    static void stopIssuer() {
        ISSUER.close();
    }

    @Test
    @DisplayName("A group: its members, the groups it is in, how many are left, and each relationship as the list of the source has it")
    void group() throws Exception {
        JsonNode body = ok(AD, GROUP, "staff", "&limit=4");
        assertThat(body.get("source").asString()).isEqualTo(AD);
        JsonNode node = body.get("node");
        assertThat(node.get("type").asString() + " " + node.get("nativeId").asString()).isEqualTo("ad.group staff");
        assertThat(node.get("observed").asBoolean()).isTrue();
        assertThat(node.get("applicability").asString()).isEqualTo("CONTEMPORARY");
        assertThat(node.get("identityConfidence").asString()).isEqualTo("CONFIRMED");
        assertThat(node.get("identityId").isNull()).isTrue();
        assertThat(body.get("counts").toString()).isEqualTo("[{\"direction\":\"out\",\"relationshipType\":\"ad.member-of\",\"total\":1,\"notObserved\":0},"
                + "{\"direction\":\"in\",\"relationshipType\":\"ad.member-of\",\"total\":8,\"notObserved\":0},"
                + "{\"direction\":\"in\",\"relationshipType\":\"ad.primary-group\",\"total\":1,\"notObserved\":0}]");
        numbers(body, 10, 0, 4, 6);

        List<String> met = new ArrayList<>();
        Map<String, JsonNode> list = new java.util.HashMap<>();
        relationships(AD).forEach(r -> list.put(line(r), r));
        follow(AD, GROUP, "staff", "&limit=4", page -> page.get("neighbours").forEach(n -> {
            JsonNode r = n.get("relationship");
            JsonNode other = r.get(n.get("direction").asString().equals("in") ? "from" : "to");
            JsonNode end = r.get(n.get("direction").asString().equals("in") ? "to" : "from");
            assertThat(end.get("nativeId").asString()).isEqualTo("staff");
            assertThat(n.get("neighbour").get("type")).isEqualTo(other.get("type"));
            assertThat(n.get("neighbour").get("nativeId")).isEqualTo(other.get("nativeId"));
            assertThat(n.get("neighbour").get("observed")).isEqualTo(other.get("resolved"));
            assertThat(n.get("neighbour").get("applicability")).isEqualTo(other.get("applicability"));
            // The ages differ, because the two answers are of two moments.
            assertThat(ageless(r)).isEqualTo(ageless(list.get(line(r))));
            met.add(n.get("direction").asString() + " " + line(r) + " " + n.get("neighbour").get("observed").asBoolean());
        }));
        assertThat(met).containsExactly("out ad.member-of staff>top true", "in ad.member-of top>staff true", "in ad.member-of u1>staff true",
                "in ad.member-of u2>staff true", "in ad.member-of u3>staff true", "in ad.member-of u4>staff true", "in ad.member-of u5>staff true",
                "in ad.member-of u6>staff true", "in ad.member-of u7>staff false", "in ad.primary-group u1>staff true");
    }

    @Test
    @DisplayName("The filters admit a direction, a type or both; the counts stay those of the whole object")
    void filters() throws Exception {
        JsonNode all = ok(AD, GROUP, "staff", "");
        numbers(ok(AD, GROUP, "staff", "&direction=out"), 1, 0, 1, 0);
        numbers(ok(AD, GROUP, "staff", "&direction=in"), 9, 0, 9, 0);
        numbers(ok(AD, GROUP, "staff", "&relationshipType=" + PRIMARY), 1, 0, 1, 0);
        JsonNode both = ok(AD, GROUP, "staff", "&limit=3&direction=in&relationshipType=" + MEMBER);
        numbers(both, 8, 0, 3, 5);
        assertThat(both.get("counts")).isEqualTo(all.get("counts"));
        numbers(ok(AD, GROUP, "staff", "&relationshipType=ad.never-seen"), 0, 0, 0, 0);
        List<Integer> pages = new ArrayList<>();
        follow(AD, GROUP, "staff", "&limit=3&direction=in&relationshipType=" + MEMBER, p -> {
            numbers(p, 8, 3 * pages.size(), p.get("returned").asInt(), 8 - 3 * pages.size() - p.get("returned").asInt());
            pages.add(p.get("returned").asInt());
        });
        assertThat(pages).containsExactly(3, 3, 2);
    }

    @Test
    @DisplayName("No neighbours: complete names the types that were read, and a doubtful type leaves the answer in doubt")
    void nothingThere() throws Exception {
        JsonNode alone = ok(AD, GROUP, "alone", "");
        numbers(alone, 0, 0, 0, 0);
        assertThat(alone.get("counts")).isEmpty();
        assertThat(alone.get("reading").toString()).isEqualTo("{\"complete\":true,\"types\":["
                + "{\"relationshipType\":\"ad.member-of\",\"complete\":true,\"partitions\":1,\"reasons\":[]},"
                + "{\"relationshipType\":\"ad.primary-group\",\"complete\":true,\"partitions\":1,\"reasons\":[]}],\"reasons\":[]}");
        assertThat(alone.get("limitations").toString()).isEqualTo("[\"bracketed-is-not-atomic\",\"incremental-deletions-invisible\"]");

        JsonNode left = ok(AD, GROUP, "left", "");
        numbers(left, 1, 0, 1, 0);
        assertThat(left.get("counts").get(0).get("notObserved").asInt()).isEqualTo(1);
        assertThat(left.get("neighbours").get(0).get("relationship").get("applicability").asString()).isEqualTo("NOT_OBSERVED_IN_COMPLETE_RUN");

        JsonNode reading = ok(HR, EMP, "7001", "").get("reading");
        assertThat(reading.get("complete").asBoolean()).isFalse();
        assertThat(reading.get("types").get(0).toString()).isEqualTo("{\"relationshipType\":\"hr.part-of\",\"complete\":false,\"partitions\":1,"
                + "\"reasons\":[{\"code\":\"never-observed\",\"detail\":null,\"partitions\":1,\"examples\":[\"source\"]},"
                + "{\"code\":\"not-requested-by-latest-attempt\",\"detail\":null,\"partitions\":1,\"examples\":[\"source\"]}]}");
        JsonNode type = reading.get("types").get(1);
        assertThat(type.get("relationshipType").asString()).isEqualTo("hr.reports-to");
        assertThat(type.get("complete").asBoolean()).isFalse();
        assertThat(type.get("reasons").get(0).get("code").asString()).isEqualTo("absence-not-eligible");
        assertThat(type.get("reasons").get(0).get("examples").toString()).isEqualTo("[\"source\"]");
    }

    @Test
    @DisplayName("An end that was never published is answered as such; an object that nothing names is unknown")
    void neverPublished() throws Exception {
        JsonNode body = ok(AD, USER, "u7", "");
        JsonNode node = body.get("node");
        assertThat(node.toString()).isEqualTo("{\"type\":\"ad.user\",\"nativeId\":\"u7\",\"observed\":false,\"partition\":null,\"applicability\":null,"
                + "\"findings\":[],\"evidence\":null,\"coverage\":null,\"identityConfidence\":null,\"identityId\":null}");
        numbers(body, 1, 0, 1, 0);
        assertThat(body.get("reading").get("reasons").toString()).isEqualTo("[\"object-never-observed\"]");
        assertThat(get(AD, USER, "u8", "").statusCode()).isEqualTo(404);
        assertThat(get(AD, GROUP, "u7", "").statusCode()).as("the same identifier of another type").isEqualTo(404);
        assertThat(get(HR, USER, "u7", "").statusCode()).as("the same object in another source").isEqualTo(404);
        assertThat(get("no-such-source", USER, "u7", "").statusCode()).isEqualTo(404);
        assertThat(ok(AD, GROUP, "alone", "").get("node").get("observed").asBoolean()).as("published, and without neighbours").isTrue();
    }

    @Test
    @DisplayName("A published employee of the authoritative source leads to the identity, and nothing else does")
    void identity() throws Exception {
        JsonNode body = ok(HR, EMP, "7001", "");
        assertThat(body.get("node").get("identityId").asString()).isEqualTo(IdentityId.of(HR, EMP, "7001"));
        JsonNode published = body.get("neighbours").get(0).get("neighbour");
        assertThat(published.get("nativeId").asString()).isEqualTo("7002");
        assertThat(published.get("identityId").asString()).isEqualTo(IdentityId.of(HR, EMP, "7002"));
        JsonNode never = body.get("neighbours").get(1).get("neighbour");
        assertThat(never.get("nativeId").asString()).isEqualTo("7003");
        assertThat(never.get("identityId").isNull()).isTrue();
        assertThat(ok(HR, EMP, "7003", "").get("node").get("identityId").isNull()).isTrue();
        assertThat(ok(AD, USER, "u1", "").get("node").get("identityId").isNull()).isTrue();
        assertThat(ok(HR, "hr.org-unit", "7001", "").get("node").get("identityId").isNull()).as("not an employee").isTrue();
        JsonNode elsewhere = ok(OLD_HR, EMP, "7001", "");
        assertThat(elsewhere.get("node").get("identityId").isNull()).as("not the authoritative source").isTrue();
        assertThat(elsewhere.get("neighbours").get(0).get("neighbour").get("identityId").isNull()).isTrue();
        assertThat(send("GET", "/api/v1/admin/identity/identity?id=" + enc(IdentityId.of(HR, EMP, "7001")), ISSUER.adminToken()).statusCode())
                .as("the identity is there").isEqualTo(200);
    }

    @Test
    @DisplayName("No fact of an object comes out, and the ledger does not say which object was read")
    void nothingObservedLeaks() throws Exception {
        assertThat(send("GET", "/api/v1/admin/projection/sources/" + AD + "/objects", ISSUER.adminToken()).body()).as("the facts are there").contains(PERSON);
        long before = headSequence();
        for (String answer : List.of(get(AD, GROUP, "staff", "").body(), get(AD, USER, "u1", "").body(), get(HR, EMP, "7001", "").body())) {
            assertThat(answer).doesNotContain("Rosalind", "Quillfeather", "\"facts\"", "applicableVersion");
        }
        get(AD, USER, "u8", "");
        get("no-such-source", USER, "u8", "");
        String next = ok(AD, GROUP, "staff", "&limit=9").get("next").asString();
        ok(AD, GROUP, "staff", "&limit=9&cursor=" + enc(next));
        List<String> events = List.of(DB.superuser("SELECT event_type || ' ' || outcome || ' ' || target_type || ' ' || target_id || ' ' || (payload::jsonb - 'evaluatedAt')::text "
                + "FROM identivyr.ledger_event WHERE sequence > " + before + " ORDER BY sequence").strip().split("\n"));
        assertThat(events).containsExactly(
                success(AD, GROUP, "staff", 50, 10, false), success(AD, USER, "u1", 50, 2, false), success(HR, EMP, "7001", 50, 2, false),
                failure(AD, "unknown-object"), failure("no-such-source", "unknown-source"),
                success(AD, GROUP, "staff", 9, 9, false), success(AD, GROUP, "staff", 9, 1, true));
    }

    /** Not how many relationships the object has in all: that number can be of one object only. */
    private static String success(String source, String type, String nativeId, int limit, int returned, boolean continued) {
        return "admin.projection.read SUCCESS " + name(source, type, nativeId) + " {\"view\": \"neighbours\", \"limit\": " + limit + ", \"source\": \"" + source
                + "\", \"returned\": " + returned + ", \"continued\": " + continued + "}";
    }

    private static String failure(String source, String result) {
        return "admin.projection.read FAILURE " + name(source, USER, "u8") + " {\"view\": \"neighbours\", \"result\": \"" + result + "\", \"source\": \""
                + source + "\"}";
    }

    private static String name(String source, String type, String nativeId) {
        Target target = ViewedObjects.read(PlatformTestDatabase.VIEWED_OBJECT_KEYS).object(source, type, nativeId);
        return target.type() + " " + target.id();
    }

    @Test
    @DisplayName("What is missing, malformed or out of measure is refused, and so is the cursor of another question")
    void refusals() throws Exception {
        String admin = ISSUER.adminToken();
        String base = "/api/v1/admin/projection/sources/" + AD + "/neighbours";
        for (String query : List.of("", "?type=ad.group", "?nativeId=staff", "?type=ad.group&nativeId=", "?type=Ad&nativeId=staff",
                "?type=ad.group&nativeId=" + "x".repeat(257), "?type=ad.group&nativeId=a%00b")) {
            assertThat(send("GET", base + query, admin).statusCode()).as(query).isEqualTo(400);
        }
        assertThat(get(AD, GROUP, "x".repeat(256), "").statusCode()).as("the longest identifier there can be").isEqualTo(404);
        for (String more : List.of("&direction=self", "&direction=OUT", "&direction=", "&relationshipType=", "&relationshipType=A", "&limit=0", "&limit=x",
                "&limit=" + (PAGE_MAX + 1), "&cursor=no", "&cursor=")) {
            assertThat(get(AD, GROUP, "staff", more).statusCode()).as(more).isEqualTo(400);
        }
        assertThat(get(AD, GROUP, "staff", "&limit=" + PAGE_MAX).statusCode()).isEqualTo(200);
        assertThat(send("GET", "/api/v1/admin/projection/sources/Not_A_Key/neighbours?type=ad.group&nativeId=staff", admin).statusCode()).isEqualTo(400);

        String cursor = "&cursor=" + enc(ok(AD, GROUP, "staff", "&limit=2&direction=in").get("next").asString());
        assertThat(get(AD, GROUP, "staff", "&limit=5&direction=in" + cursor).statusCode()).as("the page can change its size").isEqualTo(200);
        assertThat(get(AD, GROUP, "staff", "&limit=2" + cursor).statusCode()).isEqualTo(400);
        assertThat(get(AD, GROUP, "staff", "&direction=out" + cursor).statusCode()).isEqualTo(400);
        assertThat(get(AD, GROUP, "staff", "&direction=in&relationshipType=" + MEMBER + cursor).statusCode()).isEqualTo(400);
        assertThat(get(AD, GROUP, "top", "&direction=in" + cursor).statusCode()).isEqualTo(400);
        assertThat(get(AD, USER, "staff", "&direction=in" + cursor).statusCode()).isEqualTo(400);
        assertThat(get(HR, GROUP, "staff", "&direction=in" + cursor).statusCode()).isEqualTo(400);
        assertThat(send("GET", "/api/v1/admin/projection/sources/" + AD + "/relationships?x=y" + cursor, admin).statusCode()).isEqualTo(400);
        assertThat(new String(java.util.Base64.getUrlDecoder().decode(cursor.substring(8).split("\\.")[0]), StandardCharsets.UTF_8))
                .as("the token repeats no question").doesNotContain("staff");

        var xml = HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + port + base + "?type=ad.group&nativeId=staff"))
                .header("Authorization", "Bearer " + admin).header("Accept", "application/xml").build();
        assertThat(http.send(xml, HttpResponse.BodyHandlers.ofString()).statusCode()).isEqualTo(406);

        String viewer = ISSUER.token(c -> c.claim("resource_access", Map.of("identivyr-core-api", Map.of("roles", List.of("viewer")))));
        String path = base + "?type=ad.group&nativeId=staff";
        long before = headSequence();
        assertThat(send("GET", path, null).statusCode()).isEqualTo(401);
        assertThat(send("GET", path, viewer).statusCode()).isEqualTo(403);
        assertThat(DB.superuser("SELECT string_agg(target_id, ' ') FROM identivyr.ledger_event WHERE sequence > " + before))
                .as("the refusals name the route").contains(NeighbourController.PATH).doesNotContain("unmapped");
        for (String method : List.of("POST", "PUT", "DELETE", "PATCH")) {
            assertThat(send(method, path, admin).statusCode()).as(method).isIn(403, 405);
        }
    }

    @Test
    @DisplayName("After a new collection the next page is refused, at the first page's time the pages agree, and reading writes nothing")
    void changed() throws Exception {
        String source = ProjectionLab.key("graph-other"); // not configured: only its own epoch changes
        ProjectionLab lab = new ProjectionLab(DB).configure(source, "o-1", "hr-csv", null, grant("source", List.of(EMP), List.of("hr.reports-to")));
        lab.now = Instant.now().minusSeconds(30);
        lab.run(source).object("source", EMP, "a").relationship("source", "hr.reports-to", EMP, "b", EMP, "a")
                .relationship("source", "hr.reports-to", EMP, "c", EMP, "a").publish();
        String state = ProjectionApiIT.observationState();
        JsonNode first = ok(source, EMP, "a", "&limit=1");
        String cursor = "&limit=1&cursor=" + enc(first.get("next").asString());
        JsonNode second = ok(source, EMP, "a", cursor);
        assertThat(second.get("context").get("evaluatedAt")).isEqualTo(first.get("context").get("evaluatedAt"));
        assertThat(second.get("next").isNull()).isTrue();
        assertThat(new TreeSet<>(second.get("reading").propertyNames())).containsExactly("complete", "reasons", "types");
        assertThat(first.get("reading").toString()).isEqualTo("{\"complete\":false,\"types\":[],\"reasons\":[\"source-not-configured\",\"object-not-contemporary\"]}");
        JsonNode node = first.get("node");
        assertThat(node.get("applicability").asString()).isNotEqualTo("CONTEMPORARY");
        assertThat(node.get("findings").toString()).as("why the object is in doubt").contains("source-not-configured");
        assertThat(node.get("findings")).isEqualTo(JSON.readTree(send("GET", "/api/v1/admin/projection/sources/" + source + "/objects",
                ISSUER.adminToken()).body()).get("objects").get(0).get("findings"));
        assertThat(ProjectionApiIT.observationState()).isEqualTo(state);
        lab.now = Instant.now().minusSeconds(5);
        lab.run(source).object("source", EMP, "a").publish();
        assertThat(get(source, EMP, "a", cursor).statusCode()).isEqualTo(409);
        assertThat(get(AD, GROUP, "staff", "").statusCode()).isEqualTo(200);
    }

    // --- Helpers

    private void follow(String source, String type, String nativeId, String more, Consumer<JsonNode> each) throws Exception {
        JsonNode page = ok(source, type, nativeId, more);
        for (int pages = 1; ; pages++) {
            each.accept(page);
            assertThat(page.get("next").isNull()).isEqualTo(page.get("remaining").asInt() == 0);
            if (page.get("next").isNull()) {
                return;
            }
            assertThat(pages).isLessThan(20);
            page = ok(source, type, nativeId, more + "&cursor=" + enc(page.get("next").asString()));
        }
    }

    private static void numbers(JsonNode body, int matching, int before, int returned, int remaining) {
        assertThat(List.of(body.get("matching").asInt(), body.get("before").asInt(), body.get("returned").asInt(), body.get("remaining").asInt()))
                .containsExactly(matching, before, returned, remaining);
        assertThat(body.get("neighbours")).hasSize(returned);
    }

    private JsonNode relationships(String source) throws Exception {
        return JSON.readTree(send("GET", "/api/v1/admin/projection/sources/" + source + "/relationships", ISSUER.adminToken()).body()).get("relationships");
    }

    private static String line(JsonNode r) {
        return r.get("type").asString() + " " + r.get("from").get("nativeId").asString() + ">" + r.get("to").get("nativeId").asString();
    }

    private static String ageless(JsonNode relationship) {
        return relationship.toString().replaceAll("\"age\":\"[^\"]*\"", "");
    }

    private JsonNode ok(String source, String type, String nativeId, String more) throws Exception {
        var response = get(source, type, nativeId, more);
        assertThat(response.statusCode()).as(nativeId + more).isEqualTo(200);
        return JSON.readTree(response.body());
    }

    private HttpResponse<String> get(String source, String type, String nativeId, String more) throws Exception {
        return send("GET", "/api/v1/admin/projection/sources/" + source + "/neighbours?type=" + type + "&nativeId=" + enc(nativeId) + more, ISSUER.adminToken());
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
