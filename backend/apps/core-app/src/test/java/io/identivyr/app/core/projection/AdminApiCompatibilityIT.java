package io.identivyr.app.core.projection;

import static io.identivyr.app.core.projection.ProjectionLab.grant;
import static org.assertj.core.api.Assertions.assertThat;

import io.identivyr.app.core.observation.ObservationIngestProperties.Grant;
import io.identivyr.app.core.persistence.PlatformTestDatabase;
import io.identivyr.app.core.security.LocalIssuer;
import io.identivyr.identity.IdentityId;
import io.identivyr.observation.ConsistencyClass;
import io.identivyr.observation.RunId;
import io.identivyr.observation.Uncertainty;
import io.identivyr.testsupport.api.ShowsApi;
import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.servlet.mvc.method.annotation.RequestMappingHandlerMapping;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;
import tools.jackson.databind.node.ArrayNode;
import tools.jackson.databind.node.ObjectNode;

/**
 * The administration API against the one of the previous public release (NFR-016). {@code admin-api/m1.5.json} says what the code of
 * that release answered to the requests below, on the history below; the application of this source tree gets the same requests on the
 * same history. A route, parameter or field that is gone, another type and a new mandatory parameter fail; additions do not.
 *
 * <p>The description is never written by hand or from this source tree. How to make it again is in
 * {@code docs/api-reference.md}: this class compiles and runs in the source tree of that release, where
 * {@code -Didentivyr.admin-api.record=<release>@<commit>} writes it to {@code target/admin-api.json}.
 */
// What this history does not show is in ApiRoutesIT.
@ShowsApi(value = {"GET /api/v1/admin/audit-events",
        "GET /api/v1/admin/identity/identity",
        "GET /api/v1/admin/identity/inventory",
        "GET /api/v1/admin/identity/principal",
        "GET /api/v1/admin/identity/summary",
        "GET /api/v1/admin/ledger/verification",
        "GET /api/v1/admin/projection/sources",
        "GET /api/v1/admin/projection/sources/{source}",
        "GET /api/v1/admin/projection/sources/{source}/objects",
        "GET /api/v1/admin/projection/sources/{source}/relationships",
        "GET /api/v1/admin/session",
        "POST /api/v1/admin/observation-runs/{run}/abandonment"},
        except = {"Identity/properties/employment/properties/* as absent",
                "CoverageEntry/properties/latest*/anyOf/1",
                "CoverageEntry/properties/requestedByLatestAttempt as null",
                "Freshness/* as null",
                "Identity*/authoritativeSource*/anyOf/1",
                "Session/* as null",
                "SourceState/properties/latest*/anyOf/1",
                "AuditEvent/properties/targetId as null",
                "AuditEvents/properties/search",
                "AuditSearch/*",
                "AuditEvent/properties/targetType as null",
                "CoveringEvidence/properties/consistency/anyOf/1",
                "CoveringEvidence/properties/latestPositiveRun as null",
                "EntryCoverage/properties/consistency/anyOf/1",
                "EntryCoverage/properties/runOutcome/anyOf/1",
                "ItemEvidence/properties/positiveConsistency/anyOf/1",
                "ItemEvidence/properties/positiveEntryStatus/anyOf/1",
                "ProjectedObject/properties/partition as null",
                "ProjectedRelationship/properties/partition as null",
                "IdentityEvidence/properties/latestRun as null",
                "IdentityInventory/properties/sources/items/properties/connectorType as null",
                "IdentitySummary/properties/sources/items/properties/connectorType as null",
                "ProjectedObject/properties/applicableVersion as null",
                "SourceState/properties/connectorInstance as null",
                "SourceState/properties/connectorType as null",
                "LedgerVerification/properties/lastHash/anyOf/1"})
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
class AdminApiCompatibilityIT {

    private static final String API = "/api/v1/admin/";
    private static final String ABANDONMENT = "POST " + API + "observation-runs/{run}/abandonment";
    private static final LocalIssuer ISSUER = new LocalIssuer();
    private static final PlatformTestDatabase DB = PlatformTestDatabase.dedicated();
    private static final JsonMapper JSON = JsonMapper.builder().build();
    /** Fixed, so that a description does not change from one run to the next. */
    private static final String HR = "contract-hr";
    private static final String AD = "contract-ad";
    private static final String K8S = "contract-k8s";
    private static final String GONE = "contract-gone";
    private static final String OU = "subtree:ou=a,dc=lab";
    private static final String TEAM = "namespace:team";
    private static final Map<String, Grant> GRANTS = Map.of(HR, grant("source", List.of("hr.employee"), List.of()),
            AD, grant(OU, List.of("ad.user"), List.of()),
            K8S, grant(TEAM, List.of("k8s.role-binding", "k8s.service-account", "k8s.binding-subject"),
                    List.of("k8s.has-subject", "k8s.subject-service-account")));
    private static RunId open;

    private final HttpClient http = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(5)).build();
    @Value("${local.server.port}")
    private int port;
    @Autowired
    @Qualifier("requestMappingHandlerMapping")
    private RequestMappingHandlerMapping mappings;

    @DynamicPropertySource
    static void configure(DynamicPropertyRegistry registry) {
        DB.register(registry);
        registry.add("identivyr.security.admin-oidc.issuer-uri", ISSUER::issuer);
        registry.add("identivyr.security.admin-oidc.jwk-set-uri", ISSUER::jwkSetUri);
        String client = "identivyr.observation-ingest.clients[0].";
        registry.add(client + "identity", () -> ProjectionLab.PEER);
        instance(registry, client + "connector-instances[0].", HR, "hr-csv", null);
        instance(registry, client + "connector-instances[1].", AD, "active-directory", "domain-1");
        instance(registry, client + "connector-instances[2].", K8S, "kubernetes", "uid-1");
        String id = "identivyr.identity.";
        registry.add(id + "authoritative-source", () -> HR);
        registry.add(id + "laboratory", () -> "true");
        for (int i = 0; i < 2; i++) {
            String rule = id + "rules[" + i + "].";
            String attribute = i == 0 ? "employee_id" : "employee_number";
            String trusted = i == 0 ? "true" : "false";
            registry.add(rule + "id", () -> "ad-" + attribute.replace('_', '-'));
            registry.add(rule + "enabled", () -> "true");
            registry.add(rule + "trusted", () -> trusted);
            registry.add(rule + "source", () -> AD);
            registry.add(rule + "principal-type", () -> "ad.user");
            registry.add(rule + "attributes[0]", () -> attribute);
            registry.add(rule + "authoritative-source", () -> HR);
        }
        registry.add(id + "rules[0].approval", () -> "integration test");
        registry.add(id + "rules[0].approval-scope", () -> "synthetic-laboratory");
    }

    private static void instance(DynamicPropertyRegistry registry, String prefix, String source, String type, String identity) {
        registry.add(prefix + "id", () -> source);
        registry.add(prefix + "source", () -> source);
        registry.add(prefix + "connector-type", () -> type);
        registry.add(prefix + "modes[0]", () -> "FULL");
        registry.add(prefix + "capabilities[0]", () -> "FULL_DISCOVERY");
        if (identity != null) {
            registry.add(prefix + "source-identity", () -> identity);
        }
        Grant grant = GRANTS.get(source);
        registry.add(prefix + "grants[0].partitions[0]", () -> grant.partitions().getFirst());
        for (int i = 0; i < grant.objectTypes().size(); i++) {
            String t = grant.objectTypes().get(i);
            registry.add(prefix + "grants[0].object-types[" + i + "]", () -> t);
        }
        for (int i = 0; i < grant.relationshipTypes().size(); i++) {
            String t = grant.relationshipTypes().get(i);
            registry.add(prefix + "grants[0].relationship-types[" + i + "]", () -> t);
        }
    }

    /** One case for each part of an answer: absent and changed objects, refused, failed and open discoveries, every kind of association. */
    @BeforeAll
    static void history() {
        ProjectionLab lab = new ProjectionLab(DB)
                .configure(HR, HR, "hr-csv", null, GRANTS.get(HR))
                .configure(AD, AD, "active-directory", "domain-1", GRANTS.get(AD))
                .configure(K8S, K8S, "kubernetes", "uid-1", GRANTS.get(K8S))
                .configure(GONE, GONE, "hr-csv", null, GRANTS.get(HR));
        lab.now = Instant.now().minus(Duration.ofMinutes(50));
        published(lab, lab.run(GONE).object("source", "hr.employee", "e9"));
        published(lab, employees(lab.run(HR), "e1", "e2", "e3", "e4"));
        published(lab, employees(lab.run(HR), "e1", "e2", "e3"));
        published(lab, lab.run(AD).object(OU, "ad.user", "confirmed", "employee_id", "e1")
                .object(OU, "ad.user", "shared-1", "employee_id", "e2").object(OU, "ad.user", "shared-2", "employee_id", "e2")
                .object(OU, "ad.user", "candidate", "employee_number", "e3").object(OU, "ad.user", "unresolved", "employee_id", "e8")
                .object(OU, "ad.user", "nothing"));
        assertThat(lab.run(AD).reports("domain-2").object(OU, "ad.user", "confirmed").publish()).isEqualTo("REJECTED");
        lab.advance(Duration.ofMinutes(1));
        published(lab, cluster(lab.run(K8S), "sa-1").relationship(TEAM, "k8s.has-subject", "k8s.role-binding", "b1",
                "k8s.binding-subject", "b1:2"));
        published(lab, cluster(lab.run(K8S), "sa-2"));
        lab.run(HR).fail();
        lab.advance(Duration.ofMinutes(1));
        lab.now = Instant.now().minusSeconds(60);
        open = lab.run(HR).open().id;
    }

    private static void published(ProjectionLab lab, ProjectionLab.Run run) {
        assertThat(run.publish()).isEqualTo("PUBLISHED");
        lab.advance(Duration.ofMinutes(1));
    }

    private static ProjectionLab.Run employees(ProjectionLab.Run run, String... numbers) {
        for (String n : numbers) {
            run.object("source", "hr.employee", n, "employment_status", "active", "hire_date", "2020-01-01", "termination_date", "2030-01-01");
        }
        return run;
    }

    /** The ServiceAccount is another one each time; one binding names an account that nobody observed. */
    private static ProjectionLab.Run cluster(ProjectionLab.Run run, String account) {
        run.object(TEAM, "k8s.role-binding", "b1").object(TEAM, "k8s.service-account", account, "name", "batch", "namespace", "team")
                .object(TEAM, "k8s.binding-subject", "b1:0", Set.of(Uncertainty.values()[0]), "kind", "ServiceAccount", "name", "batch",
                        "namespace", "team")
                .object(TEAM, "k8s.binding-subject", "b1:1", "kind", "User", "name", "jdoe", "api_group", "rbac.authorization.k8s.io")
                .relationship(TEAM, "k8s.has-subject", "k8s.role-binding", "b1", "k8s.binding-subject", "b1:0")
                .relationship(TEAM, "k8s.has-subject", "k8s.role-binding", "b1", "k8s.binding-subject", "b1:1")
                .relationship(TEAM, "k8s.subject-service-account", "k8s.binding-subject", "b1:0", "k8s.service-account", account)
                .relationship(TEAM, "k8s.subject-service-account", "k8s.binding-subject", "b1:0", "k8s.service-account", "never-seen",
                        Uncertainty.values()[0]);
        return run.consistency(TEAM, "k8s.subject-service-account", ConsistencyClass.FUZZY);
    }

    @AfterAll
    static void stop() {
        ISSUER.close();
        DB.close();
    }

    /** Values for every parameter of a route: with all of them the request is answered. */
    private List<Map<String, String>> samples(String route) throws Exception {
        String path = route.substring(route.indexOf(' ') + 1 + API.length());
        List<Map<String, String>> out = new ArrayList<>();
        switch (path) {
            case "audit-events" -> out.add(Map.of("after", "1", "limit", "2"));
            case "ledger/verification" -> {
                JsonNode event = firstPage(API + "audit-events").get("events").get(0);
                out.add(Map.of("checkpointSequence", event.get("sequence").asString(), "checkpointHash", event.get("hash").asString()));
            }
            case "projection/sources/{source}" -> List.of(HR, AD, K8S, GONE).forEach(s -> out.add(Map.of("source", s)));
            case "projection/sources/{source}/objects", "projection/sources/{source}/relationships" -> {
                for (String s : path.endsWith("objects") ? List.of(HR, AD, K8S, GONE) : List.of(K8S)) {
                    String page = API + path.replace("{source}", s);
                    JsonNode next = firstPage(page).get("next");
                    out.add(Map.of("source", s, "limit", "2", "cursor", next.asString()));
                }
            }
            case "identity/principal" -> {
                for (String user : List.of("confirmed", "shared-1", "candidate", "unresolved", "nothing")) {
                    out.add(Map.of("source", AD, "type", "ad.user", "nativeId", user));
                }
                for (String subject : List.of("b1:0", "b1:1")) {
                    out.add(Map.of("source", K8S, "type", "k8s.binding-subject", "nativeId", subject));
                }
            }
            case "identity/identity" -> {
                for (String employee : List.of("e1", "e2", "e3", "e4")) {
                    out.add(Map.of("id", IdentityId.of(HR, "hr.employee", employee)));
                }
            }
            case "observation-runs/{run}/abandonment" -> out.add(Map.of("run", open.toString()));
            default -> out.add(Map.of());
        }
        return out;
    }

    private JsonNode firstPage(String path) throws Exception {
        HttpResponse<String> answer = send("GET", path + "?limit=1", ISSUER.adminToken());
        assertThat(answer.statusCode()).as("GET " + path + " with only the parameter limit, which the previous release answered").isEqualTo(200);
        return JSON.readTree(answer.body());
    }

    /** What no version may accept: if it is, the parameter is not read any more. */
    private static String malformed(String parameter) {
        return switch (parameter) {
            case "after", "limit", "checkpointSequence" -> "-1";
            case "nativeId" -> "";
            default -> "Not_Valid";
        };
    }

    @Test
    @DisplayName("NFR-016: whoever was written for the previous release still gets every answer, with the same fields and types")
    void theAnswersOfThePreviousReleaseStillHold() throws Exception {
        String record = System.getProperty("identivyr.admin-api.record");
        if (record != null) {
            record(record);
            return;
        }
        JsonNode description;
        try (var in = getClass().getResourceAsStream("/admin-api/m1.5.json")) {
            description = JSON.readTree(in);
        }
        assertThat(description.get("routes")).isNotEmpty();
        List<String> broken = new ArrayList<>();
        Set<String> mapped = parameters().keySet();
        for (JsonNode route : description.get("routes")) {
            String name = route.get("route").asString();
            if (!mapped.contains(name)) {
                broken.add(name + ": route removed");
                continue;
            }
            for (JsonNode p : route.get("parameters")) {
                String parameter = p.get("name").asString();
                if (status(name, with(samples(name).getFirst(), parameter, malformed(parameter))) != 400) {
                    broken.add(name + ": parameter not read any more: " + parameter);
                }
            }
            AnswerShape shape = new AnswerShape();
            for (JsonNode names : route.get("answeredWith")) {
                Set<String> given = new TreeSet<>();
                names.forEach(n -> given.add(n.asString()));
                broken.addAll(answers(name, given, shape).stream().map(s -> name + ": " + s + ", with the parameters " + given).toList());
            }
            Map<String, String> before = new TreeMap<>();
            route.get("fields").properties().forEach(f -> before.put(f.getKey(), f.getValue().asString()));
            AnswerShape.incompatibilities(before, shape.fields()).forEach(i -> broken.add(name + ": " + i));
        }
        assertThat(broken).as("changes that need a new version of the API (docs/api-reference.md)").isEmpty();
    }

    /** Adds the answers to {@code shape}; returns the statuses that are not 200. */
    private List<String> answers(String route, Set<String> given, AnswerShape shape) throws Exception {
        List<String> out = new ArrayList<>();
        for (Map<String, String> sample : samples(route)) {
            Map<String, String> values = new TreeMap<>(sample);
            values.keySet().retainAll(given);
            HttpResponse<String> answer = request(route, values);
            if (answer.statusCode() == 200) {
                shape.add(JSON.readTree(answer.body()));
            } else {
                out.add("answered " + answer.statusCode());
            }
        }
        if (route.endsWith("/ledger/verification") && out.isEmpty()) {
            // Findings are there only if the ledger was changed.
            firstActor("actor_id || 'x'");
            shape.add(JSON.readTree(request(route, Map.of()).body()));
            firstActor("left(actor_id, -1)");
        }
        return out;
    }

    private static void firstActor(String value) {
        DB.superuser("SET session_replication_role = replica; UPDATE identivyr.ledger_event SET actor_id = " + value + " WHERE sequence = 1");
    }

    // --- Description

    private void record(String release) throws Exception {
        ObjectNode out = JSON.createObjectNode();
        out.put("format", "admin-api-description/1");
        out.put("release", release.substring(0, release.indexOf('@')));
        out.put("commit", release.substring(release.indexOf('@') + 1));
        ArrayNode routes = out.putArray("routes");
        for (var route : parameters().entrySet()) {
            String name = route.getKey();
            Map<String, String> declared = route.getValue();
            List<Set<String>> answered = new ArrayList<>();
            AnswerShape shape = new AnswerShape();
            for (Set<String> given : combinations(declared)) {
                if (answers(name, given, shape).isEmpty()) {
                    answered.add(given);
                }
            }
            assertThat(answered).as(name).isNotEmpty();
            ObjectNode r = routes.addObject().put("route", name);
            ArrayNode parameters = r.putArray("parameters");
            declared.forEach((parameter, in) -> parameters.addObject().put("name", parameter).put("in", in)
                    .put("required", answered.stream().allMatch(a -> a.contains(parameter))));
            for (String parameter : declared.keySet()) {
                assertThat(status(name, with(samples(name).getFirst(), parameter, malformed(parameter)))).as(name + " " + parameter).isEqualTo(400);
            }
            ArrayNode combinations = r.putArray("answeredWith");
            answered.forEach(a -> a.forEach(combinations.addArray()::add));
            ObjectNode fields = r.putObject("fields");
            shape.fields().forEach(fields::put);
        }
        Files.writeString(Path.of("target", "admin-api.json"), JSON.writerWithDefaultPrettyPrinter().writeValueAsString(out) + "\n");
    }

    /** Every set of parameters that holds those of the path. */
    private static List<Set<String>> combinations(Map<String, String> declared) {
        List<Set<String>> out = new ArrayList<>(List.of(new TreeSet<>()));
        declared.forEach((name, in) -> {
            List<Set<String>> with = new ArrayList<>();
            out.forEach(s -> {
                Set<String> more = new TreeSet<>(s);
                more.add(name);
                with.add(more);
            });
            if (in.equals("path")) {
                out.clear();
            }
            out.addAll(with);
        });
        return out;
    }

    /** The administration routes that the application registered, with the parameters that their methods declare and where each is. */
    private Map<String, Map<String, String>> parameters() {
        Map<String, Map<String, String>> out = new TreeMap<>();
        mappings.getHandlerMethods().forEach((mapping, handler) -> mapping.getPatternValues().forEach(path -> mapping.getMethodsCondition()
                .getMethods().forEach(method -> {
                    if (path.startsWith(API)) {
                        Map<String, String> parameters = new TreeMap<>();
                        for (var p : handler.getMethod().getParameters()) {
                            if (p.isAnnotationPresent(RequestParam.class)) {
                                String name = p.getAnnotation(RequestParam.class).value();
                                parameters.put(name.isEmpty() ? p.getName() : name, "query");
                            } else if (p.isAnnotationPresent(PathVariable.class)) {
                                String name = p.getAnnotation(PathVariable.class).value();
                                parameters.put(name.isEmpty() ? p.getName() : name, "path");
                            }
                        }
                        out.put(method + " " + path, parameters);
                    }
                })));
        return out;
    }

    // --- Requests

    private static Map<String, String> with(Map<String, String> values, String name, String value) {
        Map<String, String> out = new LinkedHashMap<>(values);
        out.put(name, value);
        return out;
    }

    private int status(String route, Map<String, String> values) throws Exception {
        return request(route, values).statusCode();
    }

    private HttpResponse<String> request(String route, Map<String, String> values) throws Exception {
        int space = route.indexOf(' ');
        String path = route.substring(space + 1);
        List<String> query = new ArrayList<>();
        for (var v : values.entrySet()) {
            String value = URLEncoder.encode(v.getValue(), StandardCharsets.UTF_8);
            if (path.contains("{" + v.getKey() + "}")) {
                path = path.replace("{" + v.getKey() + "}", value);
            } else {
                query.add(v.getKey() + "=" + value);
            }
        }
        return send(route.substring(0, space), path + (query.isEmpty() ? "" : "?" + String.join("&", query)), ISSUER.adminToken());
    }

    private HttpResponse<String> send(String method, String path, String token) throws Exception {
        return http.send(HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + port + path)).timeout(Duration.ofSeconds(30))
                .method(method, HttpRequest.BodyPublishers.noBody()).header("Authorization", "Bearer " + token).build(),
                HttpResponse.BodyHandlers.ofString());
    }
}
