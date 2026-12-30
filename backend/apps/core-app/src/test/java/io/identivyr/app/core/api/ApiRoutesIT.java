package io.identivyr.app.core.api;

import static org.assertj.core.api.Assertions.assertThat;

import io.identivyr.app.core.observation.ObservationIngestListener;
import io.identivyr.app.core.persistence.PlatformTestDatabase;
import io.identivyr.app.core.security.AdminRoutes;
import io.identivyr.app.core.security.LocalIssuer;
import io.identivyr.identity.IdentityId;
import io.identivyr.platform.security.ServiceTls;
import io.identivyr.testsupport.TestServicePki;
import io.identivyr.testsupport.TestServicePki.Store;
import io.identivyr.testsupport.TestServicePki.Usage;
import io.identivyr.testsupport.api.ApiDescription;
import io.identivyr.testsupport.api.Shown;
import io.identivyr.testsupport.api.ShowsApi;
import java.lang.reflect.Parameter;
import java.math.BigInteger;
import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpRequest.BodyPublishers;
import java.net.http.HttpResponse.BodyHandlers;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.regex.Pattern;
import java.util.stream.Stream;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.context.ApplicationContext;
import org.springframework.core.io.Resource;
import org.springframework.core.annotation.AnnotatedElementUtils;
import org.springframework.core.type.classreading.CachingMetadataReaderFactory;
import org.springframework.stereotype.Controller;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.method.HandlerMethod;
import org.springframework.web.servlet.function.RouterFunction;
import org.springframework.web.servlet.mvc.method.RequestMappingInfoHandlerMapping;
import tools.jackson.databind.JsonNode;

/**
 * NFR-018: the routes that the core registers are those of {@code docs/api-reference.md}, method and path, in both
 * directions, and so are those of the OpenAPI description. Everything that can be switched on is on. What the description says of the
 * answers is compared by {@link CoreApiWitness} in every test; here are the answers that no other test gets.
 */
@ShowsApi(except = {"GET /api/v1/admin/projection/sources/{source}/neighbours 406"}, // NeighbourApiIT, where the object is
        also = {"CredentialNotRead/properties/* as absent", "GET /api/* 400", "POST /api/v1/admin/observation-runs/* 400", "* /api/* 401", "* /api/* 403", "GET /api/* 503", "* /service/v1/access-reviews* 503",
        "GET /api/v1/admin/session 406", "GET /api/v1/admin/audit-events 406", "GET /api/v1/admin/ledger/verification 406",
        "GET /api/v1/admin/projection/* 406", "GET /api/v1/admin/identity/summary 406", "GET /api/v1/admin/identity/inventory 406",
        "POST /api/v1/admin/observation-runs/* 503", "POST /api/v1/admin/remediations 503",
        "GET /api/v1/admin/projection/* 404", "CoverageEntry/properties/latest*/anyOf/1",
        "CoverageEntry/properties/requestedByLatestAttempt as null",
        "Freshness/* as null",
        "Identity*/authoritativeSource*/anyOf/1",
        "Session/* as null",
        "SourceState/properties/latest*/anyOf/1"})
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
class ApiRoutesIT {

    /** Routes that are not in a table of the page, and why. */
    private static final Map<String, String> NOT_LISTED = Map.of(
            "ANY /error", "Spring's own: no client calls it",
            "GET /actuator", "the list of the probes: refused, like every path that the page does not name",
            "GET /actuator/health", "a probe: the page names it in the text",
            "GET /actuator/health/**", "the probes liveness and readiness: the page names them in the text");
    /** They read their parameters from the request, so that one they do not know is refused. No annotation says their names. */
    private static final Set<String> PARAMETERS_NOT_DECLARED =
            Set.of("GET /api/v1/admin/governance/findings", "GET /api/v1/admin/governance/changes", "GET /api/v1/admin/access/credentials",
                    "GET /api/v1/admin/governance/non-human-identities");

    private static final Path PAGE = Path.of("../../../docs/api-reference.md");
    private static final Pattern ROW = Pattern.compile("(?m)^\\| `([A-Z]+ /\\S*)` \\|([^|]*)\\|");
    private static final Pattern NAME = Pattern.compile("`([a-zA-Z]+)`");
    private static final LocalIssuer ISSUER = new LocalIssuer();
    private static final PlatformTestDatabase DB = PlatformTestDatabase.dedicated();

    private static final ApiDescription API = ApiDescription.read(CoreApiWitness.FILE);
    private static final String OPERATION = "00000000-0000-4000-8000-000000000000";
    private static final String FINDING = "G03:" + "0".repeat(64);
    /** Parts of the description that no test gets, by the reason. */
    private static final Map<String, List<String>> SHOWN_BY_NO_TEST = Map.of(
            "every event of the core has a target, the format of the ledger can do without", List.of(
                    "AuditEvent/properties/targetId as null",
                    "AuditEvent/properties/targetType as null"),
            "only what was recorded before the third version of the database has none", List.of(
                    "CoveringEvidence/properties/consistency/anyOf/1",
                    "CoveringEvidence/properties/latestPositiveRun as null",
                    "EntryCoverage/properties/consistency/anyOf/1",
                    "EntryCoverage/properties/runOutcome/anyOf/1",
                    "ItemEvidence/properties/positiveConsistency/anyOf/1",
                    "ItemEvidence/properties/positiveEntryStatus/anyOf/1",
                    "ProjectedObject/properties/partition as null",
                    "ProjectedRelationship/properties/partition as null"),
            "the code provides for it, and a source without runs and without configuration is not listed", List.of(
                    "IdentityEvidence/properties/latestRun as null",
                    "IdentityInventory/properties/sources/items/properties/connectorType as null",
                    "IdentitySummary/properties/sources/items/properties/connectorType as null",
                    "ProjectedObject/properties/applicableVersion as null",
                    "SourceState/properties/connectorInstance as null",
                    "SourceState/properties/connectorType as null"),
            "the evidence of a finding is a type that no discovery has ever read", List.of(
                    "Coverage/properties/runId as null"),
            "only if the hash of the last event cannot be read", List.of(
                    "LedgerVerification/properties/lastHash/anyOf/1"));
    /** The lists of names of the description, and the enumerations of the code that they repeat. */
    private static final Map<String, String> NAMES = Map.ofEntries(
            Map.entry("Applicability", "observation.projection.Projection$Applicability"),
            Map.entry("AttemptOutcome", "approval.AttemptOutcome"),
            Map.entry("AttemptState", "app.core.governance.GovernanceReader$AttemptState"),
            Map.entry("ChangeVerdict", "app.core.remediation.ChangePath$Verdict"),
            Map.entry("ConditionStatus", "remediation.VerificationResult$Status"),
            Map.entry("Consistency", "observation.ConsistencyClass"),
            Map.entry("CorrelationOutcome", "identity.Vocabulary$CorrelationOutcome"),
            Map.entry("CoverageStatus", "observation.CoverageStatus"),
            Map.entry("DiscoveryHealth", "observation.projection.Projection$DiscoveryHealth"),
            Map.entry("EntryResult", "observation.projection.Projection$EntryResult"),
            Map.entry("EvidenceCurrency", "identity.EvidenceCurrency"),
            Map.entry("FindingChange", "governance.Comparison$Change"),
            Map.entry("FreshnessState", "observation.projection.Projection$FreshnessState"),
            Map.entry("HistoryChange", "app.core.identity.IdentityHistoryReader$Change"),
            Map.entry("IdentityConfidence", "observation.projection.Projection$IdentityConfidence"),
            Map.entry("NativeKind", "identity.Vocabulary$NativeKind"),
            Map.entry("OperatorIndication", "identity.Vocabulary$OperatorIndication"),
            Map.entry("Problem", "governance.Finding$OwnerProblem governance.Finding$BindingProblem governance.Finding$AccountProblem "
                    + "governance.Finding$GrantProblem governance.Finding$ShortfallProblem governance.Finding$PersonProblem governance.Finding$EntrustedProblem"),
            Map.entry("QuestionGap", "remediation.RolePermissions$Gap"),
            Map.entry("RemediationConclusion", "app.core.remediation.Remediation$Conclusion"),
            Map.entry("RemediationState", "app.core.remediation.Remediation$State"),
            Map.entry("ReviewAnswer", "remediation.RolePermissions$Answer"),
            Map.entry("Rule", "governance.Rule"),
            Map.entry("RunOutcome", "observation.RunOutcome"),
            Map.entry("Severity", "governance.Severity"),
            Map.entry("SnapshotRelation", "observation.projection.Projection$SnapshotRelation"),
            Map.entry("Uncertainty", "observation.Uncertainty"));
    /** The code writes these as text: the database permits no other, and for a direction another test tries every value. */
    private static final Set<String> WRITTEN_AS_TEXT = Set.of("Direction", "Presence", "RunStatus");
    /** Parameters that take any text, but not an empty one. */
    private static final Set<String> ANY_TEXT = Set.of("nativeId", "name", "actorId", "targetId", "correlationId");
    /** ADR-062, written here again and not taken from the code: the routes that somebody without {@code platform-admin} may use. */
    private static final String FOR_ANYBODY = "GET /api/v1/sign-in"; // ADR-064
    private static final Set<String> FOR_EVERY_ROLE = Set.of("GET /api/v1/admin/session");
    private static final Set<String> FOR_THE_AUDITOR = Set.of("GET /api/v1/admin/audit-events", "GET /api/v1/admin/ledger/verification");
    private static final Set<String> TO_ACT = Set.of("POST /api/v1/admin/remediations", "POST /api/v1/admin/observation-runs/{run}/abandonment");
    private static final Set<String> TO_READ = Set.of(
            "GET /api/v1/admin/projection/sources", "GET /api/v1/admin/projection/sources/{source}",
            "GET /api/v1/admin/projection/sources/{source}/objects", "GET /api/v1/admin/projection/sources/{source}/relationships",
            "GET /api/v1/admin/projection/sources/{source}/neighbours",
            "GET /api/v1/admin/identity/summary", "GET /api/v1/admin/identity/inventory", "GET /api/v1/admin/identity/principal",
            "GET /api/v1/admin/identity/identity", "GET /api/v1/admin/identity/history",
            "GET /api/v1/admin/governance/findings", "GET /api/v1/admin/governance/findings/{id}",
            "GET /api/v1/admin/governance/evaluations/latest", "GET /api/v1/admin/governance/evaluations",
            "GET /api/v1/admin/governance/evaluations/{sequence}", "GET /api/v1/admin/governance/attempts", "GET /api/v1/admin/governance/changes",
            "GET /api/v1/admin/governance/non-human-identities", "GET /api/v1/admin/access/credentials",
            "GET /api/v1/admin/access/capabilities", "POST /api/v1/admin/access/evaluations",
            "POST /api/v1/admin/access/inverse-evaluations", "POST /api/v1/admin/access/reach-evaluations",
            "POST /api/v1/admin/access/step-chains",
            "GET /api/v1/admin/remediations", "GET /api/v1/admin/remediations/{operation}");
    private static final List<String> ROLES = List.of("platform-viewer", "platform-operator", "platform-auditor", "platform-admin");
    private static final HttpClient HTTP = HttpClient.newHttpClient();
    private static TestServicePki pki;

    @Autowired
    private ApplicationContext context;
    @Autowired
    private ObservationIngestListener listener;
    @Value("${local.server.port}")
    private int port;

    @DynamicPropertySource
    static void configure(DynamicPropertyRegistry registry) throws Exception {
        pki = TestServicePki.create(Files.createTempDirectory("identivyr-routes-pki"));
        Store store = pki.issue("spiffe://identivyr.lab/core", Usage.SERVER);
        DB.register(registry);
        registry.add("identivyr.security.admin-oidc.issuer-uri", ISSUER::issuer);
        registry.add("identivyr.security.admin-oidc.jwk-set-uri", ISSUER::jwkSetUri);
        String ingest = "identivyr.observation-ingest.";
        String remediation = "identivyr.remediation.";
        new TreeMap<>(Map.of(ingest + "enabled", "true", ingest + "port", "0", ingest + "clients[0].identity", "spiffe://identivyr.lab/read-plane",
                remediation + "enabled", "true", remediation + "authority.identity", "spiffe://identivyr.lab/approval-authority",
                remediation + "authority.endpoint", "https://127.0.0.1:1/", remediation + "authority-page", "http://localhost:1/",
                remediation + "verifier", "spiffe://identivyr.lab/verifier", remediation + "sources[0].source", "cluster",
                remediation + "sources[0].executor", "spiffe://identivyr.lab/executor")).forEach((k, v) -> registry.add(k, () -> v));
        String instance = ingest + "clients[0].connector-instances[0].";
        Map.of("id", "cluster", "source", "cluster", "connector-type", "kubernetes", "source-identity", "uid", "modes[0]", "FULL", "capabilities[0]",
                "FULL_DISCOVERY", "grants[0].partitions[0]", "cluster", "grants[0].object-types[0]", "k8s.cluster-role")
                .forEach((k, v) -> registry.add(instance + k, () -> v));
        for (String prefix : new String[] {ingest, remediation + "authority."}) {
            registry.add(prefix + "keystore", () -> store.path().toString());
            registry.add(prefix + "keystore-password", store::passwordText);
            registry.add(prefix + "truststore", () -> pki.truststore().path().toString());
            registry.add(prefix + "truststore-password", () -> pki.truststore().passwordText());
        }
    }

    @AfterAll
    static void stop() {
        ISSUER.close();
        DB.close();
    }

    @Test
    @DisplayName("Every route of the core is in the page, and the page has no other")
    void theRoutesAreThoseOfThePage() throws Exception {
        Set<String> expected = new TreeSet<>(documented().keySet());
        assertThat(expected).doesNotContainAnyElementsOf(NOT_LISTED.keySet());
        expected.addAll(NOT_LISTED.keySet());
        assertThat(registered().keySet()).containsExactlyInAnyOrderElementsOf(expected);
    }

    @Test
    @DisplayName("Nothing answers outside what is compared: only the controller that stands in for the remediations is switched off here, "
            + "and the only other routes are the console's files")
    void everyControllerIsCompared() throws Exception {
        Set<String> controllers = new TreeSet<>();
        var classes = new CachingMetadataReaderFactory(context);
        for (Resource r : context.getResources("classpath*:io/identivyr/**/*.class")) {
            var metadata = classes.getMetadataReader(r).getAnnotationMetadata();
            if (metadata.isAnnotated(Controller.class.getName())) {
                controllers.add(metadata.getClassName());
            }
        }
        Set<String> compared = new TreeSet<>();
        registered().values().forEach(m -> compared.add(m.getBeanType().getName()));
        // It answers 404 on the routes of the remediations while they are off (RemediationsNotOfferedIT). They are on here: it must not exist.
        assertThat(controllers.remove(RemediationsNotOffered.class.getName())).isTrue();
        assertThat(context.getBeanNamesForType(RemediationsNotOffered.class)).isEmpty();
        assertThat(controllers).isNotEmpty();
        assertThat(compared).containsAll(controllers);
        assertThat(context.getBeanNamesForType(RouterFunction.class)).isSubsetOf("consoleRoutes");
    }

    @Test
    @DisplayName("The parameters that a method declares are those of its row")
    void theDeclaredParametersAreThoseOfThePage() throws Exception {
        Map<String, HandlerMethod> registered = registered();
        documented().forEach((route, cell) -> {
            HandlerMethod method = registered.get(route);
            if (!route.contains(" /api/v1/admin/") || method == null || PARAMETERS_NOT_DECLARED.contains(route)) {
                return;
            }
            Set<String> names = new TreeSet<>();
            NAME.matcher(cell).results().forEach(m -> names.add(m.group(1)));
            Set<String> declared = new TreeSet<>();
            Arrays.stream(method.getMethod().getParameters()).filter(p -> p.isAnnotationPresent(RequestParam.class)).forEach(p -> {
                String name = AnnotatedElementUtils.findMergedAnnotation(p, RequestParam.class).value();
                declared.add(name.isEmpty() ? p.getName() : name);
            });
            assertThat(names).as(route).isEqualTo(declared);
        });
        assertThat(registered.keySet()).containsAll(PARAMETERS_NOT_DECLARED);
    }

    // --- The description

    @Test
    @DisplayName("The description is one of OpenAPI 3.1, and has the routes of the core and no other")
    void theDescriptionHasTheRoutes() {
        assertThat(API.errors()).isEmpty();
        Set<String> expected = new TreeSet<>(registered().keySet());
        expected.removeAll(NOT_LISTED.keySet());
        assertThat(API.routes()).containsExactlyInAnyOrderElementsOf(expected);
        // Every reference in it leads somewhere, and the tests know every keyword.
        API.routes().forEach(route -> assertThat(API.parts(route)).as(route).isSubsetOf(API.all()));
        API.routes().forEach(API::requestParts);
        assertThat(API.open()).as("where a field more would not be noticed").isEmpty();
    }

    @Test
    @DisplayName("Each route has the parameters that its method declares; those that read them from the request are asked with each")
    void theDescriptionHasTheParameters() throws Exception {
        Map<String, HandlerMethod> registered = registered();
        for (String route : API.routes()) {
            Parameter[] declared = registered.get(route).getMethod().getParameters();
            Set<String> path = new TreeSet<>();
            Map<String, Boolean> query = new TreeMap<>();
            for (Parameter p : declared) {
                PathVariable variable = AnnotatedElementUtils.findMergedAnnotation(p, PathVariable.class);
                RequestParam parameter = AnnotatedElementUtils.findMergedAnnotation(p, RequestParam.class);
                if (variable != null) {
                    path.add(variable.value().isEmpty() ? p.getName() : variable.value());
                } else if (parameter != null) {
                    query.put(parameter.value().isEmpty() ? p.getName() : parameter.value(), parameter.required());
                }
            }
            assertThat(API.parameters(route, "path")).as(route).isEqualTo(path);
            if (PARAMETERS_NOT_DECLARED.contains(route)) {
                assertThat(query).as(route).isEmpty();
                assertThat(API.parameters(route, "query")).as(route).isNotEmpty();
            } else {
                assertThat(API.parameters(route, "query")).as(route).isEqualTo(query.keySet());
                query.forEach((name, required) -> assertThat(!required || API.required(route, name)).as(route + " needs " + name).isTrue());
            }
        }
    }

    @Test
    @DisplayName("Every part of the description is shown by the tests of a class, or is named here")
    void everyPartIsShown() throws Exception {
        List<ShowsApi> all = new ArrayList<>();
        var classes = new CachingMetadataReaderFactory(context);
        for (Resource r : context.getResources("classpath*:io/identivyr/app/core/**/*IT.class")) {
            var metadata = classes.getMetadataReader(r).getAnnotationMetadata();
            if (metadata.isAnnotated(ShowsApi.class.getName())) {
                all.add(Class.forName(metadata.getClassName(), false, getClass().getClassLoader()).getAnnotation(ShowsApi.class));
            }
        }
        assertThat(Shown.byNobody(API, all)).containsExactlyInAnyOrderElementsOf(
                SHOWN_BY_NO_TEST.values().stream().flatMap(List::stream).toList());
    }

    @Test
    @DisplayName("Without a token, without the role and without the database: every administration route answers as described")
    void whatEveryRouteRefuses() throws Exception {
        String admin = ISSUER.adminToken();
        String nobody = ISSUER.token(c -> c.claim("resource_access", Map.of()));
        List<String> routes = API.routes().stream().filter(r -> r.contains(" /api/") && !r.equals(FOR_ANYBODY)).toList();
        for (String route : routes) {
            assertThat(ask(route, null)).as(route).isEqualTo(401);
            assertThat(ask(route, nobody)).as(route).isEqualTo(403);
        }
        DB.superuser("ALTER SCHEMA identivyr RENAME TO hidden");
        try {
            for (String route : routes) {
                // The history has no authoritative source here, but even "there is nobody" waits for its record in the ledger.
                if (!route.startsWith("POST /api/v1/admin/access/")) { // the question comes before the database: AccessApiIT asks a good one
                    assertThat(ask(route, admin)).as(route).isEqualTo(503);
                }
            }
        } finally {
            DB.superuser("ALTER SCHEMA hidden RENAME TO identivyr");
        }
    }

    @Test
    @DisplayName("SR-005, SR-006: every registered route of the administration names its roles; a new one that names none fails here")
    void everyRouteNamesItsRoles() {
        Set<String> registered = new TreeSet<>(registered().keySet());
        registered.removeIf(route -> !route.contains(" /api/"));
        assertThat(registered.remove(FOR_ANYBODY)).isTrue();
        assertThat(AdminRoutes.ALL.stream().map(r -> r.method() + " " + r.path())).containsExactlyInAnyOrderElementsOf(registered);
        assertThat(Stream.of(FOR_EVERY_ROLE, FOR_THE_AUDITOR, TO_ACT, TO_READ).flatMap(Set::stream))
                .containsExactlyInAnyOrderElementsOf(registered);
    }

    @Test
    @DisplayName("SR-005, SR-006: every route with every combination of the four roles, permitted and refused")
    void whatEachRoleMayDo() throws Exception {
        for (int combination = 0; combination < 1 << ROLES.size(); combination++) {
            Set<String> held = new TreeSet<>();
            for (int i = 0; i < ROLES.size(); i++) {
                if ((combination & 1 << i) != 0) {
                    held.add(ROLES.get(i));
                }
            }
            String token = ISSUER.tokenWithRoles(held.toArray(String[]::new));
            boolean admin = held.contains("platform-admin");
            boolean auditor = held.contains("platform-auditor");
            boolean operator = held.contains("platform-operator");
            assertThat(ask(FOR_ANYBODY, token)).as("with " + held).isEqualTo(200);
            for (String route : API.routes().stream().filter(r -> r.contains(" /api/") && !r.equals(FOR_ANYBODY)).toList()) {
                boolean permitted = FOR_EVERY_ROLE.contains(route) ? !held.isEmpty()
                        : FOR_THE_AUDITOR.contains(route) ? auditor || admin
                        : TO_ACT.contains(route) ? (operator || admin) && !auditor
                        : operator || admin || held.contains("platform-viewer");
                int status = ask(route, token);
                if (permitted) {
                    assertThat(status).as(route + " with " + held).isNotIn(401, 403);
                } else {
                    assertThat(status).as(route + " with " + held).isEqualTo(403);
                }
            }
        }
    }

    @Test
    @DisplayName("SR-005: a method that a listed route does not have is refused, whatever the roles")
    void otherMethodsOfTheRoutes() throws Exception {
        String everything = ISSUER.tokenWithRoles("platform-viewer", "platform-operator", "platform-admin");
        List<String> routes = API.routes().stream().filter(r -> r.contains(" /api/")).toList();
        for (String path : routes.stream().map(r -> r.split(" ")[1]).distinct().toList()) {
            for (String method : List.of("GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS")) {
                String route = method + " " + path;
                if (route.equals("HEAD " + FOR_ANYBODY.split(" ")[1])) {
                    assertThat(ask(route, null)).as(route).isEqualTo(200);
                } else if (!routes.contains(route)) {
                    assertThat(ask(route, everything)).as(route).isEqualTo(403);
                    assertThat(ask(route, ISSUER.tokenWithRoles("platform-auditor"))).as(route).isEqualTo(403);
                }
            }
        }
    }

    @Test
    @DisplayName("Each parameter in the description is read: it takes the values that its schema permits, at the limits too, and nothing else")
    void everyParameterIsRead() throws Exception {
        String admin = ISSUER.adminToken();
        for (String route : API.routes().stream().filter(r -> r.contains(" /api/")).toList()) {
            Set<String> names = new TreeSet<>(API.parameters(route, "query"));
            names.addAll(API.parameters(route, "path"));
            if (names.isEmpty() && API.statuses(route).contains(400) && route.startsWith("GET ")) {
                assertThat(ask(route, admin, Map.of("unknown", "1"))).as(route).isEqualTo(400);
            }
            for (String name : names) {
                String as = route + " " + name;
                JsonNode schema = API.parameter(route, name);
                assertThat(ask(route, admin, Map.of(name, ANY_TEXT.contains(name) ? "" : "Not_Valid"))).as(as).isEqualTo(400);
                for (JsonNode value : schema.path("enum")) {
                    assertThat(ask(route, admin, Map.of(name, value.asString()))).as(as + " " + value)
                            .isEqualTo(route.endsWith("/neighbours") ? 404 : 200); // here there is no such object: NeighbourApiIT has one
                }
                if (schema.path("type").asString("").equals("integer")) {
                    BigInteger least = schema.get("minimum").bigIntegerValue();
                    BigInteger most = schema.get("maximum").bigIntegerValue();
                    // Half of a pair: ChainVerifier wants the hash too.
                    Map<String, String> with = name.equals("checkpointSequence") ? Map.of("checkpointHash", "0".repeat(64)) : Map.of();
                    for (BigInteger good : List.of(least, most)) {
                        assertThat(ask(route, admin, with(with, name, good))).as(as + " " + good).isIn(200, 404);
                    }
                    assertThat(ask(route, admin, with(with, name, least.subtract(BigInteger.ONE)))).as(as).isEqualTo(400);
                    assertThat(ask(route, admin, with(with, name, most.add(BigInteger.ONE)))).as(as).isEqualTo(400);
                }
            }
        }
    }

    private static Map<String, String> with(Map<String, String> values, String name, Object value) {
        Map<String, String> out = new TreeMap<>(values);
        out.put(name, value.toString());
        return out;
    }

    @Test
    @DisplayName("The names in the description are those of the code")
    void theNamesAreThoseOfTheCode() throws Exception {
        Map<String, Set<String>> described = API.enumerations();
        assertThat(described.keySet()).containsExactlyInAnyOrderElementsOf(Stream.concat(NAMES.keySet().stream(), WRITTEN_AS_TEXT.stream()).toList());
        for (var e : NAMES.entrySet()) {
            Set<String> values = new TreeSet<>();
            for (String type : e.getValue().split(" ")) {
                for (Object constant : Class.forName("io.identivyr." + type).getEnumConstants()) {
                    values.add(constant.toString());
                }
            }
            if (values.remove("NEW")) {
                values.add("OPENED"); // GovernanceHistory writes it so
            }
            if (e.getKey().equals("Problem")) {
                values.remove("MISSING"); // a schema of its own: it is about an approval, not about what is there
            }
            assertThat(described.get(e.getKey())).as(e.getKey()).isEqualTo(values);
        }
    }

    @Test
    @DisplayName("The verifier's routes, for who has no certificate of theirs and without the database")
    void whatTheVerifiersRoutesRefuse() throws Exception {
        String answers = "{\"askedAt\":\"2026-01-01T00:00:00Z\",\"finishedAt\":\"2026-01-01T00:00:00Z\",\"answers\":[]}";
        for (String route : List.of("GET /service/v1/access-reviews", "PUT /service/v1/access-reviews/" + OPERATION)) {
            assertThat(service(route, answers, "other")).as(route).isEqualTo(401);
            assertThat(service(route, answers, "read-plane")).as(route).isEqualTo(403);
            DB.superuser("ALTER SCHEMA identivyr RENAME TO hidden");
            try {
                assertThat(service(route, answers, "verifier")).as(route).isEqualTo(503);
            } finally {
                DB.superuser("ALTER SCHEMA hidden RENAME TO identivyr");
            }
        }
    }

    @Test
    @DisplayName("Before the first discovery every answer says that nothing is known yet")
    void beforeTheFirstDiscovery() throws Exception {
        String admin = ISSUER.adminToken();
        DB.resetLedger();
        assertThat(ask("GET /api/v1/admin/ledger/verification", admin)).isEqualTo(200);
        String unnamed = ISSUER.token(c -> c.claim("preferred_username", null).claim("auth_time", null));
        assertThat(ask("GET /api/v1/admin/session", unnamed)).isEqualTo(200);
        for (String route : List.of("projection/sources", "projection/sources/cluster", "projection/sources/cluster/objects",
                "projection/sources/cluster/relationships", "identity/summary", "identity/inventory", "audit-events")) {
            assertThat(ask("GET /api/v1/admin/" + route, admin)).as(route).isEqualTo(200);
        }
        // A system of which there is no source: the list says that nothing was read, and is not an empty answer.
        assertThat(ask("GET /api/v1/admin/access/credentials", admin, Map.of("system", "postgresql"))).isEqualTo(200);
        for (String route : List.of("projection/sources/nowhere", "projection/sources/nowhere/objects", "projection/sources/nowhere/relationships")) {
            assertThat(ask("GET /api/v1/admin/" + route, admin)).as(route).isEqualTo(404);
        }
        String neighbours = "GET /api/v1/admin/projection/sources/{source}/neighbours";
        for (String source : List.of("nowhere", "cluster")) {
            assertThat(ask(neighbours, admin, Map.of("source", source))).as(source).isEqualTo(404);
        }
        // Its own limit, below that of the lists: here a list may have 500 entries.
        assertThat(ask(neighbours, admin, Map.of("limit", "200"))).isEqualTo(404);
        assertThat(ask(neighbours, admin, Map.of("limit", "201"))).isEqualTo(400);
    }

    @Test
    @DisplayName("Who accepts no JSON gets 406 and no body, not a refusal")
    void onlyJson() throws Exception {
        String admin = ISSUER.adminToken();
        for (String route : List.of("session", "audit-events", "ledger/verification", "projection/sources", "projection/sources/{source}",
                "projection/sources/{source}/objects", "projection/sources/{source}/relationships", "identity/summary", "identity/inventory",
                "governance/findings", "governance/evaluations/latest", "governance/evaluations", "governance/attempts", "governance/changes",
                "access/credentials", "governance/non-human-identities")) {
            assertThat(ask("GET /api/v1/admin/" + route, admin, Map.of(), "application/xml")).as(route).isEqualTo(406);
        }
    }

    /** What each parameter is in a request that would be answered if the thing it names were there. */
    private static Map<String, String> sample(String route) {
        Map<String, String> out = new TreeMap<>(Map.of("source", "cluster", "sequence", "1", "operation", OPERATION, "run", OPERATION, "id", FINDING,
                "finding", FINDING, "type", "k8s.cluster-role", "nativeId", "x"));
        if (route.endsWith("/identity/identity") || route.endsWith("/identity/history")) {
            out.put("id", IdentityId.of("cluster", "k8s.cluster-role", "x"));
        }
        return out;
    }

    private int ask(String route, String token) throws Exception {
        return ask(route, token, Map.of());
    }

    /** The status of a request with every mandatory parameter and a body; {@code other} are more parameters, or other values. */
    private int ask(String route, String token, Map<String, String> other) throws Exception {
        return ask(route, token, other, "*/*");
    }

    private int ask(String route, String token, Map<String, String> other, String accept) throws Exception {
        Map<String, String> values = sample(route);
        values.putAll(other);
        String[] parts = route.split(" ");
        String path = parts[1];
        List<String> query = new ArrayList<>();
        for (var v : values.entrySet()) {
            String value = URLEncoder.encode(v.getValue(), StandardCharsets.UTF_8);
            path = path.replace("{" + v.getKey() + "}", value);
            if (other.containsKey(v.getKey()) && !parts[1].contains("{" + v.getKey() + "}")
                    || API.routes().contains(route) && API.required(route, v.getKey()) && API.parameters(route, "query").contains(v.getKey())) {
                query.add(v.getKey() + "=" + value);
            }
        }
        String body = path.endsWith("/remediations") ? "{\"finding\":\"" + FINDING + "\"}" : "{}";
        var request = HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + port + path + (query.isEmpty() ? "" : "?" + String.join("&", query))))
                .header("Content-Type", "application/json").header("Accept", accept)
                .method(parts[0], parts[0].equals("GET") ? BodyPublishers.noBody() : BodyPublishers.ofString(body));
        if (token != null) {
            request.header("Authorization", "Bearer " + token);
        }
        return HTTP.send(request.build(), BodyHandlers.discarding()).statusCode();
    }

    private int service(String route, String body, String peer) throws Exception {
        Store certificate = pki.issue("spiffe://identivyr.lab/" + peer, Usage.CLIENT);
        String[] parts = route.split(" ");
        try (HttpClient client = HttpClient.newBuilder().sslContext(ServiceTls.clientContext(certificate.path(), certificate.password(),
                pki.truststore().path(), pki.truststore().password(), "spiffe://identivyr.lab/core")).version(HttpClient.Version.HTTP_1_1).build()) {
            return client.send(HttpRequest.newBuilder(URI.create("https://127.0.0.1:" + listener.localPort() + parts[1]))
                    .header("Content-Type", "application/json")
                    .method(parts[0], parts[0].equals("GET") ? BodyPublishers.noBody() : BodyPublishers.ofString(body)).build(),
                    BodyHandlers.discarding()).statusCode();
        }
    }

    // --- The page and the code

    /** Method and path to the parameters, as the tables write them. */
    private static Map<String, String> documented() throws Exception {
        Map<String, String> out = new TreeMap<>();
        ROW.matcher(Files.readString(PAGE)).results().forEach(m -> assertThat(out.put(m.group(1), m.group(2))).as("twice: " + m.group(1)).isNull());
        return out;
    }

    private Map<String, HandlerMethod> registered() {
        Map<String, HandlerMethod> out = new TreeMap<>();
        context.getBeansOfType(RequestMappingInfoHandlerMapping.class).values().forEach(mapping -> mapping.getHandlerMethods().forEach((info, method) -> {
            Set<String> methods = new TreeSet<>();
            info.getMethodsCondition().getMethods().forEach(m -> methods.add(m.name()));
            for (String path : info.getPatternValues()) {
                (methods.isEmpty() ? Set.of("ANY") : methods).forEach(m -> out.putIfAbsent(m + " " + path, method));
            }
        }));
        return out;
    }
}
