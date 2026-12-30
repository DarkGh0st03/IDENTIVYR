package io.identivyr.app.core.projection;

import static io.identivyr.app.core.projection.ProjectionLab.grant;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.identivyr.app.core.api.GovernanceController;
import io.identivyr.app.core.governance.GovernanceEvaluate;
import io.identivyr.app.core.governance.GovernanceEvaluator;
import io.identivyr.app.core.governance.GovernanceHistory;
import io.identivyr.app.core.governance.GovernanceReader;
import io.identivyr.app.core.governance.GovernanceReader.Owners;
import io.identivyr.app.core.governance.GovernanceReader.OwnersFilter;
import io.identivyr.app.core.governance.HistoryOfBefore;
import io.identivyr.app.core.governance.OwnersReport;
import io.identivyr.app.core.governance.ShortSighted;
import io.identivyr.app.core.observation.ObservationIngestProperties.Grant;
import io.identivyr.app.core.persistence.PlatformTestDatabase;
import io.identivyr.app.core.projection.GovernanceEvaluatorIT.Enterprise;
import io.identivyr.app.core.projection.ProjectionLab.Run;
import io.identivyr.app.core.security.LocalIssuer;
import io.identivyr.testsupport.api.ShowsApi;
import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.sql.Connection;
import java.sql.Statement;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.TreeMap;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;
import java.util.function.Predicate;
import java.util.regex.Pattern;
import java.util.stream.Collectors;
import java.util.stream.IntStream;
import java.util.stream.Stream;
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
import tools.jackson.databind.node.ArrayNode;
import tools.jackson.databind.node.ObjectNode;

/**
 * The non-human identities and who is declared to answer for them (UIR-003), through HTTP and the real store: what {@code governance-evaluate}
 * saves is compared field by field with what {@code owners-report} writes of the same evidence and declarations.
 */
@ShowsApi(value = "GET /api/v1/admin/governance/non-human-identities", also = "GET /api/v1/admin/governance/non-human-identities 4*",
        except = {"EvaluationAttempt/properties/evaluation as integer", // of an attempt that was recorded: GovernanceApiIT
                "* 429"}) // RequestLimitsIT
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
@DirtiesContext
class NonHumanIdentitiesApiIT {

    private static final String PATH = GovernanceController.NON_HUMAN_IDENTITIES_PATH;
    private static final LocalIssuer ISSUER = new LocalIssuer();
    private static final PlatformTestDatabase DB = PlatformTestDatabase.dedicated();
    private static final JsonMapper JSON = JsonMapper.builder().build();
    private static final Pattern SNAKE = Pattern.compile("_([a-z])");
    private static final String EMPTY = "SET session_replication_role = replica; DELETE FROM identivyr.governance_owner_entry; "
            + "DELETE FROM identivyr.governance_owner_register; DELETE FROM identivyr.governance_finding_event; DELETE FROM identivyr.governance_evaluation";
    /** Everything that says who answers for what: the only place where the owners are saved. */
    private static final String SAVED = "SELECT (SELECT string_agg(r::text, E'\\n') FROM identivyr.governance_owner_register r) || E'\\n' || "
            + "(SELECT string_agg(e::text, E'\\n' ORDER BY ordinal) FROM identivyr.governance_owner_entry e)";
    private static final Map<String, String> PROPERTIES = properties();

    private final HttpClient http = HttpClient.newHttpClient();
    @Value("${local.server.port}")
    private int port;
    @Autowired
    private JdbcCurrentStateProjection projection;
    @TempDir
    private Path directory;
    private Enterprise x;

    // --- The sources -----------------------------------------------------------------------------

    private static Grant grants(String type) {
        return switch (type) {
            case "kubernetes" -> grant(GovernanceEvaluatorIT.NS, List.of("k8s.service-account", "k8s.role-binding", "k8s.binding-subject"), List.of("k8s.has-subject"));
            case "postgresql" -> grant("cluster", List.of("pg.role"), List.of());
            case "active-directory" -> grant(GovernanceEvaluatorIT.OU, List.of("ad.user", "ad.computer", "ad.group"), List.of());
            default -> grant("source", List.of("hr.employee"), List.of());
        };
    }

    private static Map<String, String> types() {
        Map<String, String> out = new LinkedHashMap<>();
        out.put("hr", "hr-csv");
        out.put("ad", "active-directory");
        out.put("k8s", "kubernetes");
        out.put("pg", "postgresql");
        out.put("pg-other", "postgresql"); // the declarations do not name it
        return out;
    }

    /** For the core and for the commands: what is configured is the same. */
    private static Map<String, String> properties() {
        Map<String, String> out = new LinkedHashMap<>();
        String client = "identivyr.observation-ingest.clients[0].";
        out.put(client + "identity", ProjectionLab.PEER);
        int i = 0;
        for (var e : types().entrySet()) {
            String p = client + "connector-instances[" + i++ + "].";
            Map.of("id", e.getKey() + "-1", "source", e.getKey(), "connector-type", e.getValue(), "modes[0]", "FULL", "capabilities[0]", "FULL_DISCOVERY",
                    "source-identity", e.getKey()).forEach((k, v) -> out.put(p + k, v));
            Grant g = grants(e.getValue());
            Map.of("partitions", g.partitions(), "object-types", g.objectTypes(), "relationship-types", g.relationshipTypes())
                    .forEach((k, v) -> IntStream.range(0, v.size()).forEach(n -> out.put(p + "grants[0]." + k + "[" + n + "]", v.get(n))));
        }
        return out;
    }

    @DynamicPropertySource
    static void configure(DynamicPropertyRegistry registry) {
        DB.register(registry);
        registry.add("identivyr.security.admin-oidc.issuer-uri", ISSUER::issuer);
        registry.add("identivyr.security.admin-oidc.jwk-set-uri", ISSUER::jwkSetUri);
        PROPERTIES.forEach((k, v) -> registry.add(k, () -> v));
    }

    @AfterAll
    static void stop() {
        ISSUER.close();
        DB.close();
    }

    /** Every outcome of G02, the login role of a person, names with characters that mean something elsewhere, and one without a name. */
    @BeforeEach
    void anEnterprise() {
        DB.superuser(EMPTY);
        x = GovernanceEvaluatorIT.divergent(new Enterprise(new ProjectionLab(DB), "hr", "ad", "k8s"));
        types().forEach((source, type) -> x.lab.configure(source, source + "-1", type, source, grants(type)));
        x.user("svc-maybe", "-", "has_service_principal_name", "-");
        x.serviceAccount("sa-rate", "name", "Rate_100%").serviceAccount("sa-rates", "name", "ratex100x").serviceAccount("sa-dark", "name", "-");
        x.serviceAccount("sa-gone").owner("k8s", "k8s.service-account", "a", "sa-gone", "E1");
        x.owner("k8s", "k8s.service-account", "nowhere", "sa-typo", "E1").owner("k8s", "k8s.service-account", "nowhere", "sa-typo-2", "E1").owner("ad", "ad.user", "", "login-u-active", "E1");
        x.owner("pg", "pg.role", "", "app", "E3");
        x.databaseServers = new ArrayList<>(List.of(Map.of("source", "pg", "personalRoles", List.of(Map.of("name", "ann", "person", "E1"), "left"))));
        discover();
        x.serviceAccounts.remove("sa-gone");
        discover();
    }

    private void discover() {
        x.lab.now = Instant.now();
        for (Run run : List.of(x.hrRun(), x.adRun(), x.k8sRun(), database("pg"), database("pg-other"))) {
            assertThat(run.publish()).isEqualTo("PUBLISHED");
        }
    }

    private Run database(String source) {
        Run run = x.lab.run(source);
        Map.of("1", "app", "2", "ann", "3", "group").forEach((oid, name) -> run.observed("cluster", "pg.role", oid,
                Map.of("name", name, "can_login", Boolean.toString(!name.equals("group")), "predefined", "false")));
        return run;
    }

    // --- The commands ------------------------------------------------------------------------------

    private String[] arguments(String... more) {
        List<String> args = new ArrayList<>(List.of("--spring.datasource.url=" + DB.jdbcUrl(), "--spring.datasource.username=identivyr_app",
                "--spring.datasource.password=" + DB.appPassword(), "--spring.datasource.hikari.data-source-properties.sslrootcert="
                + PlatformTestDatabase.CERTIFICATE.file(), "--identivyr.identity.authoritative-source=hr", "--identivyr.identity.laboratory=true"));
        PROPERTIES.forEach((k, v) -> args.add("--" + k + "=" + v));
        args.addAll(List.of(more));
        return args.toArray(String[]::new);
    }

    /** The file that {@link Enterprise#declarations} stands for. */
    private String declarations() throws Exception {
        Map<String, Object> d = new LinkedHashMap<>(Map.of("schema", "identivyr.governance-declarations/v1", "id", "it", "version", 7, "people", "hr",
                "directories", List.of("ad"), "clusters", List.of("k8s"), "nonHumanOwners", x.owners, "roleBindings", x.approved, "privilegedGroups", List.of()));
        d.put("exceptions", x.exceptions);
        d.put("databaseServers", x.databaseServers);
        if (!x.rules.isEmpty()) {
            d.put("rules", x.rules);
        }
        return Files.write(directory.resolve("declarations.json"), JSON.writeValueAsBytes(d)).toString();
    }

    private int governanceEvaluate(String... more) throws Exception {
        return GovernanceEvaluate.run(arguments(more), Map.of("IDENTIVYR_GOVERNANCE_DECLARATIONS", declarations()));
    }

    /** The document of the command, with the names written as an API writes them: by rule, not by the table of the code. */
    private JsonNode ownersReport() throws Exception {
        Path file = directory.resolve("owners.json");
        assertThat(OwnersReport.run(arguments(), Map.of("IDENTIVYR_GOVERNANCE_DECLARATIONS", declarations(), "IDENTIVYR_OWNERS_REPORT", file.toString()))).isZero();
        return renamed(JSON.readTree(Files.readAllBytes(file)));
    }

    private static JsonNode renamed(JsonNode node) {
        if (node.isArray()) {
            ArrayNode out = JSON.createArrayNode();
            node.forEach(n -> out.add(renamed(n)));
            return out;
        }
        if (!node.isObject()) {
            return node;
        }
        ObjectNode out = JSON.createObjectNode();
        node.properties().forEach(e -> out.set(SNAKE.matcher(e.getKey()).replaceAll(m -> m.group(1).toUpperCase(java.util.Locale.ROOT)), renamed(e.getValue())));
        return out;
    }

    private void evaluate() throws Exception {
        evaluate(new GovernanceHistory(x.lab.dataSource));
    }

    /** With the projection of the application, whose configuration the epochs depend on. */
    private void evaluate(GovernanceHistory history) throws Exception {
        history.record(() -> new GovernanceEvaluator(projection, x.identity(), GovernanceEvaluatorIT.BOUNDS).evaluate(x.declarations()));
    }

    // --- The route ---------------------------------------------------------------------------------

    private HttpResponse<String> send(String method, String token, String accept, String... query) throws Exception {
        String q = Stream.of(query).map(p -> p.substring(0, p.indexOf('=') + 1)
                + URLEncoder.encode(p.substring(p.indexOf('=') + 1), StandardCharsets.UTF_8)).collect(Collectors.joining("&"));
        var builder = HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + port + PATH + (q.isEmpty() ? "" : "?" + q))).timeout(Duration.ofSeconds(30))
                .header("Accept", accept).method(method, HttpRequest.BodyPublishers.noBody());
        if (token != null) {
            builder.header("Authorization", "Bearer " + token);
        }
        return http.send(builder.build(), HttpResponse.BodyHandlers.ofString());
    }

    private int status(String... query) throws Exception {
        HttpResponse<String> r = send("GET", ISSUER.adminToken(), "application/json", query);
        assertThat(r.statusCode() == 200 || r.body().isEmpty()).as("an error has no body").isTrue();
        return r.statusCode();
    }

    private ObjectNode get(String... query) throws Exception {
        HttpResponse<String> r = send("GET", ISSUER.adminToken(), "application/json", query);
        assertThat(r.statusCode()).as(String.join("&", query)).isEqualTo(200);
        return (ObjectNode) JSON.readTree(r.body());
    }

    /** Every page of a list: the identities one after the other, and that the rest of each page is the same. */
    private List<JsonNode> all(int limit, String... query) throws Exception {
        List<JsonNode> out = new ArrayList<>();
        ObjectNode first = null;
        String cursor = null;
        do {
            ObjectNode page = get(Stream.concat(Stream.of(query), Stream.concat(Stream.of("limit=" + limit),
                    cursor == null ? Stream.of() : Stream.of("cursor=" + cursor))).toArray(String[]::new));
            JsonNode own = page.remove("identities");
            JsonNode next = page.remove("next");
            assertThat(own.size()).isLessThanOrEqualTo(limit);
            assertThat(next.isNull() || own.size() == limit).as("only the last page is short").isTrue();
            assertThat(cursor != null && own.isEmpty()).as("no empty last page").isFalse();
            own.forEach(out::add);
            first = first == null ? page : first;
            assertThat(page).isEqualTo(first);
            cursor = next.isNull() ? null : next.asString();
        } while (cursor != null);
        assertThat(first.get("matching").asInt()).isEqualTo(out.size());
        return out;
    }

    private static List<JsonNode> where(JsonNode list, Predicate<JsonNode> wanted) {
        return list.valueStream().filter(wanted).toList();
    }

    private static List<String> ids(List<JsonNode> identities) {
        return identities.stream().map(i -> i.get("id").asString()).toList();
    }

    private static List<String> standing(JsonNode page) {
        return page.at("/register/standing").valueStream().map(JsonNode::asString).toList();
    }

    private static long head() {
        return Long.parseLong(DB.superuser("SELECT last_sequence FROM identivyr.ledger_head"));
    }

    private static List<String> events(long after) {
        return DB.superuser("SELECT coalesce(string_agg(event_type || ' ' || outcome || ' ' || coalesce(target_id, '') || ' ' || payload::text, E'\\n' "
                + "ORDER BY sequence), '') FROM identivyr.ledger_event WHERE sequence > " + after).lines().toList();
    }

    @Test
    @DisplayName("After governance-evaluate the list says what owners-report writes, row by row and in its order, whatever the page")
    void theSameAsTheCommand() throws Exception {
        assertThat(governanceEvaluate()).isZero();
        // One violation is accepted, and a discovery is on its way.
        JsonNode finding = JSON.readTree(DB.superuser("SELECT json_build_object('key', finding_key, 'condition', condition) FROM identivyr.governance_finding "
                + "WHERE object_id = 'sa-left' AND rule = 'G02'"));
        x.exceptions.add(Map.of("findingKey", finding.get("key").asString(), "condition", finding.get("condition").asString(), "reason", "r", "approvedBy", "a",
                "expiresAt", Instant.now().plus(5, ChronoUnit.DAYS).truncatedTo(ChronoUnit.SECONDS).toString()));
        Run waiting = x.adRun().delivered();
        assertThat(governanceEvaluate()).isZero();
        JsonNode command = ownersReport();
        assertThat(waiting.complete().status()).isEqualTo("PUBLISHED");
        for (int limit : new int[] {1, 4, 200}) {
            assertThat(all(limit)).as("by " + limit).isEqualTo(command.get("identities").valueStream().toList());
        }
        JsonNode page = get();
        for (String same : List.of("sources", "sourcesNotDeclared", "counts")) {
            assertThat(page.get("register").get(same)).as(same).isEqualTo(command.get(same));
        }
        assertThat(page.get("register").get("declarations").get("digest")).isEqualTo(command.get("declarations").get("digest"));
        assertThat(page.get("register").get("evaluation").asInt()).isEqualTo(2);
        assertThat(standing(page)).containsExactly("sources-changed-since");
        Map<String, Long> without = command.get("declarationsWithoutIdentity").valueStream()
                .collect(Collectors.groupingBy(d -> d.get("source").asString() + " " + d.get("reason").asString(), TreeMap::new, Collectors.counting()));
        assertThat(page.get("register").get("declarationsWithoutIdentity").valueStream()
                .map(d -> d.get("source").asString() + " " + d.get("reason").asString() + " " + d.get("count").asLong()))
                .containsExactlyElementsOf(without.entrySet().stream().map(e -> e.getKey() + " " + e.getValue()).toList());
        List<String> said = page.get("limits").valueStream().map(JsonNode::asString).toList();
        List<String> commands = command.get("limits").valueStream().map(JsonNode::asString).toList();
        assertThat(said).startsWith(commands.subList(0, commands.size() - 1).toArray(String[]::new)).doesNotContain(commands.getLast()).hasSize(commands.size() + 2);

        // The list is not the same by being empty.
        assertThat(command.get("identities").valueStream().map(i -> i.get("outcome").asString()).distinct())
                .containsExactlyInAnyOrder("violation", "compliant", "absent", "not-applicable", "not-evaluable");
        assertThat(without).hasSizeGreaterThanOrEqualTo(3).containsValue(2L);
        assertThat(where(command.get("identities"), i -> !i.get("acceptedUntil").isNull())).hasSize(1);
        assertThat(where(command.get("identities"), i -> i.get("declaredPerson").asString("").equals("E1"))).hasSize(1);
        assertThat(page.toString()).as("a declaration without an identity is only counted").doesNotContain("sa-typo", "nowhere");
    }

    @Test
    @DisplayName("Each filter gives the rows that have the value, in order, and together they narrow")
    void filters() throws Exception {
        evaluate();
        JsonNode rows = get("limit=200").get("identities");
        Map<String, Map<String, Predicate<JsonNode>>> filters = new LinkedHashMap<>();
        for (String field : List.of("source", "type", "outcome")) {
            filters.put(field, rows.valueStream().map(r -> r.get(field).asString()).distinct().collect(Collectors.toMap(v -> v, v -> r -> r.get(field).asString().equals(v))));
        }
        Predicate<JsonNode> declared = r -> !r.get("declaredOwner").isNull() || !r.get("declaredPerson").isNull();
        filters.put("owner", Map.of("declared", declared, "not-declared", declared.negate()));
        for (var f : filters.entrySet()) {
            int seen = 0;
            for (var v : f.getValue().entrySet()) {
                List<JsonNode> expected = where(rows, v.getValue());
                assertThat(expected).as("nothing to filter: " + v.getKey()).isNotEmpty();
                assertThat(all(2, f.getKey() + "=" + v.getKey())).as(f.getKey() + " " + v.getKey()).isEqualTo(expected);
                seen += expected.size();
            }
            assertThat(seen).as("every row has one of the values of " + f.getKey()).isEqualTo(rows.size());
        }
        assertThat(ids(all(9, "source=pg", "owner=declared"))).as("the role of a person too").containsExactlyInAnyOrder("1", "2");
        assertThat(ids(all(9, "source=k8s", "outcome=violation", "owner=declared"))).containsExactly("sa-left");
        assertThat(ids(all(9, "type=pg.role", "outcome=violation", "source=k8s"))).isEmpty();
        assertThat(get("source=nowhere").get("matching").asInt()).isZero();
        assertThat(get("source=k8s").get("register")).as("of the whole register, whatever is asked").isEqualTo(get().get("register"));

        assertThat(ids(all(1, "name=RATE"))).as("a part, in any case").containsExactlyInAnyOrder("sa-rate", "sa-rates");
        assertThat(ids(all(9, "name=100%"))).as("not a pattern").containsExactly("sa-rate");
        assertThat(ids(all(9, "name=rate_"))).containsExactly("sa-rate");
        assertThat(ids(all(9, "name=%"))).containsExactly("sa-rate");
        assertThat(ids(all(9, "name=ann"))).containsExactly("2");
        assertThat(all(9, "name=E1")).as("the name of an identity, not of who answers").isEmpty();
        assertThat(all(9, "name=" + "x".repeat(256))).isEmpty();
        assertThat(where(rows, r -> r.get("name").asString().isEmpty())).singleElement().satisfies(r -> assertThat(r.get("id").asString()).isEqualTo("sa-dark"));
    }

    @Test
    @DisplayName("With the rule disabled the identities are there, not judged")
    void notJudged() throws Exception {
        x.rules.add(Map.of("rule", "G02", "enabled", false, "reason", "r", "approvedBy", "a"));
        evaluate();
        assertThat(get("outcome=not-judged").get("matching")).isEqualTo(get().get("matching"));
        assertThat(get("limit=200").get("identities")).isNotEmpty().allMatch(i -> i.get("outcome").isNull());
        assertThat(all(9, "outcome=compliant")).isEmpty();
        assertThat(ids(all(9, "source=pg", "owner=declared"))).containsExactlyInAnyOrder("1", "2");
    }

    // --- Of when it is ------------------------------------------------------------------------------

    @Test
    @DisplayName("Without a saved register the list is null and not empty, evaluated or not")
    void nothingSaved() throws Exception {
        for (int evaluations = 0; evaluations < 2; evaluations++) {
            JsonNode page = get("source=k8s");
            assertThat(page.get("evaluation").isNull()).isEqualTo(evaluations == 0);
            for (String unknown : List.of("register", "matching", "identities", "next")) {
                assertThat(page.has(unknown)).isTrue();
                assertThat(page.get(unknown).isNull()).as(unknown).isTrue();
            }
            assertThat(page.get("limits")).isNotEmpty();
            evaluate(HistoryOfBefore.on(x.lab.dataSource));
        }
    }

    @Test
    @DisplayName("A source read again, an evaluation of an earlier build and an attempt that failed are each said, and the register stays as it was")
    void notOfNow() throws Exception {
        evaluate();
        JsonNode before = get();
        assertThat(standing(before)).containsExactly("current");
        assertThat(before.at("/register/laterAttempt").isNull()).isTrue();
        x.lab.now = Instant.now();
        assertThat(database("pg").publish()).isEqualTo("PUBLISHED");
        assertThat(standing(get())).containsExactly("sources-changed-since");
        assertThat(get().at("/register/sourcesChangedSince").valueStream().map(JsonNode::asString)).containsExactly("pg");

        evaluate(HistoryOfBefore.on(x.lab.dataSource));
        JsonNode page = get();
        assertThat(standing(page)).containsExactly("not-of-the-last-evaluation", "sources-changed-since");
        assertThat(page.at("/evaluation/sequence").asInt()).isEqualTo(2);
        assertThat(page.at("/register/evaluation").asInt()).isEqualTo(1);
        assertThat(page.at("/register/evaluatedAt")).isEqualTo(before.at("/register/evaluatedAt"));

        x.owners.clear();
        assertThat(GovernanceEvaluate.run(arguments(), Map.of())).isEqualTo(3);
        page = get();
        assertThat(standing(page)).containsExactly("not-of-the-last-evaluation", "sources-changed-since", "later-attempt-not-recorded");
        assertThat(page.at("/register/laterAttempt/state").asString()).isEqualTo("REFUSED");
        assertThat(page.at("/register/laterAttempt/reason").asString()).isEqualTo("declarations-file-not-configured");
        assertThat(page.get("identities")).isEqualTo(before.get("identities"));
        DB.superuser("SET session_replication_role = replica; DELETE FROM identivyr.ledger_event WHERE event_type = 'governance.evaluation_refused'");
        page = get();
        assertThat(standing(page)).contains("later-attempt-not-recorded");
        assertThat(page.at("/register/laterAttempt/state").asString()).as("nobody finished it").isEqualTo("OUTCOME_NOT_RECORDED");

        evaluate();
        page = get();
        assertThat(standing(page)).as("what failed before the last evaluation says nothing of it").containsExactly("current");
        assertThat(all(9, "owner=declared", "source=k8s")).as("nobody is declared any more").isEmpty();
    }

    @Test
    @DisplayName("When too much was recorded since, it is said that the attempts were not looked at")
    void attemptsNotKnown() throws Exception {
        evaluate();
        get();
        get();
        OwnersFilter any = new OwnersFilter(Optional.empty(), Optional.empty(), Optional.empty(), Optional.empty(), Optional.empty());
        for (int window : new int[] {1, 100}) {
            Owners owners = ShortSighted.reader(x.lab.dataSource, window).owners(any, 0, 1).owners().orElseThrow();
            assertThat(owners.attemptsKnown()).as("a window of " + window).isEqualTo(window == 100);
            assertThat(owners.attempt()).isEmpty();
        }
    }

    @Test
    @DisplayName("An evaluation that cannot save the register is not recorded, and leaves the one of before")
    void allOrNothing() throws Exception {
        evaluate();
        String saved = DB.superuser(SAVED);
        x.owners.clear();
        for (String broken : List.of("REVOKE INSERT ON identivyr.governance_owner_entry FROM identivyr_app;GRANT INSERT ON identivyr.governance_owner_entry TO identivyr_app",
                "REVOKE INSERT ON identivyr.ledger_event FROM identivyr_app;GRANT INSERT ON identivyr.ledger_event TO identivyr_app")) {
            DB.superuser(broken.split(";")[0]);
            try {
                assertThatThrownBy(this::evaluate).as(broken).isInstanceOf(Exception.class);
            } finally {
                DB.superuser(broken.split(";")[1]);
            }
            assertThat(DB.superuser(SAVED)).isEqualTo(saved);
            assertThat(DB.superuser("SELECT count(*) FROM identivyr.governance_evaluation")).isEqualTo("1");
        }
    }

    @Test
    @DisplayName("Who is taken out of the declarations leaves the register with the next evaluation that succeeds, and not before")
    void whoLeaves() throws Exception {
        x.employees.put("E-LEAVING", "active");
        x.owner("k8s", "k8s.service-account", "a", "sa-none", "E-LEAVING").owner("k8s", "k8s.service-account", "a", "sa-other-typo", "E-LEAVING");
        discover();
        assertThat(governanceEvaluate()).isZero();
        assertThat(DB.superuser(SAVED)).containsOnlyOnce("E-LEAVING").doesNotContain("sa-other-typo");
        assertThat(DB.superuser("SELECT count(*) FROM identivyr.governance_evaluation e WHERE e::text LIKE '%E-LEAVING%'")).as("the history has no owner who answers").isEqualTo("0");
        x.owners.removeIf(o -> o.toString().contains("E-LEAVING"));
        assertThat(governanceEvaluate(GovernanceCommand.RULE_WITHOUT_SOURCE)).as("an evaluation that fails").isEqualTo(3);
        assertThat(DB.superuser(SAVED)).contains("E-LEAVING");
        assertThat(standing(get())).containsExactly("later-attempt-not-recorded");
        assertThat(governanceEvaluate()).isZero();
        assertThat(DB.superuser(SAVED)).doesNotContain("E-LEAVING").contains("E1");
        assertThat(DB.superuser("SELECT count(*) || ' ' || (SELECT count(*) FROM identivyr.governance_owner_entry) - (SELECT entry_count FROM "
                + "identivyr.governance_owner_register) FROM identivyr.governance_owner_register")).as("one register, whole").isEqualTo("1 0");
    }

    @Test
    @DisplayName("Who reads while an evaluation replaces the register reads the whole one of before")
    void whileItIsReplaced() throws Exception {
        evaluate();
        GovernanceReader reader = new GovernanceReader(x.lab.dataSource, Clock.systemUTC());
        OwnersFilter any = new OwnersFilter(Optional.empty(), Optional.empty(), Optional.empty(), Optional.empty(), Optional.empty());
        Owners before = reader.owners(any, 0, 200).owners().orElseThrow();
        x.owners.clear();
        // The evaluation stops where the old register is deleted and the new one is written.
        DB.superuser("CREATE FUNCTION identivyr.stop_here() RETURNS trigger LANGUAGE plpgsql AS 'BEGIN PERFORM pg_advisory_xact_lock(4242); RETURN NULL; END'; "
                + "CREATE TRIGGER stop_here AFTER INSERT ON identivyr.governance_owner_entry FOR EACH STATEMENT EXECUTE FUNCTION identivyr.stop_here()");
        try (Connection holder = DB.app(); Statement s = holder.createStatement()) {
            holder.setAutoCommit(false);
            s.execute("SELECT pg_advisory_xact_lock(4242)");
            CompletableFuture<Void> evaluation = CompletableFuture.runAsync(() -> {
                try {
                    evaluate();
                } catch (Exception e) {
                    throw new IllegalStateException(e);
                }
            }, r -> new Thread(r).start());
            String waiting = "SELECT count(*) FROM pg_stat_activity WHERE wait_event_type = 'Lock' AND usename = 'identivyr_app'";
            for (int i = 0; i < 200 && DB.superuser(waiting).equals("0"); i++) {
                Thread.sleep(50);
            }
            assertThat(DB.superuser(waiting)).isEqualTo("1");
            Owners during = reader.owners(any, 0, 200).owners().orElseThrow();
            assertThat(during.entries()).isEqualTo(before.entries());
            assertThat(during.evaluation().sequence()).isEqualTo(1);
            holder.rollback();
            evaluation.get(60, TimeUnit.SECONDS);
        } finally {
            DB.superuser("DROP FUNCTION identivyr.stop_here() CASCADE");
        }
        assertThat(reader.owners(any, 0, 200).owners().orElseThrow().evaluation().sequence()).isEqualTo(2);
    }

    // --- Pages, refusals and records -----------------------------------------------------------------

    @Test
    @DisplayName("A cursor is good for its own list and until another evaluation is recorded: then 409 with no body")
    void cursors() throws Exception {
        evaluate();
        String cursor = get("limit=1", "source=k8s", "name=sa|x").path("next").asString("");
        assertThat(cursor).as("one page, no cursor").isEmpty();
        cursor = get("limit=1", "source=k8s").get("next").asString();
        for (List<String> other : List.of(List.of("source=ad"), List.<String>of(), List.of("source=k8s", "type=k8s.service-account"), List.of("source=k8s", "outcome=violation"),
                List.of("source=k8s", "owner=declared"), List.of("source=k8s", "name=sa"))) {
            assertThat(status(Stream.concat(other.stream(), Stream.of("cursor=" + cursor)).toArray(String[]::new))).as(other.toString()).isEqualTo(400);
        }
        assertThat(status("source=k8s", "limit=2", "cursor=" + cursor)).as("another size").isEqualTo(200);
        int dot = cursor.indexOf('.');
        for (String bad : List.of(cursor.substring(0, dot), cursor.substring(0, dot) + "." + "A".repeat(43), "A" + cursor.substring(1), cursor + "A", "x", ".")) {
            assertThat(status("source=k8s", "cursor=" + bad)).as(bad).isEqualTo(400);
        }
        evaluate();
        long before = head();
        assertThat(status("source=k8s", "cursor=" + cursor)).isEqualTo(409);
        assertThat(events(before)).singleElement().satisfies(e -> assertThat(e).startsWith("admin.governance.read FAILURE non-human-identities ")
                .contains("\"another-evaluation\""));
    }

    @Test
    @DisplayName("Without a token 401, without the role 403, another method 403; what is not a question of this list is 400")
    void refused() throws Exception {
        evaluate();
        String json = "application/json";
        assertThat(send("GET", null, json).statusCode()).isEqualTo(401);
        String viewer = ISSUER.token(c -> c.claim("resource_access", Map.of("identivyr-core-api", Map.of("roles", List.of("viewer")))));
        long before = head();
        assertThat(send("GET", viewer, json, "name=ann").statusCode()).isEqualTo(403);
        assertThat(events(before)).singleElement().satisfies(e -> assertThat(e).contains("admin.access.denied", PATH).doesNotContain("ann", "unmapped"));
        for (String method : List.of("POST", "PUT", "DELETE", "PATCH")) {
            before = head();
            assertThat(send(method, ISSUER.adminToken(), json).statusCode()).as(method).isEqualTo(403);
            assertThat(events(before).toString()).contains("admin.access.denied", "\"" + method + "\"");
        }
        for (List<String> bad : List.of(List.of("source=A"), List.of("source="), List.of("type=K8S"), List.of("outcome=open"), List.of("outcome=NOT_JUDGED"),
                List.of("owner=E1"), List.of("owner=true"), List.of("name="), List.of("name=" + "x".repeat(257)), List.of("limit=0"), List.of("limit=201"),
                List.of("person=E1"), List.of("source=ad", "source=k8s"), List.of("cursor="))) {
            assertThat(status(bad.toArray(String[]::new))).as(bad.toString()).isEqualTo(400);
        }
        HttpResponse<String> xml = send("GET", ISSUER.adminToken(), "application/xml");
        assertThat(xml.statusCode()).isEqualTo(406);
        assertThat(xml.body()).isEmpty();
    }

    @Test
    @DisplayName("Each read is recorded with the filters by name and no person or name that was asked for; what cannot be recorded or read is 503")
    void recorded() throws Exception {
        evaluate();
        long before = head();
        get("name=Ann", "source=pg");
        assertThat(events(before)).singleElement().satisfies(e -> assertThat(e).startsWith("admin.governance.read SUCCESS non-human-identities ")
                .contains("\"parameters\":[\"name\",\"source\"]", "\"returned\":1", "\"evaluation\":1", "\"register\":1").doesNotContainIgnoringCase("ann")
                .doesNotContain("E1", "\"pg\""));
        for (String broken : List.of("REVOKE INSERT ON identivyr.ledger_event FROM identivyr_app;GRANT INSERT ON identivyr.ledger_event TO identivyr_app",
                "ALTER TABLE identivyr.governance_owner_entry RENAME TO hidden;ALTER TABLE identivyr.hidden RENAME TO governance_owner_entry",
                "ALTER TABLE identivyr.governance_owner_register RENAME TO hidden;ALTER TABLE identivyr.hidden RENAME TO governance_owner_register")) {
            DB.superuser(broken.split(";")[0]);
            try {
                assertThat(status()).as(broken).isEqualTo(503);
            } finally {
                DB.superuser(broken.split(";")[1]);
            }
        }
        assertThat(status()).isEqualTo(200);
    }
}
