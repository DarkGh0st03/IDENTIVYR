package io.identivyr.app.core.projection;

import static io.identivyr.app.core.projection.ProjectionLab.grant;
import static org.assertj.core.api.Assertions.assertThat;

import io.identivyr.app.core.access.AccessEvaluationService;
import io.identivyr.app.core.access.CredentialsReport;
import io.identivyr.app.core.api.CredentialsController;
import io.identivyr.app.core.observation.ObservationIngestProperties.Grant;
import io.identivyr.app.core.persistence.PlatformTestDatabase;
import io.identivyr.app.core.security.LocalIssuer;
import io.identivyr.observation.CoverageStatus;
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
import java.time.Duration;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import java.util.UUID;
import java.util.concurrent.CompletableFuture;
import java.util.function.Predicate;
import java.util.regex.Pattern;
import java.util.stream.Collectors;
import java.util.stream.IntStream;
import java.util.stream.Stream;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.system.CapturedOutput;
import org.springframework.boot.test.system.OutputCaptureExtension;
import org.springframework.test.annotation.DirtiesContext;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;
import tools.jackson.databind.node.ArrayNode;
import tools.jackson.databind.node.ObjectNode;

/**
 * The list of the credentials through HTTP and the real store (UIR-004), compared field by field with the command {@code credentials-report}, which is
 * run on the same database: the list has a database of its own, so that both see the same sources.
 */
@ShowsApi(value = "GET /api/v1/admin/access/credentials", except = "CredentialNotRead/properties/* as absent", // no source at all: ApiRoutesIT
        also = "GET /api/v1/admin/access/credentials 4*")
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
@ExtendWith(OutputCaptureExtension.class)
@DirtiesContext
class CredentialsApiIT {

    private static final String PATH = CredentialsController.PATH;
    private static final LocalIssuer ISSUER = new LocalIssuer();
    private static final PlatformTestDatabase DB = PlatformTestDatabase.dedicated();
    private static final JsonMapper JSON = JsonMapper.builder().build();
    private static final String K8S = "cluster";
    private static final String PG = "database";
    /** A server that the tests read again: nothing else depends on what it says. */
    private static final String PG_MOVING = "database-moving";
    private static final String PG_NEVER = "database-never";
    private static final String AD = "directory";
    private static final String AD_OFF = "directory-without-dates";
    private static final String HR = "people";
    /** Of a system whose credentials nobody lists. */
    private static final String STAFF = "staff";
    private static final String OU = "subtree:ou=corp";
    private static final String NS = "namespace:web";
    private static final Pattern SNAKE = Pattern.compile("_([a-z])");
    /** A fact that no list has a field for. A value that looks like a secret would not even be stored. */
    private static final String PLANTED = "planted-7d1e";
    private static final Map<String, String> PROPERTIES = properties();
    private static ProjectionLab lab;

    private final HttpClient http = HttpClient.newHttpClient();
    @Value("${local.server.port}")
    private int port;
    @Autowired
    private AccessEvaluationService service;
    @TempDir
    private Path directory;

    // --- The sources -----------------------------------------------------------------------------

    private static Grant[] grants(String type) {
        return new Grant[] {switch (type) {
            case "kubernetes" -> grant(NS, List.of("k8s.service-account", "k8s.role"), List.of());
            case "postgresql" -> grant("cluster", List.of("pg.role", "pg.membership"), List.of("pg.member", "pg.granted-role"));
            case "active-directory" -> grant(OU, List.of("ad.user", "ad.computer", "ad.group"), List.of("ad.member-of"));
            case "keycloak" -> grant("source", List.of("keycloak.user"), List.of());
            default -> grant("source", List.of("hr.employee"), List.of());
        }};
    }

    private static Map<String, String> types() {
        Map<String, String> out = new LinkedHashMap<>();
        out.put(K8S, "kubernetes");
        List.of(PG, PG_MOVING, PG_NEVER).forEach(s -> out.put(s, "postgresql"));
        List.of(AD, AD_OFF).forEach(s -> out.put(s, "active-directory"));
        out.put(HR, "hr-csv");
        out.put(STAFF, "keycloak");
        return out;
    }

    /** For the core and for the command: what is configured is the same. */
    private static Map<String, String> properties() {
        Map<String, String> out = new LinkedHashMap<>();
        String client = "identivyr.observation-ingest.clients[0].";
        out.put(client + "identity", ProjectionLab.PEER);
        int i = 0;
        for (var e : types().entrySet()) {
            String p = client + "connector-instances[" + i++ + "].";
            Map.of("id", e.getKey(), "source", e.getKey(), "connector-type", e.getValue(), "modes[0]", "FULL", "capabilities[0]", "FULL_DISCOVERY",
                    "source-identity", e.getKey()).forEach((k, v) -> out.put(p + k, v));
            Grant g = grants(e.getValue())[0];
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
        registry.add("identivyr.access.api.max-wait", () -> "1s");
        PROPERTIES.forEach((k, v) -> registry.add(k, () -> v));
    }

    @BeforeAll
    static void publish() {
        lab = new ProjectionLab(DB);
        types().forEach((source, type) -> lab.configure(source, source, type, source, grants(type)));
        lab.now = Instant.now().minusSeconds(120);
        assertThat(lab.run(HR).object("source", "hr.employee", "E-1").publish()).isEqualTo("PUBLISHED");
        roles();
        cluster();
        directory();
        moving("2100-01-01T00:00:00Z");
        lab.run(PG_NEVER).open();
    }

    private static void roles() {
        ProjectionLab.Run r = lab.run(PG).object("cluster", "pg.role", "20001", "valid_until", "2100-01-01T00:00:00Z", "can_login", "true", "remark", PLANTED)
                .object("cluster", "pg.role", "20002", "valid_until", "2020-01-01T00:00:00Z", "can_login", "false")
                .object("cluster", "pg.role", "20003", "valid_until", "infinity").object("cluster", "pg.role", "20004", "can_login", "true")
                .object("cluster", "pg.role", "20005", "valid_until", "-infinity").object("cluster", "pg.role", "3373", "name", "pg_monitor");
        IntStream.range(0, 7).forEach(i -> r.object("cluster", "pg.membership", "m" + i)
                .relationship("cluster", "pg.member", "pg.membership", "m" + i, "pg.role", "2900" + i));
        assertThat(r.status("cluster", "pg.role", CoverageStatus.PARTIAL).publish()).isEqualTo("PUBLISHED");
    }

    private static void cluster() {
        assertThat(lab.run(K8S)
                .object(NS, "k8s.service-account", "sa-builder", "name", "builder", "referenced_objects", "[\"first\",\"second\"]", "image_pull_refs", "[\"registry\"]",
                        "automount", "true", "remark", PLANTED)
                .object(NS, "k8s.service-account", "sa-bare", "name", "bare", "referenced_objects", "[]")
                .object(NS, "k8s.service-account", "sa-odd", "name", "odd", "referenced_objects", "[\"cut").publish()).isEqualTo("PUBLISHED");
    }

    /** The last date that a directory can hold, as Java writes it: after the year 9999 there is a sign. */
    private static final String LAST_DATE = "+30828-09-14T02:48:05.477580600Z";

    private static void directory() {
        String past = "2021-03-04T05:06:07Z";
        assertThat(lab.run(AD)
                .object(OU, "ad.user", guid("ann"), "sam_account_name", "ann", "sign_in_key_changed_at", past, "sign_in_key_expires_at", "no-expiry",
                        "account_expires_at", "no-expiry", "account_disabled", "false", "remark", PLANTED)
                .object(OU, "ad.user", guid("bob"), "sam_account_name", "bob", "sign_in_key_changed_at", past, "sign_in_key_expires_at", "2100-01-01T00:00:00Z",
                        "account_expires_at", "2022-01-01T00:00:00Z", "account_disabled", "true", "user_account_control", "262656")
                .object(OU, "ad.user", guid("new"), "sam_account_name", "new", "sign_in_key_changed_at", "change-at-next-sign-in", "sign_in_key_expires_at",
                        "change-at-next-sign-in", "account_expires_at", LAST_DATE)
                .object(OU, "ad.user", guid("unset"), "sam_account_name", "unset", "sign_in_key_changed_at", "not-set", "sign_in_key_expires_at", "not-set")
                .object(OU, "ad.user", guid("unread"), "remark", "no account name")
                .object(OU, "ad.computer", guid("host"), "sam_account_name", "host$", "sign_in_key_changed_at", past, "sign_in_key_expires_at", "no-expiry",
                        "last_sign_in_at", past).publish()).isEqualTo("PUBLISHED");
        assertThat(lab.run(AD_OFF).object(OU, "ad.user", guid("zoe"), "sam_account_name", "zoe").publish()).isEqualTo("PUBLISHED");
    }

    private static void moving(String until) {
        ProjectionLab.Run r = lab.run(PG_MOVING);
        IntStream.range(0, 3).forEach(i -> r.object("cluster", "pg.role", "3000" + i, "valid_until", until));
        assertThat(r.publish()).isEqualTo("PUBLISHED");
    }

    private static String guid(String name) {
        return UUID.nameUUIDFromBytes(name.getBytes(StandardCharsets.UTF_8)).toString();
    }

    @AfterAll
    static void stop() {
        ISSUER.close();
        DB.close();
    }

    // --- The same as the command -----------------------------------------------------------------

    /** The document of the command, with the names written as an API writes them: by rule, not by the table of the code. */
    private JsonNode command(String... options) throws Exception {
        Path file = directory.resolve(UUID.randomUUID().toString());
        List<String> args = new ArrayList<>(List.of("--spring.datasource.url=" + DB.jdbcUrl(), "--spring.datasource.username=identivyr_app",
                "--spring.datasource.password=" + DB.appPassword(), "--spring.datasource.hikari.data-source-properties.sslrootcert="
                + PlatformTestDatabase.CERTIFICATE.file()));
        PROPERTIES.forEach((k, v) -> args.add("--" + k + "=" + v));
        Stream.of(options).forEach(o -> args.add("--identivyr.credentials-report." + o));
        assertThat(CredentialsReport.run(args.toArray(String[]::new), Map.of("IDENTIVYR_CREDENTIALS_REPORT", file.toString()))).isZero();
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

    /** Every page of a list: the entries one after the other, and that the rest of each page is the same. */
    private List<JsonNode> all(int limit, String... query) throws Exception {
        List<JsonNode> entries = new ArrayList<>();
        ObjectNode first = null;
        String cursor = null;
        do {
            ObjectNode page = page(cursor, limit, query);
            JsonNode own = page.remove("entries");
            JsonNode next = page.remove("next");
            assertThat(own.size()).isLessThanOrEqualTo(limit);
            assertThat(next.isNull() || own.size() == limit).as("only the last page is short").isTrue();
            assertThat(cursor != null && own.isEmpty()).as("no empty last page").isFalse();
            own.forEach(entries::add);
            first = first == null ? page : first;
            assertThat(page).isEqualTo(first);
            cursor = next.isNull() ? null : next.asString();
        } while (cursor != null);
        assertThat(first.get("counts").get("matching").asInt()).isEqualTo(entries.size());
        return entries;
    }

    private ObjectNode page(String cursor, int limit, String... query) throws Exception {
        HttpResponse<String> r = get(ISSUER.adminToken(), Stream.concat(Stream.of(query), Stream.concat(Stream.of("limit=" + limit),
                cursor == null ? Stream.of() : Stream.of("cursor=" + cursor))).toArray(String[]::new));
        assertThat(r.statusCode()).as(r.body()).isEqualTo(200);
        return (ObjectNode) JSON.readTree(r.body());
    }

    private static boolean ofObject(JsonNode missing) {
        return missing.has("about") && !missing.get("about").equals(missing.get("source"));
    }

    private static List<JsonNode> where(JsonNode list, Predicate<JsonNode> wanted) {
        return list.valueStream().filter(wanted).toList();
    }

    @Test
    @DisplayName("Every row, every source and everything not read is what the command says, in its order, whatever the page and the scope")
    void theSameAsTheCommand() throws Exception {
        for (List<String> scope : List.of(List.<String>of(), List.of("system=postgresql"), List.of("system=kubernetes"), List.of("system=directory"),
                List.of("source=" + PG), List.of("source=" + AD), List.of("source=" + AD_OFF), List.of("source=" + PG_NEVER), List.of("source=" + PG, "system=postgresql"))) {
            JsonNode command = command(scope.toArray(String[]::new));
            for (int limit : scope.isEmpty() ? new int[] {1, 4, 200} : new int[] {3}) {
                String[] query = scope.toArray(String[]::new);
                assertThat(all(limit, query)).as(scope + " by " + limit).isEqualTo(where(command.get("credentials"), x -> true));
                assertThat(all(limit, Stream.concat(scope.stream(), Stream.of("list=missing")).toArray(String[]::new)))
                        .isEqualTo(where(command.get("missing"), CredentialsApiIT::ofObject));
                ObjectNode page = page(null, limit, query);
                assertThat(page.get("sources")).isEqualTo(command.get("sources"));
                assertThat(page.get("missing").get("sources").valueStream().toList()).isEqualTo(where(command.get("missing"), m -> !ofObject(m)));
                assertThat(page.get("counts").get("credentials").asInt()).isEqualTo(command.get("credentials").size());
                Map<String, Long> counted = where(command.get("missing"), CredentialsApiIT::ofObject).stream()
                        .collect(Collectors.groupingBy(m -> m.get("source").asString() + " " + m.get("reason").asString(), TreeMap::new, Collectors.counting()));
                assertThat(page.get("missing").get("objects").valueStream()
                        .map(o -> o.get("source").asString() + " " + o.get("reason").asString() + " " + o.get("count").asLong()))
                        .containsExactlyElementsOf(counted.entrySet().stream().map(e -> e.getKey() + " " + e.getValue()).toList());
                List<String> said = page.get("limits").valueStream().map(JsonNode::asString).toList();
                List<String> commands = command.get("limits").valueStream().map(JsonNode::asString).toList();
                assertThat(said.subList(0, said.size() - 1)).isEqualTo(commands.subList(0, commands.size() - 1));
                assertThat(said.getLast()).isEqualTo("each reading of this list is in the audit record");
                assertThat(commands.getLast()).isEqualTo("the reading of this report leaves no audit trace");
            }
        }
        assertThat(object(AD, "ad.user", guid("new")).get("entries").get(0).get("accountExpiry").asString()).isEqualTo("expires:" + LAST_DATE);
        // The lists are not empty by accident.
        JsonNode whole = command();
        Map<String, Long> bySource = whole.get("credentials").valueStream().collect(Collectors.groupingBy(c -> c.get("source").asString(), Collectors.counting()));
        assertThat(bySource).isEqualTo(Map.of(PG, 6L, PG_MOVING, 3L, K8S, 3L, AD, 5L));
        assertThat(where(whole.get("missing"), CredentialsApiIT::ofObject)).hasSize(9);
        assertThat(where(whole.get("missing"), m -> !ofObject(m)).stream().map(m -> m.get("source").asString() + " " + m.get("reason").asString()))
                .containsExactlyInAnyOrder(PG + " source-not-complete", PG_NEVER + " source-never-read", AD_OFF + " ad-dates-not-collected",
                        STAFF + " source-not-covered");
        assertThat(page(null, 1, "system=directory").get("missing").get("sources")).as("one system was asked for").hasSize(1);
        List<String> order = new ArrayList<>(page(null, 1).propertyNames());
        assertThat(order.indexOf("missing")).as("what is missing comes before the list").isLessThan(order.indexOf("entries"));
    }

    @Test
    @DisplayName("Each filter gives the rows of the command that have the value, and together they narrow")
    void filters() throws Exception {
        JsonNode rows = command().get("credentials");
        List<String> expiries = List.of("expires", "expired", "expired-no-date", "change-at-next-sign-in", "no-expiry", "no-expiry-set", "not-set", "not-observed");
        Map<String, List<String>> values = Map.of("passwordExpiry", expiries, "accountExpiry", expiries, "persistent",
                List.of("yes", "no", "rotation-delegated", "not-observed"));
        for (var e : values.entrySet()) {
            int seen = 0;
            for (String value : e.getValue()) {
                List<JsonNode> expected = where(rows, r -> r.get(e.getKey()).asString().replaceFirst(":.*", "").equals(value));
                assertThat(all(2, e.getKey() + "=" + value)).as(e.getKey() + " " + value).isEqualTo(expected);
                assertThat(!expected.isEmpty() || e.getKey().equals("accountExpiry")).as("nothing to filter: " + value).isTrue();
                seen += expected.size();
            }
            assertThat(seen).as("every row has one of the values").isEqualTo(rows.size());
        }
        assertThat(all(2, "source=" + AD, "passwordExpiry=no-expiry", "persistent=yes").stream().map(r -> r.get("subject").get("name").asString())).containsExactly("ann");
        assertThat(all(2, "source=" + PG, "passwordExpiry=no-expiry", "persistent=yes")).isEmpty();
        assertThat(all(2, "accountExpiry=expired", "system=directory").stream().map(r -> r.get("subject").get("name").asString())).containsExactly("bob");
        ObjectNode none = page(null, 50, "source=" + PG, "persistent=yes");
        assertThat(none.get("whyNone").isNull()).as("no object was asked for").isTrue();
        assertThat(none.get("counts").get("credentials").asInt()).isEqualTo(6);
        assertThat(none.get("missing").get("sources")).as("an empty list too says what was not read").isNotEmpty();
    }

    @Test
    @DisplayName("Of one object: its rows, or why there is none, which is never that it has no credential")
    void oneObject() throws Exception {
        assertThat(object(K8S, "k8s.service-account", "sa-builder").get("entries").valueStream().map(e -> e.get("secret").get("name").asString()))
                .containsExactly("first", "second", "registry");
        assertThat(object(PG, "pg.role", "20001").get("entries")).hasSize(1);
        assertThat(object(PG, "pg.role", "20001").get("whyNone").isNull()).isTrue();
        assertThat(object(PG, "pg.role", "20001").get("counts").get("credentials").asInt()).as("of the source").isEqualTo(6);
        Map<List<String>, String> why = new LinkedHashMap<>();
        why.put(List.of(PG, "pg.role", "29001"), "not-read");
        why.put(List.of(PG, "pg.role", "77"), "source-not-completely-read");
        why.put(List.of(PG_MOVING, "pg.role", "77"), "not-observed");
        why.put(List.of(PG, "pg.database", "5"), "no-row-for-this-type");
        why.put(List.of(PG, "ad.user", "20001"), "no-row-for-this-type");
        why.put(List.of(K8S, "k8s.service-account", "sa-bare"), "names-no-secret-or-not-observed");
        why.put(List.of(K8S, "k8s.service-account", "sa-odd"), "not-read");
        why.put(List.of(AD, "ad.user", guid("unread")), "not-read");
        why.put(List.of(AD, "ad.user", guid("nobody")), "not-observed");
        why.put(List.of(AD, "ad.computer", guid("ann")), "not-observed");
        why.put(List.of(AD_OFF, "ad.user", guid("zoe")), "dates-not-collected");
        for (var e : why.entrySet()) {
            JsonNode d = object(e.getKey().get(0), e.getKey().get(1), e.getKey().get(2));
            assertThat(d.get("entries")).as(e.toString()).isEmpty();
            assertThat(d.get("whyNone").asString()).as(e.toString()).isEqualTo(e.getValue());
        }
        // A row that a filter hides is there: nothing explains its absence.
        assertThat(page(null, 5, "source=" + PG, "type=pg.role", "nativeId=20001", "passwordExpiry=expired").get("whyNone").isNull()).isTrue();
        assertThat(all(5, "source=" + PG, "type=pg.role", "nativeId=29001", "list=missing")).singleElement()
                .satisfies(m -> assertThat(m.get("about").asString()).isEqualTo("pg.role/29001"));
    }

    private ObjectNode object(String source, String type, String nativeId) throws Exception {
        return page(null, 50, "source=" + source, "type=" + type, "nativeId=" + URLEncoder.encode(nativeId, StandardCharsets.UTF_8));
    }

    // --- Pages -----------------------------------------------------------------------------------

    @Test
    @DisplayName("A password that expires between two pages is said as on the first; a new list says it expired")
    void theTimeOfTheFirstPage() throws Exception {
        Instant soon = Instant.now().plusSeconds(6).truncatedTo(ChronoUnit.SECONDS);
        moving(soon.toString());
        ObjectNode first = page(null, 1, "source=" + PG_MOVING);
        assertThat(first.get("entries").get(0).get("passwordExpiry").asString()).isEqualTo("expires:" + soon);
        Thread.sleep(Duration.between(Instant.now(), soon.plusMillis(200)).toMillis());
        ObjectNode second = page(first.get("next").asString(), 1, "source=" + PG_MOVING);
        assertThat(second.get("entries").get(0).get("passwordExpiry").asString()).isEqualTo("expires:" + soon);
        assertThat(second.get("evaluatedAt")).isEqualTo(first.get("evaluatedAt"));
        assertThat(second.get("entries").get(0).get("subject")).isNotEqualTo(first.get("entries").get(0).get("subject"));
        assertThat(page(null, 1, "source=" + PG_MOVING).get("entries").get(0).get("passwordExpiry").asString()).isEqualTo("expired:" + soon);
        assertThat(all(1, "source=" + PG_MOVING, "passwordExpiry=expired")).hasSize(3);
    }

    @Test
    @DisplayName("A discovery of a source that was read ends the list with 409 and no body; one of another source does not")
    void aSourceThatChanges() throws Exception {
        String ofPg = page(null, 1, "source=" + PG).get("next").asString();
        String ofMoving = page(null, 1, "source=" + PG_MOVING).get("next").asString();
        String ofAll = page(null, 1).get("next").asString();
        String ofMissing = page(null, 1, "list=missing").get("next").asString();
        moving("2100-01-01T00:00:00Z"); // the same rows: another discovery all the same
        long before = headSequence();
        for (List<String> q : List.of(List.of("source=" + PG_MOVING, "cursor=" + ofMoving), List.of("cursor=" + ofAll), List.of("list=missing", "cursor=" + ofMissing))) {
            HttpResponse<String> r = get(ISSUER.adminToken(), Stream.concat(q.stream(), Stream.of("limit=1")).toArray(String[]::new));
            assertThat(r.statusCode()).as(q.toString()).isEqualTo(409);
            assertThat(r.body()).isEmpty();
        }
        assertThat(eventsAfter(before).lines()).hasSize(3).allMatch(l -> l.startsWith("admin.credentials.read FAILURE") && l.contains("\"result\":\"sources-changed\""));
        assertThat(page(ofPg, 1, "source=" + PG).get("entries")).hasSize(1);
    }

    @Test
    @DisplayName("A cursor is good for its own list only: altered, or with other filters, it is 400")
    void cursors() throws Exception {
        String cursor = page(null, 1, "source=" + PG, "passwordExpiry=not-observed", "system=postgresql").path("next").asString("");
        assertThat(cursor).as("one page, no cursor").isEmpty();
        cursor = page(null, 1, "source=" + PG).get("next").asString();
        for (String other : List.of("source=" + AD, "source=" + PG + "&system=postgresql", "source=" + PG + "&passwordExpiry=expires", "source=" + PG + "&accountExpiry=not-observed",
                "source=" + PG + "&persistent=not-observed", "source=" + PG + "&list=missing", "source=" + PG + "&type=pg.role&nativeId=20001", "limit=1")) {
            assertThat(get(ISSUER.adminToken(), other, "cursor=" + cursor).statusCode()).as(other).isEqualTo(400);
        }
        assertThat(get(ISSUER.adminToken(), "source=" + PG, "limit=2", "cursor=" + cursor).statusCode()).as("another size").isEqualTo(200);
        assertThat(get(ISSUER.adminToken(), "source=" + PG, "list=credentials", "cursor=" + cursor).statusCode()).as("the default, written").isEqualTo(200);
        int dot = cursor.indexOf('.');
        for (String bad : List.of(cursor.substring(0, dot), cursor.substring(0, dot) + "." + "A".repeat(43), "A" + cursor.substring(1), cursor + "A", "x", ".")) {
            assertThat(get(ISSUER.adminToken(), "source=" + PG, "cursor=" + bad).statusCode()).as(bad).isEqualTo(400);
        }
        // Of one object, for another object of the same source and type.
        String[] builder = {"source=" + K8S, "type=k8s.service-account", "nativeId=sa-builder"};
        String ofBuilder = page(null, 1, builder).get("next").asString();
        assertThat(page(ofBuilder, 1, builder).get("entries")).hasSize(1);
        assertThat(get(ISSUER.adminToken(), builder[0], builder[1], "nativeId=sa-bare", "limit=1", "cursor=" + ofBuilder).statusCode()).as("another object").isEqualTo(400);
        // Of another listing, signed by the same core.
        HttpResponse<String> objects = send("/api/v1/admin/projection/sources/" + PG + "/objects?limit=1", ISSUER.adminToken());
        assertThat(get(ISSUER.adminToken(), "source=" + PG, "cursor=" + JSON.readTree(objects.body()).get("next").asString()).statusCode()).isEqualTo(400);
    }

    // --- What is refused, and what is recorded -----------------------------------------------------

    @Test
    @DisplayName("Without a token 401, without the role 403; what is not a question of this list is 400, and a source that has no credentials 422")
    void refused() throws Exception {
        assertThat(get(null).statusCode()).isEqualTo(401);
        long before = headSequence();
        assertThat(get(ISSUER.token(c -> c.claim("resource_access", Map.of())), "source=canary-source").statusCode()).isEqualTo(403);
        assertThat(eventsAfter(before)).as("who is refused is recorded, with the path and without the query")
                .startsWith("admin.access.denied DENIED admin_api_endpoint " + PATH + " ").doesNotContain("canary");
        for (String bad : List.of("source=Not_Valid", "system=hr", "passwordExpiry=soon", "accountExpiry=expires:2100", "persistent=true", "list=all", "limit=0", "limit=201",
                "type=pg.role", "nativeId=20001", "source=" + PG + "&type=pg.role", "source=" + PG + "&nativeId=1", "type=pg.role&nativeId=20001", "source=" + PG + "&source=" + AD,
                "unknown=1", "source=", "source=" + PG + "&type=pg.role&nativeId=" + "1".repeat(513))) {
            HttpResponse<String> r = get(ISSUER.adminToken(), bad);
            assertThat(r.statusCode()).as(bad).isEqualTo(400);
            assertThat(r.body()).isEmpty();
        }
        assertThat(get(ISSUER.adminToken(), "source=" + PG, "type=pg.role", "nativeId=" + "1".repeat(512)).statusCode()).isEqualTo(200);
        assertThat(http.send(request(PATH, ISSUER.adminToken()).header("Accept", "application/xml").build(), HttpResponse.BodyHandlers.ofString()).statusCode())
                .isEqualTo(406);
        for (String none : List.of("source=" + HR, "source=" + STAFF, "source=nowhere", "source=" + PG + "&system=directory")) {
            HttpResponse<String> r = get(ISSUER.adminToken(), none);
            assertThat(r.statusCode()).as(none).isEqualTo(422);
            assertThat(JSON.readTree(r.body()).get("code").asString()).isEqualTo("unknown-or-not-a-credential-source");
        }
    }

    @Test
    @DisplayName("A list that exceeds the limit of the command is refused whole, whatever the page; at the limit it is not")
    void tooMany() throws Exception {
        try {
            for (int more : new int[] {0, 1}) {
                ProjectionLab.Run r = lab.run(K8S);
                for (int a = 0; a < 50; a++) {
                    List<String> facts = new ArrayList<>(List.of("name", "wide"));
                    facts.addAll(chunks("referenced_objects", 500));
                    facts.addAll(chunks("image_pull_refs", a == 0 ? 500 + more : 500));
                    r.object(NS, "k8s.service-account", "sa-wide-" + a, facts.toArray(String[]::new));
                }
                assertThat(r.publish()).isEqualTo("PUBLISHED");
                if (more == 0) {
                    assertThat(page(null, 1, "source=" + K8S).get("counts").get("credentials").asInt()).isEqualTo(50_000);
                } else {
                    for (String query : List.of("source=" + K8S, "source=" + K8S + "&passwordExpiry=expires", "source=" + K8S + "&list=missing")) {
                        HttpResponse<String> refused = get(ISSUER.adminToken(), query, "limit=1");
                        assertThat(refused.statusCode()).as(query).isEqualTo(422);
                        assertThat(JSON.readTree(refused.body()).get("code").asString()).isEqualTo("too-many-rows-use-source-to-narrow");
                    }
                }
            }
        } finally {
            cluster();
        }
    }

    /** A list as the connector writes it: one text, in parts. */
    private static List<String> chunks(String name, int size) {
        String text = IntStream.range(0, size).mapToObj(i -> "\"" + (100 + i) + "\"").collect(Collectors.joining(",", "[", "]"));
        List<String> out = new ArrayList<>();
        for (int part = 1, at = 0; at < text.length(); part++, at += 1024) {
            out.add(part == 1 ? name : name + "_" + part);
            out.add(text.substring(at, Math.min(at + 1024, text.length())));
        }
        return out;
    }

    @Test
    @DisplayName("It takes its turn with the questions about access: if it does not come, 429 with Retry-After")
    void itTakesItsTurn() throws Exception {
        CompletableFuture<Void> end = new CompletableFuture<>();
        CompletableFuture<Void> inside = new CompletableFuture<>();
        CompletableFuture<Void> holder = CompletableFuture.runAsync(() -> service.withPlace(() -> {
            inside.complete(null);
            return end.join();
        }));
        inside.join();
        try {
            HttpResponse<String> r = get(ISSUER.adminToken());
            assertThat(r.statusCode()).isEqualTo(429);
            assertThat(r.headers().firstValue("Retry-After")).contains("5");
            assertThat(JSON.readTree(r.body()).get("code").asString()).isEqualTo("evaluation-running");
        } finally {
            end.complete(null);
            holder.join();
        }
        assertThat(get(ISSUER.adminToken()).statusCode()).isEqualTo(200);
    }

    @Test
    @DisplayName("Sources that cannot be read are 503 with the reason, and no list without its audit event")
    void notReadable() throws Exception {
        try (Connection owner = DB.migrator()) {
            owner.createStatement().execute("SET ROLE identivyr_owner");
            owner.setAutoCommit(false);
            owner.createStatement().execute("LOCK TABLE identivyr.object_observation, identivyr.source_object IN ACCESS EXCLUSIVE MODE");
            HttpResponse<String> r = get(ISSUER.adminToken());
            assertThat(r.statusCode()).isEqualTo(503);
            assertThat(JSON.readTree(r.body()).get("code").asString()).isEqualTo("source-not-loadable");
            owner.rollback();
        }
        DB.superuser("REVOKE INSERT ON identivyr.ledger_event FROM identivyr_app");
        try {
            HttpResponse<String> r = get(ISSUER.adminToken());
            assertThat(r.statusCode()).isEqualTo(503);
            assertThat(r.body()).isEmpty();
        } finally {
            DB.superuser("GRANT INSERT ON identivyr.ledger_event TO identivyr_app");
        }
        assertThat(get(ISSUER.adminToken()).statusCode()).isEqualTo(200);
    }

    @Test
    @DisplayName("Each reading is recorded with the filters and counts; not the object that was asked for, nor a source nobody has")
    void theAudit(CapturedOutput output) throws Exception {
        long before = headSequence();
        String next = page(null, 1, "source=" + PG, "passwordExpiry=expired", "accountExpiry=not-observed", "persistent=not-observed", "list=credentials").path("next").asString("");
        assertThat(next).isEmpty();
        page(page(null, 2).get("next").asString(), 2);
        page(null, 5, "source=" + AD, "type=ad.user", "nativeId=" + guid("ann"));
        get(ISSUER.adminToken(), "source=canary-source");
        get(ISSUER.adminToken(), "source=" + PG, "type=pg.role", "nativeId=canary-id", "system=directory");
        List<String> events = eventsAfter(before).lines().toList();
        assertThat(events).hasSize(6);
        assertThat(events.get(0)).startsWith("admin.credentials.read SUCCESS source_system " + PG + " ").contains("\"list\":\"credentials\"", "\"accountKeyExpiry\":\"expired\"",
                "\"accountExpiry\":\"not-observed\"", "\"persistent\":\"not-observed\"", "\"returned\":1", "\"continued\":false", "\"oneObject\":false", "\"evaluatedAt\":");
        assertThat(events.get(1)).startsWith("admin.credentials.read SUCCESS access credentials ").contains("\"returned\":2", "\"continued\":false");
        assertThat(events.get(2)).contains("\"returned\":2", "\"continued\":true");
        assertThat(events.get(3)).contains("\"oneObject\":true").doesNotContain(guid("ann"));
        assertThat(events.subList(4, 6)).allMatch(e -> e.startsWith("admin.credentials.read FAILURE access credentials ")
                && e.contains("\"refusal\":\"unknown-or-not-a-credential-source\""));
        assertThat(String.join("\n", events)).doesNotContain("canary");
        assertThat(output.getAll()).doesNotContain("canary", guid("ann"));
    }

    @Test
    @DisplayName("Only the fields of the list come: a fact that the sources gave and the list has no field for is in no answer")
    void nothingElse() throws Exception {
        for (String source : List.of(PG, K8S, AD)) {
            assertThat(send("/api/v1/admin/projection/sources/" + source + "/objects?limit=500", ISSUER.adminToken()).body()).as("it is there to be found")
                    .contains(PLANTED, "remark");
            for (String list : List.of("credentials", "missing")) {
                assertThat(get(ISSUER.adminToken(), "source=" + source, "list=" + list, "limit=200").body()).contains(source).doesNotContain(PLANTED, "remark");
            }
        }
        HttpResponse<String> r = get(ISSUER.adminToken());
        assertThat(r.headers().firstValue("Cache-Control").orElse("")).contains("no-store");
    }

    // --- Helpers ---------------------------------------------------------------------------------

    private HttpResponse<String> get(String token, String... query) throws Exception {
        return send(PATH + (query.length == 0 ? "" : "?" + String.join("&", query)), token);
    }

    private HttpResponse<String> send(String path, String token) throws Exception {
        return http.send(request(path, token).build(), HttpResponse.BodyHandlers.ofString());
    }

    private HttpRequest.Builder request(String path, String token) {
        var builder = HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + port + path)).timeout(Duration.ofSeconds(60));
        if (token != null) {
            builder.header("Authorization", "Bearer " + token);
        }
        return builder;
    }

    private static String eventsAfter(long sequence) {
        return DB.superuser("SELECT string_agg(event_type || ' ' || outcome || ' ' || target_type || ' ' || target_id || ' ' || payload::text, E'\\n' "
                + "ORDER BY sequence) FROM identivyr.ledger_event WHERE sequence > " + sequence);
    }

    private static long headSequence() {
        return Long.parseLong(DB.superuser("SELECT last_sequence FROM identivyr.ledger_head"));
    }
}
