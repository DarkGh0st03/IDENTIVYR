package io.identivyr.app.core.projection;

import static io.identivyr.app.core.projection.ProjectionLab.grant;
import static org.assertj.core.api.Assertions.assertThat;

import io.identivyr.access.AccessQuery;
import io.identivyr.access.AccessQuery.Action;
import io.identivyr.access.AccessQuery.Resource;
import io.identivyr.access.AccessQuery.Subject;
import io.identivyr.access.AccessResult;
import io.identivyr.access.AccessResult.Denied;
import io.identivyr.access.AccessResult.Outcome;
import io.identivyr.access.EntityRef;
import io.identivyr.access.Reason;
import io.identivyr.access.postgresql.LoginAssumption;
import io.identivyr.access.postgresql.PostgresqlFacts;
import io.identivyr.access.postgresql.RowAccess;
import io.identivyr.app.core.access.AccessDocuments;
import io.identivyr.app.core.access.AccessEvaluationService;
import io.identivyr.app.core.access.AccessQuestion;
import io.identivyr.app.core.access.AccessRefusal;
import io.identivyr.app.core.access.Asker;
import io.identivyr.app.core.access.QuestionReader;
import io.identivyr.app.core.access.SourceLoader;
import io.identivyr.app.core.access.SourceLoader.Loaded;
import io.identivyr.app.core.access.SourceLoader.SourceFacts;
import io.identivyr.app.core.access.SourceLoadingProperties;
import io.identivyr.app.core.api.CoreApiWitness;
import io.identivyr.app.core.observation.ConnectorAuthorization;
import io.identivyr.app.core.observation.ObservationIngestProperties;
import io.identivyr.app.core.observation.ObservationIngestProperties.Grant;
import io.identivyr.app.core.persistence.PlatformTestDatabase;
import io.identivyr.app.core.security.LocalIssuer;
import io.identivyr.testsupport.api.ApiDescription;
import io.identivyr.testsupport.api.JsonSchema;
import io.identivyr.testsupport.api.ShowsApi;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.stream.Stream;
import javax.sql.DataSource;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.system.CapturedOutput;
import org.springframework.boot.test.system.OutputCaptureExtension;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;
import tools.jackson.databind.node.ObjectNode;

/**
 * Questions about the rows of a PostgreSQL relation through HTTP, the real store and the real evaluators (FR-046). What the API says is compared with the
 * evaluators asked without it, about the same facts; for the 23 cases of M2-7 also with what the server did when the role itself ran the statement.
 */
@ShowsApi(also = {"AccessEvaluation/oneOf/1", "AccessCapabilities/properties/domains/items/oneOf/*"})
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
@ExtendWith(OutputCaptureExtension.class)
class RowAccessApiIT {

    private static final String EVALUATIONS = "/api/v1/admin/access/evaluations";
    private static final String INVERSE = "/api/v1/admin/access/inverse-evaluations";
    private static final String CAPABILITIES = "/api/v1/admin/access/capabilities";
    private static final LocalIssuer ISSUER = new LocalIssuer();
    private static final PlatformTestDatabase DB = PlatformTestDatabase.shared();
    private static final JsonMapper JSON = JsonMapper.builder().build();
    private static final JsonSchema SCHEMA = JsonSchema.load("row-access-evaluation-1.schema.json");
    /** The cluster of the golden cases as the real connector observed it. */
    private static final String GOLDEN = ProjectionLab.key("golden");
    /** One role or relation for each outcome of each layer. */
    private static final String LAYERS = ProjectionLab.key("layers");
    private static final Path FIXTURES = Path.of("..", "..", "modules", "access", "src", "test", "resources", "io", "identivyr", "access", "postgresql");
    private static final Path EXAMPLES = Path.of("target", "access-api", "rows");
    private static final List<String> COMMANDS = List.of("READ_ROWS", "INSERT_ROWS", "UPDATE_ROWS", "DELETE_ROWS");
    private static final Map<String, String> PRIVILEGE = Map.of("READ_ROWS", "SELECT", "INSERT_ROWS", "INSERT", "UPDATE_ROWS", "UPDATE", "DELETE_ROWS", "DELETE");
    private static final String PASSWORD = "admitted-with-password";
    private static final String NO_PASSWORD = "admitted-without-password";
    private static final String S = "schema:app.s";

    private final HttpClient http = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(5)).build();

    @Value("${local.server.port}")
    private int port;
    @Autowired
    private AccessEvaluationService service;
    @Autowired
    private QuestionReader questions;
    @Autowired
    private DataSource dataSource;
    @Autowired
    private ConnectorAuthorization authorization;
    @Autowired
    private ProjectionProperties projectionProperties;
    @Autowired
    private ObservationIngestProperties ingest;
    @Autowired
    private SourceLoadingProperties loading;

    // --- The sources -----------------------------------------------------------------------------

    private static List<String[]> fixture(String file) {
        try {
            return Files.readAllLines(FIXTURES.resolve(file)).stream().filter(l -> !l.startsWith("#")).map(l -> l.split("\t")).toList();
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }

    private static List<Grant> golden() {
        Map<String, List<List<String>>> types = new TreeMap<>();
        for (String[] f : fixture("golden-observations.tsv")) {
            if (f[0].equals("coverage")) {
                assertThat(f[3]).isEqualTo("COMPLETE");
                types.computeIfAbsent(f[1], k -> List.of(new ArrayList<>(), new ArrayList<>())).get(f[4].equals("OBJECT") ? 0 : 1).add(f[2]);
            }
        }
        return types.entrySet().stream().map(e -> grant(e.getKey(), e.getValue().get(0), e.getValue().get(1))).toList();
    }

    private static List<Grant> layers() {
        List<String> inDatabase = List.of("pg.owned-by", "pg.acl-on", "pg.acl-grantee");
        List<Grant> out = new ArrayList<>(List.of(grant("cluster", List.of("pg.role", "pg.membership", "pg.database", "pg.acl-entry"),
                List.of("pg.member", "pg.granted-role", "pg.owned-by", "pg.acl-on", "pg.acl-grantee"))));
        for (String database : List.of("app", "shut")) {
            out.add(grant("database:" + database, List.of("pg.schema", "pg.acl-entry"), inDatabase));
            for (String schema : List.of("s", "ghost")) {
                out.add(grant("schema:" + database + "." + schema, List.of("pg.relation", "pg.policy", "pg.acl-entry"),
                        List.of("pg.owned-by", "pg.acl-on", "pg.acl-grantee", "pg.policy-on", "pg.policy-role")));
            }
        }
        return out;
    }

    @DynamicPropertySource
    static void configure(DynamicPropertyRegistry registry) {
        DB.register(registry);
        registry.add("identivyr.security.admin-oidc.issuer-uri", ISSUER::issuer);
        registry.add("identivyr.security.admin-oidc.jwk-set-uri", ISSUER::jwkSetUri);
        registry.add("identivyr.observation-ingest.clients[0].identity", () -> ProjectionLab.PEER);
        instance(registry, 0, GOLDEN, golden());
        instance(registry, 1, LAYERS, layers());
    }

    private static void instance(DynamicPropertyRegistry registry, int i, String source, List<Grant> grants) {
        String p = "identivyr.observation-ingest.clients[0].connector-instances[" + i + "].";
        Map.of("id", source, "source", source, "connector-type", "postgresql", "modes[0]", "FULL", "capabilities[0]", "FULL_DISCOVERY", "source-identity", "pg-" + i)
                .forEach((k, v) -> registry.add(p + k, () -> v));
        for (int g = 0; g < grants.size(); g++) {
            list(registry, p + "grants[" + g + "].partitions", grants.get(g).partitions());
            list(registry, p + "grants[" + g + "].object-types", grants.get(g).objectTypes());
            list(registry, p + "grants[" + g + "].relationship-types", grants.get(g).relationshipTypes());
        }
    }

    private static void list(DynamicPropertyRegistry registry, String key, Collection<String> values) {
        int n = 0;
        for (String v : values) {
            registry.add(key + "[" + n++ + "]", () -> v);
        }
    }

    @BeforeAll
    static void publish() {
        ProjectionLab lab = new ProjectionLab(DB).configure(GOLDEN, GOLDEN, "postgresql", "pg-0", golden().toArray(Grant[]::new))
                .configure(LAYERS, LAYERS, "postgresql", "pg-1", layers().toArray(Grant[]::new));
        lab.now = Instant.now().minusSeconds(120);
        ProjectionLab.Run g = lab.run(GOLDEN);
        for (String[] f : fixture("golden-observations.tsv")) {
            if (f[0].equals("object")) {
                g.object(f[1], f[2], f[3], Stream.of(f).skip(4).flatMap(x -> Stream.of(x.substring(0, x.indexOf('=')), x.substring(x.indexOf('=') + 1))).toArray(String[]::new));
            } else if (f[0].equals("relationship")) {
                g.relationship(f[1], f[2], f[3], f[4], f[5], f[6]);
            }
        }
        assertThat(g.publish()).isEqualTo("PUBLISHED");
        layered(lab.run(LAYERS));
    }

    private static final Map<String, String> HOLDS = Map.of("CONFIRMED", "20001", "DENIED", "20002", "UNKNOWN", "20003");
    /** The same three without LOGIN. */
    private static final Map<String, String> HOLDS_WITHOUT_LOGIN = Map.of("CONFIRMED", "20011", "DENIED", "20012", "UNKNOWN", "20013");
    private static final Map<String, String> RELATION = Map.of("CONFIRMED", "5.30001", "DENIED", "5.30002", "UNKNOWN", "5.30003");
    private static final String VIEW = "5.30004";

    /**
     * Relations without row security, with it and no policy, with a policy for everybody, and a view. Of the roles, 20001 has every privilege, 20002 none,
     * 20003 those on one column. Role 20021 may switch to 20001, and 20024 to 20003; the password of 20022 is no longer valid; 20023 may open no connection. Nobody may
     * connect to the database shut, and the schema ghost was not observed.
     */
    private static void layered(ProjectionLab.Run r) {
        Map.of("3373", "pg_monitor", "3374", "pg_read_all_settings", "3375", "pg_read_all_stats", "3377", "pg_stat_scan_tables", "4200", "pg_signal_backend",
                "4544", "pg_checkpoint", "4550", "pg_use_reserved_connections", "4569", "pg_read_server_files", "4570", "pg_write_server_files")
                .forEach((oid, name) -> role(r, oid, name));
        Map.of("4571", "pg_execute_server_program", "6171", "pg_database_owner", "6181", "pg_read_all_data", "6182", "pg_write_all_data", "6304", "pg_create_subscription")
                .forEach((oid, name) -> role(r, oid, name));
        role(r, "10", "postgres", "superuser", "true");
        HOLDS.values().forEach(x -> role(r, x, "r" + x));
        HOLDS_WITHOUT_LOGIN.values().forEach(x -> role(r, x, "r" + x, "can_login", "false"));
        role(r, "20021", "switcher");
        role(r, "20022", "expired", "valid_until", "2000-01-01T00:00:00Z");
        role(r, "20023", "limited", "connection_limit", "0");
        role(r, "20024", "column switcher");
        for (String[] m : new String[][] {{"901", "20021", "20001"}, {"902", "20024", "20003"}}) {
            r.object("cluster", "pg.membership", m[0], "inherit_option", "false", "set_option", "true", "admin_option", "false")
                    .relationship("cluster", "pg.member", "pg.membership", m[0], "pg.role", m[1])
                    .relationship("cluster", "pg.granted-role", "pg.membership", m[0], "pg.role", m[2]);
        }
        for (String[] d : new String[][] {{"5", "app", "default"}, {"6", "shut", "empty"}}) {
            r.object("cluster", "pg.database", d[0], "name", d[1], "acl_state", d[2], "allow_connections", "true", "connection_limit", "-1")
                    .relationship("cluster", "pg.owned-by", "pg.database", d[0], "pg.role", "10")
                    .object("database:" + d[1], "pg.schema", d[0] + ".40000", "name", "s", "acl_state", "explicit")
                    .relationship("database:" + d[1], "pg.owned-by", "pg.schema", d[0] + ".40000", "pg.role", "10")
                    .object("database:" + d[1], "pg.acl-entry", "schema:" + d[0] + ".40000/public/10", "object_kind", "schema", "privileges", "USAGE", "grantee_public", "true")
                    .relationship("database:" + d[1], "pg.acl-on", "pg.acl-entry", "schema:" + d[0] + ".40000/public/10", "pg.schema", d[0] + ".40000");
        }
        relation(r, S, RELATION.get("CONFIRMED"), "table", "false");
        relation(r, S, RELATION.get("DENIED"), "table", "true");
        relation(r, S, RELATION.get("UNKNOWN"), "table", "true");
        relation(r, S, VIEW, "view", "false");
        relation(r, "schema:shut.s", "6.30001", "table", "false");
        relation(r, "schema:app.ghost", "5.30005", "table", "false");
        r.object(S, "pg.policy", "5.50000", "command", "all", "permissive", "true", "applies_to_public", "true", "role_count", "0", "has_using", "true", "has_with_check", "true")
                .relationship(S, "pg.policy-on", "pg.policy", "5.50000", "pg.relation", RELATION.get("UNKNOWN"));
        assertThat(r.publish()).isEqualTo("PUBLISHED");
    }

    private static void role(ProjectionLab.Run r, String oid, String name, String... changed) {
        Map<String, String> facts = new LinkedHashMap<>(Map.of("name", name, "superuser", "false", "inherit", "true", "can_login", "true", "bypass_rls", "false",
                "connection_limit", "-1"));
        for (int i = 0; i < changed.length; i += 2) {
            facts.put(changed[i], changed[i + 1]);
        }
        r.object("cluster", "pg.role", oid, facts.entrySet().stream().flatMap(e -> Stream.of(e.getKey(), e.getValue())).toArray(String[]::new));
    }

    private static void relation(ProjectionLab.Run r, String partition, String id, String kind, String rowSecurity) {
        r.object(partition, "pg.relation", id, "kind", kind, "acl_state", "explicit", "row_security", rowSecurity, "force_row_security", "false")
                .relationship(partition, "pg.owned-by", "pg.relation", id, "pg.role", "10");
        for (String role : List.of("20001", "20011", "20022", "20023")) {
            entry(r, partition, "relation", id, id, role, "SELECT,INSERT,UPDATE,DELETE", null);
        }
        for (String role : List.of("20003", "20013")) {
            entry(r, partition, "column", id, id + ".1", role, "SELECT,INSERT,UPDATE", "1");
        }
    }

    private static void entry(ProjectionLab.Run r, String partition, String kind, String relation, String object, String role, String privileges, String column) {
        String id = kind + ":" + object + "/" + role + "/10";
        List<String> facts = new ArrayList<>(List.of("object_kind", kind, "privileges", privileges, "grantee_public", "false"));
        if (column != null) {
            facts.addAll(List.of("column_number", column));
        }
        r.object(partition, "pg.acl-entry", id, facts.toArray(String[]::new)).relationship(partition, "pg.acl-on", "pg.acl-entry", id, "pg.relation", relation)
                .relationship(partition, "pg.acl-grantee", "pg.acl-entry", id, "pg.role", role);
    }

    @AfterAll
    static void stopIssuer() {
        ISSUER.close();
    }

    // --- The questions ---------------------------------------------------------------------------

    /** @param login {@code null}: the question says nothing about it */
    private static ObjectNode question(String source, String role, String command, String relation, String login) {
        ObjectNode q = JSON.createObjectNode().put("format", "access-question/1").put("domain", "postgresql-rows").put("source", source);
        q.putObject("subject").put("kind", "role").put("nativeId", role);
        q.putObject("request").put("command", command).put("type", "pg.relation").put("nativeId", relation);
        if (login != null) {
            q.putObject("hypotheses").put("login", login);
        }
        return q;
    }

    private static ObjectNode layers(String role, String relation, String login) {
        return question(LAYERS, role, "READ_ROWS", S + "/" + relation, login);
    }

    private JdbcCurrentStateProjection projection(Clock clock) {
        return new JdbcCurrentStateProjection(dataSource, authorization, projectionProperties, ingest.abandonOpenRunsAfter(), clock);
    }

    /** The evaluators, asked without the API about the facts as they are at that time. Nothing here is taken from the document but the time. */
    private RowAccess direct(ObjectNode q, Instant at) {
        String source = q.get("source").asString();
        Loaded l = (Loaded) new SourceLoader(projection(Clock.fixed(at, ZoneOffset.UTC)), loading.bounds()).load(List.of(source));
        SourceFacts s = l.sources().get(source);
        JsonNode login = q.path("hypotheses").path("login");
        LoginAssumption assumption = login.isMissingNode() ? null : Map.of(PASSWORD, LoginAssumption.PASSWORD, NO_PASSWORD, LoginAssumption.WITHOUT_PASSWORD).get(login.asString());
        return RowAccess.evaluate(new AccessQuery(new Subject(new EntityRef(source, "pg.role", q.get("subject").get("nativeId").asString())),
                new Action(q.get("request").get("command").asString()), new Resource(new EntityRef(source, "pg.relation", q.get("request").get("nativeId").asString()))),
                new PostgresqlFacts(s.state(), s.objects(), s.relationships(), s.coverage()), l.context(), assumption);
    }

    /** Asks over HTTP, and compares every field with the evaluators. */
    private JsonNode compared(ObjectNode q) throws Exception {
        Instant before = Instant.now();
        HttpResponse<String> response = send("POST", EVALUATIONS, ISSUER.adminToken(), q.toString());
        Instant after = Instant.now();
        assertThat(response.statusCode()).as(response.body()).isEqualTo(200);
        assertThat(response.headers().firstValue("Cache-Control").orElse("")).contains("no-store");
        JsonNode d = JSON.readTree(response.body());
        assertThat(SCHEMA.errors(d)).as(response.body()).isEmpty();
        Instant at = Instant.parse(d.get("layers").get("login").get("provenance").get("evaluatedAt").asString());
        assertThat(at).isBetween(before.minusMillis(1), after);

        RowAccess expected = direct(q, at);
        String what = q + " " + d;
        assertThat(d.get("format").asString()).isEqualTo("row-access-evaluation/1");
        ObjectNode asked = q.deepCopy();
        if (!asked.has("hypotheses")) {
            asked.putObject("hypotheses").putNull("login");
        }
        assertThat(d.get("question")).isEqualTo(asked);
        assertThat(d.get("outcome").asString()).as(what).isEqualTo(expected.outcome().name());
        assertThat(d.get("currency").isNull() ? null : d.get("currency").asString()).isEqualTo(expected.layers().currency().map(Enum::name).orElse(null));
        assertThat(d.get("definitive").asBoolean()).isEqualTo(expected.layers().definitive());
        assertThat(texts(d.get("conditionalOn"))).isEqualTo(List.copyOf(expected.layers().conditionalOn()));
        part(d.get("layers").get("privileges"), expected.layers().l1());
        part(d.get("layers").get("rowSecurity"), expected.layers().l2());
        part(d.get("layers").get("login"), expected.layers().l3());
        assertThat(d.get("privileges")).hasSize(3);
        for (int i = 0; i < 3; i++) {
            AccessResult p = expected.privileges().get(i);
            JsonNode one = d.get("privileges").get(i);
            assertThat(one.get("privilege").asString()).isEqualTo(p.query().action().name());
            EntityRef on = p.query().resource().ref();
            assertThat(one.get("on")).isEqualTo(JSON.createObjectNode().put("source", on.source()).put("type", on.type()).put("nativeId", on.nativeId()));
            part(((ObjectNode) one.deepCopy()).without(List.of("privilege", "on")), p);
        }
        // The one difference, on purpose: the evaluator also names a privilege that denies nothing, because it may be held on every column.
        Set<Reason> causes = new TreeSet<>(expected.causes());
        expected.privileges().stream().filter(p -> p instanceof Denied x && x.limits().stream().anyMatch(l -> Set.of("granted-on-columns", "columns-not-observed").contains(l.code())))
                .forEach(p -> causes.remove(new Reason("privilege-not-held", p.query().action().name())));
        assertThat(causes(d)).as(what).isEqualTo(causes.stream().map(c -> c.code() + " " + c.detail()).toList());
        assertThat(d.get("causes").isEmpty()).isEqualTo(expected.outcome() != Outcome.DENIED);
        assertThat(d.get("limits").get(0).asString()).as("the only limit by which an answer can be wrong comes first").contains("settings", "CONFIRMED can be wrong");
        assertThat(d.get("limits")).hasSize(11);
        assertThat(d.get("digests").get("question").asString()).isEqualTo(read(q).digest());
        return d;
    }

    /** One result inside the document, as the document of a single result has it, which AccessApiIT compares with the evaluators of the other domains. */
    private void part(JsonNode d, AccessResult r) {
        ObjectNode alone = JSON.valueToTree(AccessDocuments.evaluation(read(layers("20001", VIEW, null)), new AccessQuestion.Answer(r, null, null)));
        alone.remove(List.of("format", "question", "limits"));
        ((ObjectNode) alone.get("digests")).remove("question");
        assertThat(d).isEqualTo(alone);
    }

    private AccessQuestion read(ObjectNode q) {
        return questions.read(q.toString().getBytes(StandardCharsets.UTF_8));
    }

    private static List<String> texts(JsonNode array) {
        return array.valueStream().map(JsonNode::asString).toList();
    }

    private static List<String> causes(JsonNode d) {
        return d.get("causes").valueStream().map(c -> c.get("code").asString() + " " + c.get("detail").asString()).toList();
    }

    private static List<String> outcomes(JsonNode d) {
        JsonNode l = d.get("layers");
        return Stream.of(d, l.get("privileges"), l.get("rowSecurity"), l.get("login")).map(x -> x.get("outcome").asString()).toList();
    }

    private static List<String> reasons(JsonNode part) {
        return part.get("reasons").valueStream().map(r -> r.get("code").asString()).toList();
    }

    // --- What it answers -------------------------------------------------------------------------

    @Test
    @DisplayName("The 23 cases of M2-7, each with every command and assumption: the API says what the evaluators say, and what the server did")
    void goldenCases() throws Exception {
        Map<String, String> roles = new TreeMap<>();
        Map<String, String> relations = new TreeMap<>();
        for (String[] f : fixture("golden-observations.tsv")) {
            if (f[0].equals("object") && Set.of("pg.role", "pg.relation").contains(f[2])) {
                String name = Stream.of(f).filter(x -> x.startsWith("name=")).findFirst().orElseThrow().substring(5);
                (f[2].equals("pg.role") ? roles : relations).put(f[2].equals("pg.role") ? name : f[1] + "." + name, f[3]);
            }
        }
        Set<String> undecided = Set.of("Q09", "Q11", "Q19", "Q20", "Q22", "Q23");
        int cases = 0;
        int asked = 0;
        for (String[] c : fixture("golden-rows.tsv")) {
            String partition = "schema:idv_diff_golden." + c[3].substring(0, c[3].indexOf('.'));
            String role = roles.get("idv_diff_" + c[2]);
            String relation = partition + "/" + relations.get("schema:idv_diff_golden." + c[3]);
            for (String command : COMMANDS) {
                for (String login : new String[] {null, PASSWORD, NO_PASSWORD}) {
                    JsonNode d = compared(question(GOLDEN, role, command, relation, login));
                    asked++;
                    assertThat(d.get("privileges").get(2).get("privilege").asString()).isEqualTo(PRIVILEGE.get(command));
                    if (command.equals("READ_ROWS") && NO_PASSWORD.equals(login)) {
                        assertThat(d.get("outcome").asString()).as("%s: %s", c[0], c[5]).isEqualTo(undecided.contains(c[0]) ? "UNKNOWN"
                                : Set.of("rows", "allowed").contains(c[4]) ? "CONFIRMED" : "DENIED");
                        cases++;
                    }
                }
            }
        }
        assertThat(cases).isEqualTo(23);
        assertThat(asked).isEqualTo(276);
    }

    @Test
    @DisplayName("Every combination of the outcomes of the three layers: the whole is what the table of M2-7 says, and each layer stands in its own place")
    void everyCombination() throws Exception {
        for (String l1 : HOLDS.keySet()) {
            for (String l2 : RELATION.keySet()) {
                for (String l3 : HOLDS.keySet()) {
                    String role = (l3.equals("DENIED") ? HOLDS_WITHOUT_LOGIN : HOLDS).get(l1);
                    JsonNode d = compared(layers(role, RELATION.get(l2), l3.equals("UNKNOWN") ? null : PASSWORD));
                    String whole = List.of(l1, l2, l3).contains("DENIED") ? "DENIED" : List.of(l1, l2, l3).contains("UNKNOWN") ? "UNKNOWN" : "CONFIRMED";
                    assertThat(outcomes(d)).isEqualTo(List.of(whole, l1, l2, l3));
                    List<String> causes = new ArrayList<>();
                    if (l2.equals("DENIED")) {
                        causes.add("no-policy-lets-a-row-through ");
                    }
                    if (l1.equals("DENIED")) {
                        causes.add("privilege-not-held SELECT");
                    }
                    if (l3.equals("DENIED")) {
                        causes.add("role-cannot-log-in ");
                    }
                    assertThat(causes(d)).as("%s %s %s", l1, l2, l3).isEqualTo(causes);
                }
            }
        }
    }

    @Test
    @DisplayName("The assumption about the login is a part of the question: without one nothing is CONFIRMED, and the two are not the same")
    void assumption() throws Exception {
        String open = RELATION.get("CONFIRMED");
        for (String login : List.of(PASSWORD, NO_PASSWORD)) {
            JsonNode d = compared(layers("20001", open, login));
            assertThat(d.get("outcome").asString()).isEqualTo("CONFIRMED");
            assertThat(d.get("conditionalOn").toString()).isEqualTo("[\"postgresql-login\"]");
            assertThat(d.get("definitive").asBoolean()).isFalse();
            for (JsonNode layer : d.get("layers")) {
                assertThat(layer.get("provenance").get("assumptions").toString()).isEqualTo("{\"postgresql-login\":\"" + login + "\"}");
            }
        }
        JsonNode none = compared(layers("20001", open, null));
        assertThat(outcomes(none)).containsExactly("UNKNOWN", "CONFIRMED", "CONFIRMED", "UNKNOWN");
        assertThat(reasons(none.get("layers").get("login"))).containsExactly("pg-hba-not-observed");
        assertThat(none.get("layers").get("login").get("provenance").get("assumptions")).isEmpty();
        assertThat(causes(compared(layers("20022", open, PASSWORD)))).containsExactly("password-expired ");
        assertThat(compared(layers("20022", open, NO_PASSWORD)).get("outcome").asString()).isEqualTo("CONFIRMED");
    }

    @Test
    @DisplayName("Causes: every one that denies, and no privilege that may be held on every column")
    void causes() throws Exception {
        String open = RELATION.get("CONFIRMED");
        JsonNode columns = compared(layers("20003", open, PASSWORD));
        assertThat(outcomes(columns)).containsExactly("UNKNOWN", "UNKNOWN", "CONFIRMED", "CONFIRMED");
        assertThat(columns.get("privileges").get(2).get("outcome").asString()).as("held on a column, not on the relation").isEqualTo("DENIED");
        assertThat(causes(columns)).isEmpty();
        JsonNode noLogin = compared(layers("20013", open, PASSWORD));
        assertThat(noLogin.get("privileges").get(2).get("outcome").asString()).isEqualTo("DENIED");
        assertThat(causes(noLogin)).containsExactly("role-cannot-log-in ");
        ObjectNode shut = question(LAYERS, "20003", "READ_ROWS", "schema:shut.s/6.30001", PASSWORD);
        assertThat(causes(compared(shut))).as("the layer is denied by another privilege").containsExactly("privilege-not-held CONNECT");
        ((ObjectNode) shut.get("request")).put("command", "DELETE_ROWS");
        assertThat(causes(compared(shut))).as("nobody can be granted DELETE on a column").containsExactly("privilege-not-held CONNECT", "privilege-not-held DELETE");
        assertThat(causes(compared(layers("20023", open, NO_PASSWORD)))).containsExactly("role-connection-limit-is-zero ");
    }

    @Test
    @DisplayName("A role that could begin as another, a policy, a view and a schema that was not observed are UNKNOWN with their reason")
    void limitsOfTheLayers() throws Exception {
        JsonNode switcher = compared(layers("20021", RELATION.get("CONFIRMED"), PASSWORD));
        assertThat(outcomes(switcher)).containsExactly("UNKNOWN", "UNKNOWN", "CONFIRMED", "CONFIRMED");
        assertThat(reasons(switcher.get("layers").get("privileges"))).containsExactly("role-settings-not-observed");
        assertThat(switcher.get("layers").get("privileges").get("reasons").toString()).contains("pg.role/20001");
        assertThat(causes(switcher)).isEmpty();
        assertThat(reasons(switcher.get("privileges").get(2))).as("the privilege itself is not held").contains("identity-switch-available", "indirect-paths-not-modelled");
        JsonNode byColumn = compared(layers("20024", RELATION.get("CONFIRMED"), PASSWORD));
        assertThat(outcomes(byColumn)).as("20003 may hold every column").containsExactly("UNKNOWN", "UNKNOWN", "CONFIRMED", "CONFIRMED");
        assertThat(byColumn.get("layers").get("privileges").get("reasons").toString()).contains("role-settings-not-observed", "pg.role/20003");
        ObjectNode shut = question(LAYERS, "20021", "READ_ROWS", "schema:shut.s/6.30001", PASSWORD);
        assertThat(causes(compared(shut))).as("CONNECT is asked for before the settings are read").contains("privilege-not-held CONNECT");
        assertThat(reasons(compared(layers("20001", RELATION.get("UNKNOWN"), PASSWORD)).get("layers").get("rowSecurity"))).containsExactly("policy-not-evaluated");
        assertThat(reasons(compared(layers("20001", VIEW, PASSWORD)).get("layers").get("rowSecurity"))).containsExactly("view-definition-not-observed");
        JsonNode ghost = compared(question(LAYERS, "20001", "READ_ROWS", "schema:app.ghost/5.30005", PASSWORD));
        assertThat(ghost.get("privileges").get(1).get("on").get("nativeId").asString()).as("a name, because there is no OID").isEqualTo("database:app/ghost");
        assertThat(reasons(ghost.get("privileges").get(1))).containsExactly("object-not-observed");
    }

    @Test
    @DisplayName("Examples for the console, recorded over HTTP")
    void examples() throws Exception {
        String open = RELATION.get("CONFIRMED");
        String closed = RELATION.get("DENIED");
        String filtered = RELATION.get("UNKNOWN");
        Map<String, ObjectNode> all = new TreeMap<>(Map.of("confirmed-with-password", layers("20001", open, PASSWORD), "confirmed-without-password", layers("20001", open, NO_PASSWORD),
                "unknown-no-assumption", layers("20001", open, null), "denied-privilege", layers("20002", open, PASSWORD), "denied-no-policy", layers("20001", closed, PASSWORD),
                "denied-login", layers("20011", open, PASSWORD), "denied-many-causes", layers("20012", closed, PASSWORD), "unknown-policy", layers("20001", filtered, PASSWORD),
                "unknown-view", layers("20001", VIEW, PASSWORD), "unknown-columns", layers("20003", open, PASSWORD)));
        all.putAll(Map.of("denied-login-and-columns", layers("20013", open, PASSWORD), "unknown-role-settings", layers("20021", open, PASSWORD),
                "denied-connect-and-columns", question(LAYERS, "20003", "READ_ROWS", "schema:shut.s/6.30001", PASSWORD),
                "denied-password-expired", layers("20022", open, PASSWORD), "unknown-schema-not-observed", question(LAYERS, "20001", "READ_ROWS", "schema:app.ghost/5.30005", PASSWORD)));
        Files.createDirectories(EXAMPLES);
        for (var e : all.entrySet()) {
            JsonNode d = compared(e.getValue());
            assertThat(d.get("outcome").asString()).as(e.getKey()).isEqualToIgnoringCase(e.getKey().substring(0, e.getKey().indexOf('-')));
            Files.writeString(EXAMPLES.resolve(e.getKey() + ".json"), JSON.writerWithDefaultPrettyPrinter().writeValueAsString(d) + "\n");
        }
    }

    // --- Who may ask, and what is refused --------------------------------------------------------

    @Test
    @DisplayName("VR-004: no answer without the role; a refusal has a code and no outcome; nothing is written but the audit event")
    void refusals() throws Exception {
        ObjectNode ok = layers("20001", RELATION.get("CONFIRMED"), PASSWORD);
        String observations = ProjectionApiIT.observationState();
        String viewer = ISSUER.token(c -> c.claim("resource_access", Map.of("identivyr-core-api", Map.of("roles", List.of("viewer")))));
        assertThat(send("POST", EVALUATIONS, null, ok.toString()).statusCode()).isEqualTo(401);
        HttpResponse<String> forbidden = send("POST", EVALUATIONS, viewer, ok.toString());
        assertThat(forbidden.statusCode() + forbidden.body()).isEqualTo("403");

        long before = headSequence();
        refused(question(LAYERS, "canary", "READ_ROWS", S + "/5.30001", null), "invalid-question");
        refused(question(LAYERS, "20001", "canary", S + "/5.30001", null), "invalid-question");
        refused(question(LAYERS, "20001", "READ_ROWS", "canary", null), "invalid-question");
        refused(question(LAYERS, "20001", "READ_ROWS", S + "/5.30001", "canary"), "invalid-question");
        ObjectNode person = ok.deepCopy();
        person.putObject("subject").put("kind", "person").put("identityId", "canary");
        refused(person, "person-not-supported");
        refused(ok.deepCopy().put("evaluatedAt", "canary"), "unknown-field");
        refused(question("no-such-source", "20001", "READ_ROWS", S + "/5.30001", null), "unknown-source");
        String events = eventsAfter(before);
        assertThat(events.lines()).hasSize(7).allMatch(l -> l.startsWith("admin.access.evaluated FAILURE"));
        assertThat(Chance.without(events)).doesNotContain("canary", "no-such-source", "20001");

        ObjectNode inverse = ok.deepCopy().put("format", "inverse-access-question/1");
        inverse.remove(List.of("subject", "hypotheses"));
        HttpResponse<String> notOffered = send("POST", INVERSE, ISSUER.adminToken(), inverse.toString());
        assertThat(notOffered.statusCode()).isEqualTo(422);
        JsonNode why = JSON.readTree(notOffered.body());
        assertThat(why.get("code").asString()).isEqualTo("inverse-not-supported");
        Files.createDirectories(EXAMPLES);
        Files.writeString(EXAMPLES.resolve("refusal-inverse-not-supported.json"), JSON.writerWithDefaultPrettyPrinter().writeValueAsString(why) + "\n");
        assertThat(ProjectionApiIT.observationState()).isEqualTo(observations);
    }

    @Test
    @DisplayName("NFR-018: a question is taken only with the fields that the description permits, in both directions")
    void onlyTheDescribedFields() throws Exception {
        String good = layers("20001", RELATION.get("CONFIRMED"), PASSWORD).toString();
        for (var variant : ApiDescription.read(CoreApiWitness.FILE).variants("POST " + EVALUATIONS, good).entrySet()) {
            assertThat(send("POST", EVALUATIONS, ISSUER.adminToken(), variant.getKey()).statusCode() == 200).as(variant.getKey()).isEqualTo(variant.getValue());
        }
    }

    private void refused(ObjectNode q, String code) throws Exception {
        HttpResponse<String> r = send("POST", EVALUATIONS, ISSUER.adminToken(), q.toString());
        JsonNode d = JSON.readTree(r.body());
        assertThat(r.statusCode() + " " + d.get("format").asString() + " " + d.get("code").asString()).as(q.toString()).isEqualTo("422 access-refusal/1 " + code);
        assertThat(d.has("outcome")).isFalse();
        assertThat(r.body()).doesNotContain("canary");
    }

    @Test
    @DisplayName("The audit holds the domain, the source and the digest of the question; neither it nor the log holds who was asked about, or the answer")
    void audit(CapturedOutput output) throws Exception {
        long before = headSequence();
        JsonNode d = compared(layers("20012", RELATION.get("DENIED"), PASSWORD));
        String events = eventsAfter(before);
        assertThat(events.lines()).singleElement().asString().startsWith("admin.access.evaluated SUCCESS source_system " + LAYERS)
                .contains("\"domain\":\"postgresql-rows\"", "\"result\":\"answered\"", d.get("digests").get("question").asString(),
                        d.get("layers").get("privileges").get("provenance").get("evaluatedAt").asString());
        assertThat(Chance.without(events)).doesNotContain("20012", "5.30002", "DENIED", PASSWORD, "privilege-not-held");
        assertThat(Chance.without(output.getAll())).doesNotContain("20012", "5.30002");
    }

    @Test
    @DisplayName("One question has one amount of work, for the privileges and the layers together: beyond it there is a refusal, never an UNKNOWN")
    void workOfOneQuestion() {
        AccessQuestion q = read(layers("20021", RELATION.get("UNKNOWN"), PASSWORD));
        Asker asker = new Asker("someone", () -> true);
        Map<String, Object> whole = service.evaluate(q, asker).document(q);
        long enough = 1;
        while (enough < 10_000 && refusedForWork(q, asker, enough)) {
            enough++;
        }
        assertThat(enough).isBetween(2L, 9_999L);
        assertThat(service.evaluate(q, asker, enough).document(q).get("outcome")).isEqualTo(whole.get("outcome"));
    }

    private boolean refusedForWork(AccessQuestion q, Asker asker, long maxWork) {
        try {
            service.evaluate(q, asker, maxWork);
            return false;
        } catch (AccessRefusal r) {
            assertThat(r.kind() + " " + r.code()).isEqualTo("BOUND work-limit");
            return true;
        }
    }

    @Test
    @DisplayName("The capabilities offer it beside the other domains, which are as they were, with its commands, assumptions and limits")
    void capabilities() throws Exception {
        JsonNode domains = JSON.readTree(send("GET", CAPABILITIES, ISSUER.adminToken(), null).body()).get("domains");
        assertThat(domains.valueStream().map(d -> d.get("domain").asString())).containsExactly("kubernetes-rbac", "postgresql-privileges", "active-directory-membership", "postgresql-rows");
        JsonNode rows = domains.get(3);
        assertThat(rows.get("evaluationFormat").asString()).isEqualTo("row-access-evaluation/1");
        assertThat(rows.get("actions").toString()).isEqualTo("{\"pg.relation\":[\"READ_ROWS\",\"INSERT_ROWS\",\"UPDATE_ROWS\",\"DELETE_ROWS\"]}");
        assertThat(rows.get("hypothesisValues").toString()).isEqualTo("{\"login\":[\"" + PASSWORD + "\",\"" + NO_PASSWORD + "\"]}");
        assertThat(rows.get("questions").toString() + rows.get("outcomes")).isEqualTo("[\"forward\"][\"CONFIRMED\",\"DENIED\",\"UNKNOWN\"]");
        assertThat(texts(rows.get("sources"))).contains(GOLDEN, LAYERS);
        JsonNode d = compared(layers("20001", RELATION.get("CONFIRMED"), PASSWORD));
        assertThat(rows.get("limits")).isEqualTo(d.get("limits"));
        // The three evaluators are named as they name themselves, and take as given what they say.
        List<String> named = new ArrayList<>();
        List<String> answered = new ArrayList<>();
        rows.get("evaluators").forEach(e -> named.add(e.get("layer").asString() + e.get("evaluator").asString() + e.get("evaluatorVersion").asString()));
        d.get("layers").forEach(l -> answered.add(l.get("layer").asString() + l.get("provenance").get("evaluator").asString() + l.get("provenance").get("evaluatorVersion").asString()));
        assertThat(named).isEqualTo(answered);
        assertThat(rows.get("assumptions")).isEqualTo(d.get("layers").get("login").get("provenance").get("domain"));
        Files.createDirectories(EXAMPLES);
        Files.writeString(EXAMPLES.resolve("capabilities-domain.json"), JSON.writerWithDefaultPrettyPrinter().writeValueAsString(rows) + "\n");
    }

    // --- Helpers ---------------------------------------------------------------------------------

    private static String eventsAfter(long sequence) {
        return DB.superuser("SELECT string_agg(event_type || ' ' || outcome || ' ' || target_type || ' ' || target_id || ' ' || payload::text, E'\\n' "
                + "ORDER BY sequence) FROM identivyr.ledger_event WHERE sequence > " + sequence);
    }

    private static long headSequence() {
        return Long.parseLong(DB.superuser("SELECT last_sequence FROM identivyr.ledger_head"));
    }

    private HttpResponse<String> send(String method, String path, String token, String body) throws IOException, InterruptedException {
        var builder = HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + port + path)).timeout(Duration.ofSeconds(60)).header("Content-Type", "application/json")
                .method(method, body == null ? HttpRequest.BodyPublishers.noBody() : HttpRequest.BodyPublishers.ofString(body));
        if (token != null) {
            builder.header("Authorization", "Bearer " + token);
        }
        return http.send(builder.build(), HttpResponse.BodyHandlers.ofString());
    }
}
