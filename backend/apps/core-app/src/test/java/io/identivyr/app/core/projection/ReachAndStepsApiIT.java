package io.identivyr.app.core.projection;

import static io.identivyr.app.core.projection.ProjectionLab.grant;
import static org.assertj.core.api.Assertions.assertThat;

import io.identivyr.app.core.access.AccessEvaluationService;
import io.identivyr.app.core.access.AskedQuestion;
import io.identivyr.app.core.access.Asker;
import io.identivyr.app.core.access.ListAnswer;
import io.identivyr.app.core.access.QuestionReader;
import io.identivyr.app.core.access.ReachQuestion;
import io.identivyr.app.core.access.SourceLoader;
import io.identivyr.app.core.access.SourceLoader.Loaded;
import io.identivyr.app.core.access.SourceLoadingProperties;
import io.identivyr.app.core.access.StepsQuestion;
import io.identivyr.app.core.api.CoreApiWitness;
import io.identivyr.app.core.observation.ConnectorAuthorization;
import io.identivyr.app.core.observation.ObservationIngestProperties;
import io.identivyr.app.core.observation.ObservationIngestProperties.Grant;
import io.identivyr.app.core.persistence.PlatformTestDatabase;
import io.identivyr.app.core.security.LocalIssuer;
import io.identivyr.observation.CoverageStatus;
import io.identivyr.testsupport.TestPorts;
import io.identivyr.testsupport.api.ApiDescription;
import io.identivyr.testsupport.api.JsonSchema;
import io.identivyr.testsupport.api.ShowsApi;
import java.io.IOException;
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
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.stream.IntStream;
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
 * What a PostgreSQL role and a principal of Active Directory reach (FR-049), and whom a ServiceAccount or a role could become step after
 * step (FR-048), through HTTP, the real store and the real evaluators. Every document is compared with what the evaluator says without the
 * API about the same facts, and every privilege, group and first step with the question about it alone.
 */
@ShowsApi(value = "POST /api/v1/admin/access/step-chains", also = {"AccessReach/oneOf/1", "AccessReach/oneOf/2"})
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
@ExtendWith(OutputCaptureExtension.class)
class ReachAndStepsApiIT {

    private static final String BASE = "/api/v1/admin/access";
    private static final String EVALUATIONS = BASE + "/evaluations";
    private static final String REACH = BASE + "/reach-evaluations";
    private static final String STEPS = BASE + "/step-chains";
    private static final LocalIssuer ISSUER = new LocalIssuer();
    private static final PlatformTestDatabase DB = PlatformTestDatabase.shared();
    private static final JsonMapper JSON = JsonMapper.builder().build();
    private static final JsonSchema ROLE_SCHEMA = JsonSchema.load("role-reach-evaluation-1.schema.json");
    private static final JsonSchema MEMBERSHIP_SCHEMA = JsonSchema.load("membership-reach-evaluation-1.schema.json");
    private static final JsonSchema STEPS_SCHEMA = JsonSchema.load("access-steps-evaluation-1.schema.json");
    private static final Path EXAMPLES = Path.of("target", "access-api", "lists");
    private static final String K8S = ProjectionLab.key("steps");
    private static final String PG = ProjectionLab.key("roles");
    private static final String AD = ProjectionLab.key("groups");
    /** More groups than an answer names. */
    private static final String AD_WIDE = ProjectionLab.key("groups-many");
    private static final String AD_GONE = ProjectionLab.key("groups-gone");
    private static final int MANY = 1_001;
    private static final String S = "schema:app.s";
    private static final String OU = "subtree:ou=corp";
    private static final String GRP = "pg.role";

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

    private static List<Grant> kubernetes() {
        List<String> parts = List.of("k8s.policy-rule", "k8s.binding-subject");
        List<String> links = List.of("k8s.has-rule", "k8s.has-subject");
        List<Grant> out = new ArrayList<>(List.of(grant("cluster", Stream.concat(Stream.of("k8s.cluster-role", "k8s.cluster-role-binding"), parts.stream()).toList(), links)));
        for (String namespace : List.of("a", "b", "c", "d")) {
            out.add(grant("namespace:" + namespace, Stream.concat(Stream.of("k8s.role", "k8s.role-binding", "k8s.service-account"), parts.stream()).toList(), links));
        }
        return out;
    }

    private static List<Grant> postgresql() {
        List<String> inDatabase = List.of("pg.owned-by", "pg.acl-on", "pg.acl-grantee");
        return List.of(grant("cluster", List.of("pg.role", "pg.membership", "pg.database", "pg.acl-entry"),
                List.of("pg.member", "pg.granted-role", "pg.owned-by", "pg.acl-on", "pg.acl-grantee")),
                grant("database:app", List.of("pg.schema", "pg.acl-entry"), inDatabase), grant(S, List.of("pg.relation", "pg.acl-entry"), inDatabase));
    }

    private static List<Grant> directory() {
        return List.of(grant(OU, List.of("ad.user", "ad.group"), List.of("ad.member-of", "ad.primary-group")));
    }

    private static final int METRICS_PORT = TestPorts.reserve();

    @DynamicPropertySource
    static void configure(DynamicPropertyRegistry registry) {
        registry.add("identivyr.metrics.port", () -> METRICS_PORT);
        DB.register(registry);
        registry.add("identivyr.security.admin-oidc.issuer-uri", ISSUER::issuer);
        registry.add("identivyr.security.admin-oidc.jwk-set-uri", ISSUER::jwkSetUri);
        registry.add("identivyr.observation-ingest.clients[0].identity", () -> ProjectionLab.PEER);
        instance(registry, 0, K8S, "kubernetes", kubernetes());
        instance(registry, 1, PG, "postgresql", postgresql());
        instance(registry, 2, AD, "active-directory", directory());
        instance(registry, 3, AD_WIDE, "active-directory", directory());
    }

    private static void instance(DynamicPropertyRegistry registry, int i, String source, String type, List<Grant> grants) {
        String p = "identivyr.observation-ingest.clients[0].connector-instances[" + i + "].";
        Map.of("id", source, "source", source, "connector-type", type, "modes[0]", "FULL", "capabilities[0]", "FULL_DISCOVERY", "source-identity", source)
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
        ProjectionLab lab = new ProjectionLab(DB).configure(K8S, K8S, "kubernetes", K8S, kubernetes().toArray(Grant[]::new))
                .configure(PG, PG, "postgresql", PG, postgresql().toArray(Grant[]::new));
        for (String source : List.of(AD, AD_WIDE, AD_GONE)) {
            lab.configure(source, source, "active-directory", source, directory().toArray(Grant[]::new));
        }
        lab.now = Instant.now().minusSeconds(120);
        cluster(lab.run(K8S));
        roles(lab.run(PG));
        for (String source : List.of(AD, AD_GONE)) {
            groups(lab.run(source).connectorVersion("0.2.0"));
        }
        ProjectionLab.Run wide = lab.run(AD_WIDE).connectorVersion("0.2.0").object(OU, "ad.user", guid("ann"));
        IntStream.range(0, MANY).forEach(i -> wide.object(OU, "ad.group", guid("g" + i)));
        assertThat(wide.publish()).isEqualTo("PUBLISHED");
    }

    /**
     * The account runner may create pods in a, b, c and d. Of the account named by the role deputy, relay in b may create pods in a, and deputy in a may
     * impersonate relay. Nobody saw an account in c, whose list is not whole, nor was that of d; b names one that was not observed. Whether odd may
     * impersonate anybody is not known, because the role was not observed.
     */
    private static void cluster(ProjectionLab.Run r) {
        for (String a : List.of("a:runner", "a:deputy", "a:odd", "b:relay", "d:last")) {
            r.object("namespace:" + a.split(":")[0], "k8s.service-account", "sa-" + a, "name", a.split(":")[1]);
        }
        clusterRole(r, "pods", "[\"create\"]", "[\"pods\"]", null);
        clusterRole(r, "act-as-relay", "[\"impersonate\"]", "[\"serviceaccounts\"]", "[\"relay\"]");
        for (String namespace : List.of("a", "b", "c", "d")) {
            bind(r, namespace, "runs-" + namespace, "pods", "a:runner");
        }
        bind(r, "b", "acts", "act-as-relay", "a:deputy");
        bind(r, "a", "relays", "pods", "b:relay");
        bind(r, "a", "ghosts", "pods", "b:ghost");
        bind(r, "b", "missing", "not-observed", "a:odd");
        bind(r, "b", "acts-too", "act-as-relay", "a:odd");
        for (String namespace : List.of("c", "d")) {
            r.status("namespace:" + namespace, "k8s.service-account", CoverageStatus.PARTIAL);
        }
        r.publish();
    }

    private static void clusterRole(ProjectionLab.Run r, String name, String verbs, String resources, String names) {
        List<String> rule = new ArrayList<>(List.of("verbs", verbs, "api_groups", "[\"\"]", "resources", resources));
        if (names != null) {
            rule.addAll(List.of("resource_names", names));
        }
        r.object("cluster", "k8s.cluster-role", "R-" + name, "name", name, "rule_count", "1")
                .object("cluster", "k8s.policy-rule", "R-" + name + ":1", rule.toArray(String[]::new))
                .relationship("cluster", "k8s.has-rule", "k8s.cluster-role", "R-" + name, "k8s.policy-rule", "R-" + name + ":1");
    }

    private static void bind(ProjectionLab.Run r, String namespace, String id, String role, String account) {
        String partition = "namespace:" + namespace;
        r.object(partition, "k8s.role-binding", id, "name", id, "role_ref_kind", "ClusterRole", "role_ref_name", role, "subject_count", "1")
                .object(partition, "k8s.binding-subject", id + ":1", "kind", "ServiceAccount", "name", account.split(":")[1], "namespace", account.split(":")[0])
                .relationship(partition, "k8s.has-subject", "k8s.role-binding", id, "k8s.binding-subject", id + ":1");
    }

    /**
     * Role 20001 inherits from 20002, may switch to 20003 and to 20005, of which it is not known whether it is a superuser; 20003 administers 20004, and
     * 20004 may switch to the superuser. What kind of membership 20006 has in 20002 is not known, nor that of 20008 in pg_read_all_data, in which 20007 is.
     * Of 20009 a membership says no role.
     */
    private static void roles(ProjectionLab.Run r) {
        Map.ofEntries(Map.entry("3373", "pg_monitor"), Map.entry("3374", "pg_read_all_settings"), Map.entry("3375", "pg_read_all_stats"),
                Map.entry("3377", "pg_stat_scan_tables"), Map.entry("4200", "pg_signal_backend"), Map.entry("4544", "pg_checkpoint"),
                Map.entry("4550", "pg_use_reserved_connections"), Map.entry("4569", "pg_read_server_files"), Map.entry("4570", "pg_write_server_files"),
                Map.entry("4571", "pg_execute_server_program"), Map.entry("6171", "pg_database_owner"), Map.entry("6181", "pg_read_all_data"),
                Map.entry("6182", "pg_write_all_data"), Map.entry("6304", "pg_create_subscription"))
                .forEach((oid, name) -> role(r, oid, "name", name, "superuser", "false", "inherit", "true", "can_login", "false"));
        role(r, "10", "superuser", "true", "inherit", "true", "can_login", "true");
        for (String oid : List.of("20001", "20002", "20003", "20004", "20006", "20007", "20008", "20009")) {
            role(r, oid, "superuser", "false", "inherit", "true", "can_login", String.valueOf(!oid.equals("20002")));
        }
        role(r, "20005", "inherit", "true");
        member(r, "m1", "20001", "20002", "true", "false", "false");
        member(r, "m2", "20001", "20003", "false", "true", "false");
        member(r, "m3", "20001", "20005", "false", "true", "false");
        member(r, "m4", "20003", "20004", "false", "false", "true");
        member(r, "m5", "20004", "10", "false", "true", "false");
        member(r, "m6", "20006", "20002", null, null, "false");
        member(r, "m7", "20007", "6181", "true", "false", "false");
        member(r, "m8", "20008", "6181", null, "false", "false");
        member(r, "m9", "20009", null, "false", "true", "false");
        r.object("cluster", "pg.database", "5", "name", "app", "acl_state", "default").relationship("cluster", "pg.owned-by", "pg.database", "5", GRP, "10");
        r.object("database:app", "pg.schema", "5.100", "name", "s", "acl_state", "default").relationship("database:app", "pg.owned-by", "pg.schema", "5.100", GRP, "10");
        relation(r, "5.30001", "10", "explicit");
        relation(r, "5.30002", "20002", "default");
        relation(r, "5.30003", "10", "empty");
        entry(r, "relation:5.30001/20002/10", "5.30001", "20002", "SELECT", null);
        entry(r, "column:5.30003.2/public/10", "5.30003", null, "UPDATE", "2");
        assertThat(r.publish()).isEqualTo("PUBLISHED");
    }

    private static void role(ProjectionLab.Run r, String oid, String... facts) {
        r.object("cluster", GRP, oid, facts);
    }

    /** @param in {@code null}: which role is not observed */
    private static void member(ProjectionLab.Run r, String id, String who, String in, String inherit, String set, String admin) {
        List<String> facts = new ArrayList<>(List.of("admin_option", admin));
        if (inherit != null) {
            facts.addAll(List.of("inherit_option", inherit));
        }
        if (set != null) {
            facts.addAll(List.of("set_option", set));
        }
        r.object("cluster", "pg.membership", id, facts.toArray(String[]::new)).relationship("cluster", "pg.member", "pg.membership", id, GRP, who);
        if (in != null) {
            r.relationship("cluster", "pg.granted-role", "pg.membership", id, GRP, in);
        }
    }

    private static void relation(ProjectionLab.Run r, String id, String owner, String acl) {
        r.object(S, "pg.relation", id, "kind", "table", "acl_state", acl).relationship(S, "pg.owned-by", "pg.relation", id, GRP, owner);
    }

    /** @param to {@code null}: everybody */
    private static void entry(ProjectionLab.Run r, String id, String relation, String to, String privileges, String column) {
        List<String> facts = new ArrayList<>(List.of("object_kind", column == null ? "relation" : "column", "privileges", privileges, "grantee_public",
                String.valueOf(to == null)));
        if (column != null) {
            facts.addAll(List.of("column_number", column));
        }
        r.object(S, "pg.acl-entry", id, facts.toArray(String[]::new)).relationship(S, "pg.acl-on", "pg.acl-entry", id, "pg.relation", relation);
        if (to != null) {
            r.relationship(S, "pg.acl-grantee", "pg.acl-entry", id, GRP, to);
        }
    }

    /** ann is in team, team in division, and everybody is the primary group of ann. Of bob the primary group was not read. Nobody saw whom outside has. */
    private static void groups(ProjectionLab.Run r) {
        List.of("ann", "bob").forEach(u -> r.object(OU, "ad.user", guid(u)));
        List.of("team", "division", "everybody", "empty").forEach(g -> r.object(OU, "ad.group", guid(g)));
        assertThat(r.relationship(OU, "ad.primary-group", "ad.user", guid("ann"), "ad.group", guid("everybody"))
                .relationship(OU, "ad.member-of", "ad.user", guid("ann"), "ad.group", guid("team"))
                .relationship(OU, "ad.member-of", "ad.group", guid("team"), "ad.group", guid("division")).publish()).isEqualTo("PUBLISHED");
    }

    private static String guid(String name) {
        return UUID.nameUUIDFromBytes(name.getBytes(StandardCharsets.UTF_8)).toString();
    }

    @AfterAll
    static void stopIssuer() {
        ISSUER.close();
    }

    // --- The questions ---------------------------------------------------------------------------

    private static ObjectNode role(String oid, String within) {
        ObjectNode q = JSON.createObjectNode().put("format", "access-reach-question/1").put("domain", "postgresql-privileges").put("source", PG);
        q.putObject("subject").put("kind", "role").put("nativeId", oid);
        return q.put("within", within);
    }

    private static ObjectNode principal(String source, String type, String name) {
        ObjectNode q = JSON.createObjectNode().put("format", "access-reach-question/1").put("domain", "active-directory-membership").put("source", source);
        q.putObject("subject").put("kind", "account").put("type", type).put("nativeId", guid(name));
        return q.putNull("within");
    }

    private static ObjectNode stepsOfRole(String oid) {
        ObjectNode q = JSON.createObjectNode().put("format", "access-steps-question/1").put("domain", "postgresql-privileges").put("source", PG);
        q.putObject("subject").put("kind", "role").put("nativeId", oid);
        return q;
    }

    private static ObjectNode stepsOfAccount(String account) {
        ObjectNode q = JSON.createObjectNode().put("format", "access-steps-question/1").put("domain", "kubernetes-rbac").put("source", K8S);
        q.putObject("subject").put("kind", "user").put("name", "system:serviceaccount:" + account);
        return q;
    }

    /** Asks over HTTP, checks the schema, and compares the document with the evaluator asked without the API about the facts as they were then. */
    private JsonNode compared(ObjectNode q, String example) throws Exception {
        boolean steps = q.get("format").asString().equals("access-steps-question/1");
        JsonSchema schema = steps ? STEPS_SCHEMA : q.get("domain").asString().startsWith("postgresql") ? ROLE_SCHEMA : MEMBERSHIP_SCHEMA;
        Instant before = Instant.now();
        HttpResponse<String> response = send("POST", steps ? STEPS : REACH, ISSUER.adminToken(), q.toString());
        Instant after = Instant.now();
        assertThat(response.statusCode()).as(response.body()).isEqualTo(200);
        assertThat(response.headers().firstValue("Cache-Control").orElse("")).contains("no-store");
        JsonNode d = JSON.readTree(response.body());
        assertThat(schema.errors(d)).as(d.toPrettyString()).isEmpty();
        Instant at = Instant.parse(d.get("provenance").get("evaluatedAt").asString());
        assertThat(at).isBetween(before.minusMillis(1), after);
        var projection = new JdbcCurrentStateProjection(dataSource, authorization, projectionProperties, ingest.abandonOpenRunsAfter(), Clock.fixed(at, ZoneOffset.UTC));
        Loaded loaded = (Loaded) new SourceLoader(projection, loading.bounds()).load(List.of(q.get("source").asString()));
        AskedQuestion read = read(q);
        ListAnswer answer = switch (read) {
            case ReachQuestion r -> r.evaluator().answer(loaded, Long.MAX_VALUE);
            case StepsQuestion s -> s.evaluator().answer(loaded, Long.MAX_VALUE);
            default -> throw new IllegalStateException();
        };
        assertThat(d).isEqualTo(JSON.valueToTree(answer.document(read)));
        if (example != null) {
            Files.writeString(Files.createDirectories(EXAMPLES).resolve(example + ".json"), JSON.writerWithDefaultPrettyPrinter().writeValueAsString(d) + "\n");
        }
        return d;
    }

    private AskedQuestion read(ObjectNode q) {
        byte[] body = q.toString().getBytes(StandardCharsets.UTF_8);
        return q.get("format").asString().equals("access-steps-question/1") ? questions.readSteps(body) : questions.readReach(body);
    }

    private JsonNode alone(String domain, String source, JsonNode subject, Map<String, String> request) throws Exception {
        ObjectNode q = JSON.createObjectNode().put("format", "access-question/1").put("domain", domain).put("source", source);
        q.set("subject", subject);
        ObjectNode asked = q.putObject("request");
        request.forEach(asked::put);
        HttpResponse<String> r = send("POST", EVALUATIONS, ISSUER.adminToken(), q.toString());
        assertThat(r.statusCode()).as(r.body()).isEqualTo(200);
        return JSON.readTree(r.body());
    }

    // --- What a role has ---------------------------------------------------------------------------

    @Test
    @DisplayName("What a role has: every privilege on a line has the outcome, the currency and the reasons of the question about it alone")
    void roleReach() throws Exception {
        JsonNode d = compared(role("20001", null), "role");
        assertThat(d.get("subjectObserved").asBoolean()).isTrue();
        assertThat(d.get("superuser").asBoolean()).isFalse();
        assertThat(d.get("complete").asBoolean()).as("other databases may not be configured").isFalse();
        assertThat(d.get("why").toString()).contains("only-configured-databases-and-schemas");
        assertThat(lines(d, l -> l.get("object").get("nativeId").asString() + "/" + l.get("column") + "/" + l.get("privileges").valueStream()
                .map(p -> p.get("privilege").asString() + ":" + p.get("by").asString()).toList()))
                .contains("5.30001/null/[SELECT:granted]", "5.30003/2/[UPDATE:granted-to-public]", "5/null/[CONNECT:public-has-the-default-privileges, "
                        + "TEMPORARY:public-has-the-default-privileges]");
        assertThat(d.get("otherRoles").valueStream().map(o -> o.get("role").get("nativeId").asString() + " " + o.get("superuser"))).containsExactlyInAnyOrder("20003 false", "20005 null");
        assertThat(compared(role("20001", S), "role-in-a-schema").get("complete").asBoolean()).isTrue();
        assertThat(compared(role("20001", "database:app"), null).get("lines")).isEqualTo(d.get("lines"));
        assertThat(compared(role("20001", "schema:app.none"), null).get("why").toString()).contains("boundary-not-observed");
        for (JsonNode l : d.get("lines")) {
            for (JsonNode p : l.get("privileges")) {
                same(p, alone("postgresql-privileges", PG, d.get("question").get("subject"), onLine(l, p.get("privilege").asString())));
            }
        }
        // What is on no line, and of which the partition says nothing, is not held.
        assertThat(d.get("partitions").valueStream().allMatch(p -> p.get("why").isEmpty())).isTrue();
        assertThat(alone("postgresql-privileges", PG, d.get("question").get("subject"), Map.of("privilege", "DELETE", "type", "pg.relation", "nativeId", S + "/5.30001"))
                .get("directAccess")).isNull();
    }

    private static Map<String, String> onLine(JsonNode line, String privilege) {
        String partition = line.get("partition").asString();
        String id = line.get("object").get("nativeId").asString();
        boolean column = !line.get("column").isNull();
        String type = column ? "pg.column" : line.get("object").get("type").asString();
        return Map.of("privilege", privilege, "type", type, "nativeId", type.equals("pg.database") ? id : partition + "/" + id + (column ? "/" + line.get("column") : ""));
    }

    private static void same(JsonNode listed, JsonNode alone) {
        assertThat(List.of(listed.get("outcome"), listed.get("currency"), listed.get("reasons"))).as(listed.toString())
                .isEqualTo(List.of(alone.get("outcome"), alone.get("currency"), alone.get("reasons")));
    }

    @Test
    @DisplayName("What holds everywhere is said once, and what is not known of the role is never silence")
    void rolesInDoubt() throws Exception {
        JsonNode superuser = compared(role("10", null), "role-superuser");
        assertThat(superuser.get("superuser").asBoolean()).isTrue();
        assertThat(superuser.get("everywhere").valueStream().map(e -> e.get("rule").asString() + " " + e.get("privilege") + " " + e.get("type").asString()))
                .containsExactly("superuser null pg.database", "superuser null pg.schema", "superuser null pg.relation");
        assertThat(superuser.get("lines")).isEmpty();
        JsonNode reader = compared(role("20007", null), "role-read-all-data");
        assertThat(reader.get("everywhere").valueStream().filter(e -> e.get("type").asString().equals("pg.relation")).map(e -> e.get("outcome").asString() + " "
                + e.get("privilege").asString() + " " + e.get("through").get(0).get("nativeId").asString())).containsExactly("CONFIRMED SELECT 6181");
        JsonNode perhaps = compared(role("20008", null), null);
        assertThat(perhaps.get("everywhere").valueStream().allMatch(e -> e.get("outcome").asString().equals("UNKNOWN") && !e.get("doubt").isNull())).isTrue();
        assertThat(perhaps.get("everywhere")).isNotEmpty();
        JsonNode doubt = compared(role("20006", null), "role-in-doubt");
        JsonNode owned = doubt.get("lines").valueStream().filter(l -> l.get("object").get("nativeId").asString().equals("5.30002")).findFirst().orElseThrow();
        assertThat(owned.get("ownedAs").get("doubt").isNull()).isFalse();
        assertThat(owned.get("privileges").get(0).get("outcome").asString()).isEqualTo("UNKNOWN");
        assertThat(doubt.get("otherRoles").get(0).get("doubt").isNull()).isFalse();
        assertThat(compared(role("20005", null), null).get("superuser").isNull()).isTrue();
        assertThat(compared(role("20009", null), null).get("otherRoles").get(0).get("role").isNull()).isTrue();
        JsonNode nobody = compared(role("29999", null), "role-not-observed");
        assertThat(nobody.get("subjectObserved").asBoolean()).isFalse();
        assertThat(nobody.get("partitions").valueStream().allMatch(p -> p.get("why").toString().contains("subject-not-observed"))).isTrue();
        assertThat(nobody.get("lines")).isEmpty();
    }

    // --- Which groups --------------------------------------------------------------------------------

    @Test
    @DisplayName("The groups of an account: each as the question about it alone says, that nothing is known of what they permit, and never complete")
    void membershipReach() throws Exception {
        JsonNode d = compared(principal(AD, "ad.user", "ann"), "membership");
        assertThat(List.copyOf(d.propertyNames()).indexOf("elsewhere")).isLessThan(List.copyOf(d.propertyNames()).indexOf("lines"));
        assertThat(d.get("elsewhere").asString()).isEqualTo("not-observed");
        assertThat(d.get("complete").asBoolean()).isFalse();
        assertThat(d.get("groups").get("undecided").asInt()).isZero();
        assertThat(lines(d, l -> l.get("group").get("nativeId").asString() + " " + l.get("how").asString() + " " + l.get("through").size()))
                .containsExactlyInAnyOrder(guid("team") + " direct 0", guid("everybody") + " primary-group 0", guid("division") + " nested 1");
        for (String g : List.of("team", "division", "everybody", "empty")) {
            JsonNode alone = alone("active-directory-membership", AD, d.get("question").get("subject"), Map.of("action", "member", "type", "ad.group", "nativeId", guid(g)));
            JsonNode line = d.get("lines").valueStream().filter(l -> l.get("group").get("nativeId").asString().equals(guid(g))).findFirst().orElse(null);
            if (line == null) {
                assertThat(alone.get("outcome").asString()).isEqualTo("DENIED");
            } else {
                same(line, alone);
            }
        }
        JsonNode bob = compared(principal(AD, "ad.user", "bob"), "membership-undecided");
        assertThat(bob.get("lines")).isEmpty();
        assertThat(bob.get("groups").get("undecidedGroups")).hasSize(4);
        assertThat(bob.get("groups").get("causes").toString()).contains("primary-group-not-observed");
        assertThat(lines(compared(principal(AD, "ad.group", "team"), null), l -> l.get("how").asString())).containsExactly("direct");
        JsonNode wide = compared(principal(AD_WIDE, "ad.user", "ann"), null);
        assertThat(wide.get("groups").get("onlyCounted").asBoolean()).isTrue();
        assertThat(wide.get("groups").get("undecided").asInt()).isEqualTo(MANY);
        assertThat(compared(principal(AD, "ad.computer", "nobody"), null).get("subjectObserved").asBoolean()).isFalse();
        String metrics = HttpClient.newHttpClient().send(HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + METRICS_PORT + "/metrics")).build(),
                HttpResponse.BodyHandlers.ofString()).body();
        assertThat(metrics).contains("identivyr_access_reach_evaluation_seconds_count{domain=\"active-directory\",result=\"NOT_COMPLETE\"}")
                .doesNotContain("reach_evaluation_seconds_count{domain=\"active-directory\",result=\"COMPLETE\"}");
    }

    // --- Whom one could become ---------------------------------------------------------------------

    @Test
    @DisplayName("Chains of a ServiceAccount: every step is POTENTIAL, a line names the one it starts from, and what is not known is said")
    void chainsOfAnAccount() throws Exception {
        JsonNode d = compared(stepsOfAccount("a:runner"), "steps-kubernetes");
        assertThat(d.get("lines").valueStream().allMatch(l -> l.get("outcome").asString().equals("POTENTIAL") && !l.get("residualConditions").isEmpty())).isTrue();
        assertThat(lines(d, l -> l.get("length") + " " + l.get("step").asString() + " " + l.get("namespace").asString() + ":" + l.get("account") + " " + l.get("before")))
                .contains("1 create-pod-as b:null null", "1 create-pod-as d:null null");
        assertThat(d.get("undecided").toString()).contains("create-pod-as", "\"namespace\":\"c\"");
        assertThat(d.get("complete").asBoolean()).isFalse();
        assertThat(d.get("notSought").toString()).contains("bind", "exec-in-a-running-pod");
        JsonNode deputy = compared(stepsOfAccount("a:deputy"), "steps-kubernetes-impersonation");
        assertThat(lines(deputy, l -> l.get("length") + " " + l.get("as").asString() + " " + l.get("namespace").asString() + ":" + l.get("account").asString("*") + " " + l.get("before")))
                .containsSequence("1 IMPERSONATION b:relay null", "2 TOKEN a:* 0");
        JsonNode odd = compared(stepsOfAccount("a:odd"), null);
        assertThat(odd.get("undecided").toString()).contains("impersonate-service-account");
        assertThat(compared(stepsOfAccount("a:nobody"), null).get("subjectObserved").asBoolean()).isFalse();
        // The first step of a chain is the answer to the question of one step.
        assertThat(alone("kubernetes-rbac", K8S, deputy.get("question").get("subject"), Map.of("verb", "create", "apiGroup", "", "resource", "pods", "namespace", "a"))
                .get("outcome").asString()).isEqualTo("POTENTIAL");
    }

    @Test
    @DisplayName("Chains of a role: three steps to a superuser, nobody beyond it, and what is not gained by becoming a role")
    void chainsOfARole() throws Exception {
        JsonNode d = compared(stepsOfRole("20001"), "steps-postgresql");
        assertThat(lines(d, l -> l.get("length") + " " + l.get("step").asString() + " " + l.get("by").get("nativeId").asString() + ">" + l.get("role").get("nativeId").asString()
                + " " + l.get("superuser") + " " + l.get("before"))).contains("1 set-role 20001>20003 false null", "1 set-role 20001>20005 null null",
                        "2 admin-self-grant 20003>20004 false " + index(d, "20003"), "3 set-role 20004>10 true " + index(d, "20004"));
        assertThat(d.get("reachesSuperuser").asBoolean()).isTrue();
        assertThat(d.get("ofTheSession").toString()).contains("connect-to-a-database");
        JsonNode perhaps = compared(stepsOfRole("20006"), "steps-postgresql-undecided");
        assertThat(perhaps.get("undecided").toString()).contains("\"nativeId\":\"20002\"");
        assertThat(perhaps.get("complete").asBoolean()).isFalse();
        assertThat(compared(stepsOfRole("20009"), null).get("undecided").get(0).get("role").isNull()).isTrue();
        JsonNode unknown = compared(stepsOfRole("20005"), null);
        assertThat(unknown.get("superuser").isNull() && unknown.get("canLogin").isNull()).isTrue();
        JsonNode none = compared(stepsOfRole("20007"), null);
        assertThat(none.get("complete").asBoolean()).as(none.toString()).isTrue();
        assertThat(compared(stepsOfRole("10"), null).get("superuser").asBoolean()).isTrue();
    }

    private static int index(JsonNode d, String role) {
        return IntStream.range(0, d.get("lines").size()).filter(i -> d.get("lines").get(i).get("role").get("nativeId").asString().equals(role)).findFirst().orElseThrow();
    }

    private static List<String> lines(JsonNode d, java.util.function.Function<JsonNode, String> as) {
        return d.get("lines").valueStream().map(as).toList();
    }

    @Test
    @DisplayName("When the work ends the answer says so and is never complete; a list of groups is refused instead")
    void workEnds() {
        Asker asker = new Asker("someone", () -> true);
        for (ObjectNode q : List.of(role("20001", null), stepsOfRole("20001"), stepsOfAccount("a:runner"))) {
            ListAnswer a = switch (read(q)) {
                case ReachQuestion r -> service.evaluate(r, asker, 3);
                case StepsQuestion s -> service.evaluate(s, asker, 3);
                default -> throw new IllegalStateException();
            };
            assertThat(a.workLimit()).as(q.toString()).isTrue();
            assertThat(a.complete()).isFalse();
            JsonNode d = JSON.valueToTree(a.document(read(q)));
            assertThat((q.get("format").asString().contains("steps") ? STEPS_SCHEMA : ROLE_SCHEMA).errors(d)).as(d.toPrettyString()).isEmpty();
            assertThat(d.get("why").toString()).contains("work-limit-reached");
        }
        ReachQuestion groups = (ReachQuestion) read(principal(AD, "ad.user", "ann"));
        assertThat(org.assertj.core.api.Assertions.catchThrowable(() -> service.evaluate(groups, asker, 3)))
                .isInstanceOf(io.identivyr.app.core.access.AccessRefusal.class).hasMessage("the evaluation would take more work than one question may");
    }

    // --- Who may ask, and what is refused ------------------------------------------------------------

    @Test
    @DisplayName("No answer without the role; a refusal has a code and no outcome; a directory says what nobody looks for")
    void refusals(CapturedOutput output) throws Exception {
        ObjectNode ok = stepsOfRole("20001");
        String viewer = ISSUER.token(c -> c.claim("resource_access", Map.of("identivyr-core-api", Map.of("roles", List.of("viewer")))));
        assertThat(send("POST", STEPS, null, ok.toString()).statusCode()).isEqualTo(401);
        assertThat(send("POST", STEPS, viewer, ok.toString()).statusCode()).isEqualTo(403);
        for (String method : List.of("GET", "HEAD", "PUT", "DELETE", "PATCH", "OPTIONS")) {
            assertThat(send(method, STEPS, ISSUER.adminToken(), ok.toString()).statusCode()).as(method).isEqualTo(403);
        }
        long before = headSequence();
        compared(ok, null);
        ObjectNode ad = principal(AD, "ad.user", "ann").put("format", "access-steps-question/1");
        ad.remove("within");
        JsonNode refusal = refused(STEPS, ad, "steps-not-supported");
        assertThat(refusal.get("why").asString()).contains("delegations", "access control lists", "reset of a password", "writing of member", "Kerberos delegation");
        Files.writeString(Files.createDirectories(EXAMPLES).resolve("refusal-steps-not-supported.json"),
                JSON.writerWithDefaultPrettyPrinter().writeValueAsString(refusal) + "\n");
        refused(REACH, principal(AD_GONE, "ad.user", "ann"), "source-not-configured");
        refused(REACH, role("20001", null).put("source", K8S), "source-of-another-domain");
        refused(STEPS, stepsOfAccount("a:runner").put("source", PG), "source-of-another-domain");
        refused(STEPS, ok.deepCopy().put("source", "no-such-source"), "unknown-source");
        refused(STEPS, ok.deepCopy().put("within", S), "unknown-field");
        for (String[] b : new String[][] {{"{", "400", "not-json"}, {" ".repeat(70_000), "413", "question-too-large"}}) {
            HttpResponse<String> r = send("POST", STEPS, ISSUER.adminToken(), b[0]);
            assertThat(r.statusCode() + " " + JSON.readTree(r.body()).get("code").asString()).isEqualTo(b[1] + " " + b[2]);
        }
        String events = eventsAfter(before);
        assertThat(events).contains("admin.access.steps.evaluated SUCCESS source_system " + PG, "admin.access.steps.evaluated FAILURE", "admin.access.reach.evaluated FAILURE",
                "\"questionDigest\"");
        String kept = Chance.without(events) + Chance.without(output.getAll());
        assertThat(kept).doesNotContain("20001", "20003", guid("ann"), "set-role", "POTENTIAL", "no-such-source");
    }

    private JsonNode refused(String path, ObjectNode q, String code) throws Exception {
        HttpResponse<String> r = send("POST", path, ISSUER.adminToken(), q.toString());
        JsonNode d = JSON.readTree(r.body());
        assertThat(r.statusCode() + " " + d.get("format").asString() + " " + d.get("code").asString()).as(q.toString()).isEqualTo("422 access-refusal/1 " + code);
        assertThat(d.has("lines") || d.has("outcome")).isFalse();
        return d;
    }

    @Test
    @DisplayName("NFR-018: a question is taken only with the fields that the description permits, in both directions")
    void onlyTheDescribedFields() throws Exception {
        ApiDescription api = ApiDescription.read(CoreApiWitness.FILE);
        for (var e : Map.of(role("20001", S), REACH, principal(AD, "ad.user", "ann"), REACH, stepsOfRole("20001"), STEPS, stepsOfAccount("a:runner"), STEPS).entrySet()) {
            for (var variant : api.variants("POST " + e.getValue(), e.getKey().toString()).entrySet()) {
                assertThat(send("POST", e.getValue(), ISSUER.adminToken(), variant.getKey()).statusCode() == 200).as(variant.getKey()).isEqualTo(variant.getValue());
            }
        }
    }

    @Test
    @DisplayName("The capabilities name the new lists apart: what the console of today reads is as it was")
    void capabilities() throws Exception {
        JsonNode d = JSON.readTree(send("GET", BASE + "/capabilities", ISSUER.adminToken(), null).body());
        assertThat(d.get("reach").toString()).isEqualTo("{\"questionFormat\":\"access-reach-question/1\",\"evaluationFormat\":\"access-reach-evaluation/1\","
                + "\"domains\":[\"kubernetes-rbac\"],\"maxLines\":1000,\"maxValues\":20000,\"maxNotEvaluated\":1000}");
        assertThat(d.get("roleReach").toString()).isEqualTo("{\"questionFormat\":\"access-reach-question/1\",\"evaluationFormat\":\"role-reach-evaluation/1\","
                + "\"domains\":[\"postgresql-privileges\"],\"maxLines\":1000,\"maxValues\":20000}");
        assertThat(d.get("membershipReach").toString()).isEqualTo("{\"questionFormat\":\"access-reach-question/1\",\"evaluationFormat\":\"membership-reach-evaluation/1\","
                + "\"domains\":[\"active-directory-membership\"],\"maxLines\":1000,\"maxValues\":20000}");
        assertThat(d.get("steps").toString()).isEqualTo("{\"questionFormat\":\"access-steps-question/1\",\"evaluationFormat\":\"access-steps-evaluation/1\","
                + "\"domains\":[\"kubernetes-rbac\",\"postgresql-privileges\"],\"maxLength\":6,\"maxLines\":1000}");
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
