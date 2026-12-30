package io.identivyr.app.core.projection;

import static io.identivyr.app.core.projection.ProjectionLab.grant;
import static java.util.Map.entry;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.identivyr.access.AccessQuery;
import io.identivyr.access.AccessResult;
import io.identivyr.access.EvaluationRefusedException;
import io.identivyr.access.Work;
import io.identivyr.access.inverse.InverseEvaluator;
import io.identivyr.access.kubernetes.KubernetesFacts;
import io.identivyr.access.kubernetes.KubernetesRbacEvaluator;
import io.identivyr.access.kubernetes.potential.KubernetesPotentialEvaluator;
import io.identivyr.access.postgresql.PostgresqlEvaluator;
import io.identivyr.access.postgresql.PostgresqlFacts;
import io.identivyr.app.core.access.AccessApiProperties;
import io.identivyr.app.core.access.AccessDocuments;
import io.identivyr.app.core.access.AccessEvaluationService;
import io.identivyr.app.core.access.AccessQuestion;
import io.identivyr.app.core.access.AccessRefusal;
import io.identivyr.app.core.access.Asker;
import io.identivyr.app.core.access.QuestionReader;
import io.identivyr.app.core.access.ReachQuestion;
import io.identivyr.app.core.access.SourceLoader.Loaded;
import io.identivyr.app.core.access.SourceLoader.SourceFacts;
import io.identivyr.app.core.access.SourceLoader;
import io.identivyr.app.core.access.SourceLoadingProperties;
import io.identivyr.app.core.access.StepsQuestion;
import io.identivyr.app.core.api.CoreApiWitness;
import io.identivyr.app.core.identity.IdentityProperties;
import io.identivyr.app.core.identity.IdentityService;
import io.identivyr.app.core.observation.ConnectorAuthorization;
import io.identivyr.app.core.observation.ObservationIngestProperties;
import io.identivyr.app.core.persistence.PlatformTestDatabase;
import io.identivyr.app.core.security.LocalIssuer;
import io.identivyr.identity.IdentityId;
import io.identivyr.observation.ConsistencyClass;
import io.identivyr.observation.Uncertainty;
import io.identivyr.platform.security.metrics.Metrics;
import io.identivyr.testsupport.TestPorts;
import io.identivyr.testsupport.api.ApiDescription;
import io.identivyr.testsupport.api.JsonSchema;
import io.identivyr.testsupport.api.ShowsApi;
import java.io.IOException;
import java.net.Socket;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.sql.Connection;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.TreeMap;
import java.util.UUID;
import java.util.function.BooleanSupplier;
import java.util.function.Function;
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

/** The access read API through the full HTTP stack, the real store and the real evaluator (M2-11, ADR-056). Data are synthetic. */
@ShowsApi(value = {"GET /api/v1/admin/access/capabilities",
        "POST /api/v1/admin/access/evaluations",
        "POST /api/v1/admin/access/inverse-evaluations",
        "POST /api/v1/admin/access/reach-evaluations"},
        except = {"AccessEvaluation/oneOf/1", // RowAccessApiIT
                "AccessReach/oneOf/1", "AccessReach/oneOf/2"}, // ReachAndStepsApiIT
        also = {"POST /api/v1/admin/access/* 4*", "POST /api/v1/admin/access/* 503"})
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
@ExtendWith(OutputCaptureExtension.class)
class AccessApiIT {

    static final String BASE = "/api/v1/admin/access";
    static final String EVALUATIONS = BASE + "/evaluations";
    static final String INVERSE = BASE + "/inverse-evaluations";
    static final String REACH = BASE + "/reach-evaluations";
    static final String STEPS = BASE + "/step-chains";
    static final String CAPABILITIES = BASE + "/capabilities";
    static final LocalIssuer ISSUER = new LocalIssuer();
    static final PlatformTestDatabase DB = PlatformTestDatabase.shared();
    static final JsonMapper JSON = JsonMapper.builder().build();
    static final JsonSchema SCHEMA = JsonSchema.load("access-evaluation-1.schema.json");
    static final JsonSchema INVERSE_SCHEMA = JsonSchema.load("inverse-access-evaluation-1.schema.json");
    static final JsonSchema REACH_SCHEMA = JsonSchema.load("access-reach-evaluation-1.schema.json");
    static final String K8S = ProjectionLab.key("cluster");
    static final String BIG = ProjectionLab.key("cluster-big");
    static final String HR = ProjectionLab.key("staff");
    static final String PG = ProjectionLab.key("database");
    static final String AD = ProjectionLab.key("directory");
    /** Subjects that could take an access by a step of their own. */
    static final String K8S_STEPS = ProjectionLab.key("cluster-steps");
    static final String PG_STEPS = ProjectionLab.key("database-steps");
    /** Read by a connector that is too old, while the directory was changing. */
    static final String AD_OLD = ProjectionLab.key("directory-old");
    /** Read once, and not configured any more. */
    static final String AD_GONE = ProjectionLab.key("directory-gone");
    static final int MAX_ITEMS = 60;
    private static final String OU = "subtree:ou=corp";
    private static final List<String> AD_TYPES = List.of("ad.user", "ad.group");
    private static final List<String> AD_LINKS = List.of("ad.member-of", "ad.primary-group");
    private static final String S = "schema:app.s";
    private static final List<String> PG_CLUSTER = List.of("pg.role", "pg.membership", "pg.database", "pg.acl-entry");
    private static final List<String> PG_CLUSTER_LINKS = List.of("pg.member", "pg.granted-role", "pg.owned-by", "pg.acl-on", "pg.acl-grantee");
    private static final List<String> PG_LINKS = List.of("pg.owned-by", "pg.acl-on", "pg.acl-grantee");
    /** The predefined roles of PostgreSQL 16, by which the evaluator knows the version. */
    private static final Map<String, String> PREDEFINED = Map.ofEntries(Map.entry("3373", "pg_monitor"), Map.entry("3374", "pg_read_all_settings"),
            Map.entry("3375", "pg_read_all_stats"), Map.entry("3377", "pg_stat_scan_tables"), Map.entry("4200", "pg_signal_backend"),
            Map.entry("4544", "pg_checkpoint"), Map.entry("4550", "pg_use_reserved_connections"), Map.entry("4569", "pg_read_server_files"),
            Map.entry("4570", "pg_write_server_files"), Map.entry("4571", "pg_execute_server_program"), Map.entry("6171", "pg_database_owner"),
            Map.entry("6181", "pg_read_all_data"), Map.entry("6182", "pg_write_all_data"), Map.entry("6304", "pg_create_subscription"));
    private static final String A = "namespace:a";
    private static final List<String> PARTS = List.of("k8s.policy-rule", "k8s.binding-subject");
    private static final List<String> CLUSTER_TYPES = List.of("k8s.cluster-role", "k8s.cluster-role-binding", PARTS.get(0), PARTS.get(1));
    private static final List<String> NAMESPACE_TYPES = List.of("k8s.role", "k8s.role-binding", "k8s.service-account", PARTS.get(0), PARTS.get(1));
    private static final List<String> LINKS = List.of("k8s.has-rule", "k8s.has-subject");

    private final HttpClient http = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(5)).build();

    @Value("${local.server.port}")
    private int port;
    @Autowired
    private AccessEvaluationService service;
    @Autowired
    private QuestionReader questions;
    @Autowired
    private IdentityService identity;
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

    private static final int METRICS_PORT = TestPorts.reserve();

    @DynamicPropertySource
    static void configure(DynamicPropertyRegistry registry) {
        DB.register(registry);
        registry.add("identivyr.security.admin-oidc.issuer-uri", ISSUER::issuer);
        registry.add("identivyr.security.admin-oidc.jwk-set-uri", ISSUER::jwkSetUri);
        registry.add("identivyr.metrics.port", () -> METRICS_PORT);
        registry.add("identivyr.access.api.max-waiting", () -> "0"); // the turns are tested in AccessTurnsIT
        registry.add("identivyr.access.loading.max-items", () -> String.valueOf(MAX_ITEMS));
        registry.add("identivyr.observation-ingest.clients[0].identity", () -> ProjectionLab.PEER);
        instance(registry, 0, K8S, "kubernetes", "uid-a");
        instance(registry, 1, BIG, "kubernetes", "uid-b");
        instance(registry, 2, HR, "hr-csv", null);
        instance(registry, 3, PG, "postgresql", "pg-a");
        for (int i = 0; i < 2; i++) {
            String source = i == 0 ? AD : AD_OLD;
            instance(registry, 4 + i, source, "active-directory", "domain-" + i);
            grants(registry, 4 + i, 0, OU, AD_TYPES, AD_LINKS);
            String rule = "identivyr.identity.rules[" + i + "].";
            Map.of("id", "employee-id-" + i, "enabled", "true", "trusted", "true", "source", source, "principal-type", "ad.user",
                    "attributes[0]", "employee_id", "authoritative-source", HR, "approval", "integration test",
                    "approval-scope", "synthetic-laboratory").forEach((k, v) -> registry.add(rule + k, () -> v));
        }
        instance(registry, 6, K8S_STEPS, "kubernetes", "uid-c");
        grants(registry, 6, 0, "cluster", CLUSTER_TYPES, LINKS);
        grants(registry, 6, 1, A, NAMESPACE_TYPES, LINKS);
        instance(registry, 7, PG_STEPS, "postgresql", "pg-b");
        grants(registry, 7, 0, "cluster", PG_CLUSTER, PG_CLUSTER_LINKS);
        grants(registry, 7, 1, S, List.of("pg.relation", "pg.acl-entry"), PG_LINKS);
        registry.add("identivyr.identity.authoritative-source", () -> HR);
        registry.add("identivyr.identity.laboratory", () -> "true");
        registry.add("identivyr.identity.api.max-concurrent-evaluations", () -> "1");
        grants(registry, 3, 0, "cluster", PG_CLUSTER, PG_CLUSTER_LINKS);
        grants(registry, 3, 1, S, List.of("pg.relation", "pg.acl-entry"), PG_LINKS);
        for (int i = 0; i < 2; i++) {
            grants(registry, i, 0, "cluster", CLUSTER_TYPES, LINKS);
            grants(registry, i, 1, A, NAMESPACE_TYPES, LINKS);
        }
        grants(registry, 2, 0, "source", List.of("hr.employee"), List.of());
    }

    private static void instance(DynamicPropertyRegistry registry, int i, String source, String type, String identity) {
        String p = "identivyr.observation-ingest.clients[0].connector-instances[" + i + "].";
        registry.add(p + "id", () -> source);
        registry.add(p + "source", () -> source);
        registry.add(p + "connector-type", () -> type);
        registry.add(p + "modes[0]", () -> "FULL");
        registry.add(p + "capabilities[0]", () -> "FULL_DISCOVERY");
        if (identity != null) {
            registry.add(p + "source-identity", () -> identity);
        }
    }

    private static void grants(DynamicPropertyRegistry registry, int i, int g, String partition, List<String> objects, List<String> relationships) {
        String p = "identivyr.observation-ingest.clients[0].connector-instances[" + i + "].grants[" + g + "].";
        registry.add(p + "partitions[0]", () -> partition);
        for (int n = 0; n < objects.size(); n++) {
            String type = objects.get(n);
            registry.add(p + "object-types[" + n + "]", () -> type);
        }
        for (int n = 0; n < relationships.size(); n++) {
            String type = relationships.get(n);
            registry.add(p + "relationship-types[" + n + "]", () -> type);
        }
    }

    /** Alice may read pods in a; the group ops may read secrets there. */
    @BeforeAll
    static void history() {
        ProjectionLab lab = new ProjectionLab(DB)
                .configure(K8S, K8S, "kubernetes", "uid-a", grant("cluster", CLUSTER_TYPES, LINKS), grant(A, NAMESPACE_TYPES, LINKS))
                .configure(BIG, BIG, "kubernetes", "uid-b", grant("cluster", CLUSTER_TYPES, LINKS), grant(A, NAMESPACE_TYPES, LINKS))
                .configure(PG, PG, "postgresql", "pg-a", grant("cluster", PG_CLUSTER, PG_CLUSTER_LINKS),
                        grant(S, List.of("pg.relation", "pg.acl-entry"), PG_LINKS))
                .configure(K8S_STEPS, K8S_STEPS, "kubernetes", "uid-c", grant("cluster", CLUSTER_TYPES, LINKS), grant(A, NAMESPACE_TYPES, LINKS))
                .configure(PG_STEPS, PG_STEPS, "postgresql", "pg-b", grant("cluster", PG_CLUSTER, PG_CLUSTER_LINKS),
                        grant(S, List.of("pg.relation", "pg.acl-entry"), PG_LINKS))
                .configure(AD, AD, "active-directory", "domain-0", grant(OU, AD_TYPES, AD_LINKS))
                .configure(AD_OLD, AD_OLD, "active-directory", "domain-1", grant(OU, AD_TYPES, AD_LINKS))
                .configure(AD_GONE, AD_GONE, "active-directory", "domain-2", grant(OU, AD_TYPES, AD_LINKS))
                .configure(HR, HR, "hr-csv", null, grant("source", List.of("hr.employee"), List.of()));
        lab.now = Instant.now().minusSeconds(120);
        assertThat(lab.run(K8S)
                .object(A, "k8s.role", "R1", "name", "pod-reader", "rule_count", "1")
                .object(A, "k8s.policy-rule", "R1:1", "verbs", "[\"get\",\"list\"]", "api_groups", "[\"\"]", "resources", "[\"pods\"]")
                .relationship(A, "k8s.has-rule", "k8s.role", "R1", "k8s.policy-rule", "R1:1")
                .object(A, "k8s.role-binding", "B1", "name", "b1", "role_ref_kind", "Role", "role_ref_name", "pod-reader", "subject_count", "1")
                .object(A, "k8s.binding-subject", "B1:1", "kind", "User", "name", "alice")
                .relationship(A, "k8s.has-subject", "k8s.role-binding", "B1", "k8s.binding-subject", "B1:1")
                .object("cluster", "k8s.cluster-role", "C1", "name", "secret-reader", "rule_count", "1")
                .object("cluster", "k8s.policy-rule", "C1:1", "verbs", "[\"get\"]", "api_groups", "[\"\"]", "resources", "[\"secrets\"]")
                .relationship("cluster", "k8s.has-rule", "k8s.cluster-role", "C1", "k8s.policy-rule", "C1:1")
                .object(A, "k8s.role-binding", "B2", "name", "b2", "role_ref_kind", "ClusterRole", "role_ref_name", "secret-reader", "subject_count", "1")
                .object(A, "k8s.binding-subject", "B2:1", "kind", "Group", "name", "ops")
                .relationship(A, "k8s.has-subject", "k8s.role-binding", "B2", "k8s.binding-subject", "B2:1")
                .publish()).isEqualTo("PUBLISHED");
        // Role 16390 may read relation 17000 of the schema s; role 16391 may not.
        ProjectionLab.Run pg = lab.run(PG);
        PREDEFINED.forEach((oid, name) -> role(pg, oid, name, "false"));
        role(pg, "10", "postgres", "true");
        role(pg, "16390", "reader", "false");
        role(pg, "16391", "other", "false");
        assertThat(pg.object("cluster", "pg.database", "5", "name", "app", "acl_state", "default")
                .relationship("cluster", "pg.owned-by", "pg.database", "5", "pg.role", "10")
                .object(S, "pg.relation", "5.17000", "kind", "table", "acl_state", "explicit")
                .relationship(S, "pg.owned-by", "pg.relation", "5.17000", "pg.role", "10")
                .object(S, "pg.acl-entry", "relation:5.17000/16390/10", "object_kind", "relation", "privileges", "SELECT", "grantee_public", "false")
                .relationship(S, "pg.acl-on", "pg.acl-entry", "relation:5.17000/16390/10", "pg.relation", "5.17000")
                .relationship(S, "pg.acl-grantee", "pg.acl-entry", "relation:5.17000/16390/10", "pg.role", "16390")
                .publish()).isEqualTo("PUBLISHED");
        steps(lab);
        ProjectionLab.Run big = lab.run(BIG);
        for (int i = 0; i <= MAX_ITEMS; i++) {
            big.object(A, "k8s.service-account", "sa-" + i, "name", "sa-" + i);
        }
        assertThat(big.publish()).isEqualTo("PUBLISHED");
        assertThat(lab.run(HR).object("source", "hr.employee", "e1").object("source", "hr.employee", "e2")
                .object("source", "hr.employee", "e3").object("source", "hr.employee", "e4").publish()).isEqualTo("PUBLISHED");
        assertThat(directory(lab, AD, "0.2.0", ConsistencyClass.BRACKETED, Map.of("ann", "e1", "bob", "e2", "bob-admin", "e2")).publish())
                .isEqualTo("PUBLISHED");
        assertThat(directory(lab, AD_GONE, "0.2.0", ConsistencyClass.BRACKETED, Map.of("ann", "e1")).publish()).isEqualTo("PUBLISHED");
        assertThat(directory(lab, AD_OLD, "0.1.0", ConsistencyClass.FUZZY, Map.of("dan", "e4")).publish()).isEqualTo("PUBLISHED");
    }

    /**
     * The account reader may read secrets and configmaps in a, and the group ops secrets. The account runner and the user carol may create pods, the
     * account deputy may impersonate reader, and the group devs may create pods. Role 16390 may read the relation; 16391 may switch to it, 16392
     * administers it, and of 16393 it is not known whether it
     * inherits from it, and of 16395 whether it may switch to it.
     */
    private static void steps(ProjectionLab lab) {
        ProjectionLab.Run k = lab.run(K8S_STEPS);
        for (String account : List.of("reader", "runner", "deputy")) {
            k.object(A, "k8s.service-account", "sa-" + account, "name", account);
        }
        role(k, "secret-reader", "[\"get\"]", "[\"secrets\"]", null);
        role(k, "config-reader", "[\"get\"]", "[\"configmaps\"]", null);
        role(k, "pod-creator", "[\"create\"]", "[\"pods\"]", null);
        role(k, "deputy", "[\"impersonate\"]", "[\"serviceaccounts\"]", "[\"reader\"]");
        bind(k, "b1", "secret-reader", "ServiceAccount", "reader");
        bind(k, "b2", "config-reader", "ServiceAccount", "reader");
        bind(k, "b3", "secret-reader", "Group", "ops");
        bind(k, "b4", "pod-creator", "ServiceAccount", "runner");
        bind(k, "b5", "pod-creator", "User", "carol");
        bind(k, "b6", "pod-creator", "Group", "devs");
        bind(k, "b7", "deputy", "ServiceAccount", "deputy");
        assertThat(k.publish()).isEqualTo("PUBLISHED");

        ProjectionLab.Run p = lab.run(PG_STEPS);
        PREDEFINED.forEach((oid, name) -> role(p, oid, name, "false"));
        role(p, "10", "postgres", "true");
        List.of("16390", "16391", "16392", "16393", "16394", "16395").forEach(r -> role(p, r, "r" + r, "false"));
        membership(p, "m1", "16391", "false", "true", "false");
        membership(p, "m2", "16392", "false", "false", "true");
        membership(p, "m3", "16393", null, "true", "false");
        membership(p, "m4", "16395", "false", null, "false");
        assertThat(p.object("cluster", "pg.database", "5", "name", "app", "acl_state", "default")
                .relationship("cluster", "pg.owned-by", "pg.database", "5", "pg.role", "10")
                .object(S, "pg.relation", "5.17000", "kind", "table", "acl_state", "explicit")
                .relationship(S, "pg.owned-by", "pg.relation", "5.17000", "pg.role", "10")
                .object(S, "pg.acl-entry", "relation:5.17000/16390/10", "object_kind", "relation", "privileges", "SELECT", "grantee_public", "false")
                .relationship(S, "pg.acl-on", "pg.acl-entry", "relation:5.17000/16390/10", "pg.relation", "5.17000")
                .relationship(S, "pg.acl-grantee", "pg.acl-entry", "relation:5.17000/16390/10", "pg.role", "16390")
                .publish()).isEqualTo("PUBLISHED");
    }

    private static void role(ProjectionLab.Run run, String name, String verbs, String resources, String names) {
        List<String> rule = new ArrayList<>(List.of("verbs", verbs, "api_groups", "[\"\"]", "resources", resources));
        if (names != null) {
            rule.addAll(List.of("resource_names", names));
        }
        run.object(A, "k8s.role", "R-" + name, "name", name, "rule_count", "1")
                .object(A, "k8s.policy-rule", "R-" + name + ":1", rule.toArray(String[]::new))
                .relationship(A, "k8s.has-rule", "k8s.role", "R-" + name, "k8s.policy-rule", "R-" + name + ":1");
    }

    private static void bind(ProjectionLab.Run run, String id, String role, String kind, String subject) {
        List<String> who = new ArrayList<>(List.of("kind", kind, "name", subject));
        if (kind.equals("ServiceAccount")) {
            who.addAll(List.of("namespace", "a"));
        }
        run.object(A, "k8s.role-binding", id, "name", id, "role_ref_kind", "Role", "role_ref_name", role, "subject_count", "1")
                .object(A, "k8s.binding-subject", id + ":1", who.toArray(String[]::new))
                .relationship(A, "k8s.has-subject", "k8s.role-binding", id, "k8s.binding-subject", id + ":1");
    }

    /** In role 16390. An option that is {@code null} was not read. */
    private static void membership(ProjectionLab.Run run, String id, String member, String inherit, String set, String admin) {
        List<String> facts = new ArrayList<>(List.of("admin_option", admin));
        if (inherit != null) {
            facts.addAll(List.of("inherit_option", inherit));
        }
        if (set != null) {
            facts.addAll(List.of("set_option", set));
        }
        run.object("cluster", "pg.membership", id, facts.toArray(String[]::new))
                .relationship("cluster", "pg.member", "pg.membership", id, "pg.role", member)
                .relationship("cluster", "pg.granted-role", "pg.membership", id, "pg.role", "16390");
    }

    /** ann, if she is there, is in team, and team in division. Everybody has a primary group that was not observed. */
    private static ProjectionLab.Run directory(ProjectionLab lab, String source, String version, ConsistencyClass consistency,
            Map<String, String> employees) {
        Uncertainty[] marks = consistency == ConsistencyClass.FUZZY ? new Uncertainty[] {Uncertainty.CONCURRENT_CHANGE_POSSIBLE} : new Uncertainty[0];
        ProjectionLab.Run run = lab.run(source).connectorVersion(version);
        AD_TYPES.forEach(t -> run.consistency(OU, t, consistency));
        AD_LINKS.forEach(t -> run.consistency(OU, t, consistency));
        employees.forEach((user, employee) -> run.object(OU, "ad.user", guid(user), Set.of(marks), "employee_id", employee)
                .relationship(OU, "ad.primary-group", "ad.user", guid(user), "ad.group", guid("everybody"), marks));
        run.object(OU, "ad.group", guid("team"), Set.of(marks)).object(OU, "ad.group", guid("division"), Set.of(marks))
                .relationship(OU, "ad.member-of", "ad.group", guid("team"), "ad.group", guid("division"), marks);
        if (employees.containsKey("ann")) {
            run.relationship(OU, "ad.member-of", "ad.user", guid("ann"), "ad.group", guid("team"), marks);
        }
        return run;
    }

    private static String guid(String name) {
        return UUID.nameUUIDFromBytes(name.getBytes(StandardCharsets.UTF_8)).toString();
    }

    private static void role(ProjectionLab.Run run, String oid, String name, String superuser) {
        run.object("cluster", "pg.role", oid, "name", name, "superuser", superuser, "inherit", "true");
    }

    @AfterAll
    static void stopIssuer() {
        ISSUER.close();
    }

    // --- The questions ---------------------------------------------------------------------------

    private static ObjectNode question(String source, String user, String verb, String resource) {
        ObjectNode q = JSON.createObjectNode().put("format", "access-question/1").put("domain", "kubernetes-rbac").put("source", source);
        q.putObject("subject").put("kind", "user").put("name", user);
        q.putObject("request").put("verb", verb).put("apiGroup", "").put("resource", resource).put("namespace", "a");
        return q;
    }

    private static ObjectNode privilege(String source, String role, String privilege, String type, String object) {
        ObjectNode q = JSON.createObjectNode().put("format", "access-question/1").put("domain", "postgresql-privileges").put("source", source);
        q.putObject("subject").put("kind", "role").put("nativeId", role);
        q.putObject("request").put("privilege", privilege).put("type", type).put("nativeId", object);
        return q;
    }

    private static ObjectNode member(String source, String user, String group) {
        ObjectNode q = JSON.createObjectNode().put("format", "access-question/1").put("domain", "active-directory-membership").put("source", source);
        q.putObject("subject").put("kind", "account").put("type", "ad.user").put("nativeId", guid(user));
        q.putObject("request").put("action", "member").put("type", "ad.group").put("nativeId", guid(group));
        return q;
    }

    private static ObjectNode person(String source, String employee, String group) {
        ObjectNode q = member(source, "nobody", group);
        q.putObject("subject").put("kind", "person").put("identityId", IdentityId.of(HR, "hr.employee", employee));
        return q;
    }

    private static ObjectNode withGroups(ObjectNode q, String... groups) {
        var array = q.putObject("hypotheses").putArray("declaredGroups");
        List.of(groups).forEach(array::add);
        return q;
    }

    private static Map<String, ObjectNode> answered() {
        return Map.ofEntries(entry("confirmed", question(K8S, "alice", "get", "pods")),
                entry("denied", question(K8S, "system:serviceaccount:a:builder", "get", "secrets")),
                entry("unknown", question(K8S, "bob", "get", "secrets")),
                entry("postgresql-confirmed", privilege(PG, "16390", "SELECT", "pg.relation", S + "/5.17000")),
                entry("postgresql-denied", privilege(PG, "16391", "SELECT", "pg.relation", S + "/5.17000")),
                entry("postgresql-unknown", privilege(PG, "16399", "SELECT", "pg.relation", S + "/5.17000")),
                entry("kubernetes-create-pod-as-potential", question(K8S_STEPS, account("runner"), "get", "secrets")),
                entry("kubernetes-impersonate-potential", question(K8S_STEPS, account("deputy"), "get", "secrets")),
                entry("kubernetes-groups-not-observed-potential", question(K8S_STEPS, "carol", "get", "secrets")),
                entry("kubernetes-declared-groups-potential", withGroups(question(K8S_STEPS, "carol", "get", "secrets"), "staff")),
                entry("kubernetes-step-not-decided-unknown", question(K8S_STEPS, "dave", "get", "secrets")),
                entry("postgresql-set-role-potential", privilege(PG_STEPS, "16391", "SELECT", "pg.relation", S + "/5.17000")),
                entry("postgresql-admin-self-grant-potential", privilege(PG_STEPS, "16392", "SELECT", "pg.relation", S + "/5.17000")),
                entry("postgresql-inherit-not-known-potential", privilege(PG_STEPS, "16393", "SELECT", "pg.relation", S + "/5.17000")),
                entry("postgresql-step-not-decided-denied", privilege(PG_STEPS, "16395", "SELECT", "pg.relation", S + "/5.17000")),
                entry("directory-confirmed", member(AD, "ann", "division")),
                entry("directory-denied", member(AD, "bob", "team")),
                entry("directory-unknown", member(AD_OLD, "dan", "team")),
                entry("directory-person-confirmed", person(AD, "e1", "division")));
    }

    private static String account(String name) {
        return "system:serviceaccount:a:" + name;
    }

    // --- Gate 1: who may ask ---------------------------------------------------------------------

    @Test
    @DisplayName("Gate 1: 401 without a token, 403 without the role, for another method and for an unknown route")
    void accessControl() throws Exception {
        String viewer = ISSUER.token(c -> c.claim("resource_access", Map.of("identivyr-core-api", Map.of("roles", List.of("viewer")))));
        String admin = ISSUER.adminToken();
        String body = question(K8S, "alice", "get", "pods").toString();
        long before = headSequence();
        for (String[] r : new String[][] {{"GET", CAPABILITIES}, {"POST", EVALUATIONS}, {"POST", INVERSE}, {"POST", REACH}, {"POST", STEPS}}) {
            assertThat(send(r[0], r[1], null, body).statusCode()).as(r[1]).isEqualTo(401);
            assertThat(send(r[0], r[1], admin + "x", body).statusCode()).as(r[1]).isEqualTo(401);
            assertThat(send(r[0], r[1], viewer, body).statusCode()).as(r[1]).isEqualTo(403);
            assertThat(send(r[0], r[1], viewer, body).body()).isEmpty();
        }
        for (String method : List.of("POST", "PUT", "DELETE", "PATCH")) {
            assertThat(send(method, CAPABILITIES, admin, body).statusCode()).as(method).isEqualTo(403);
        }
        for (String method : List.of("GET", "HEAD", "PUT", "DELETE", "PATCH", "OPTIONS")) {
            assertThat(send(method, EVALUATIONS, admin, body).statusCode()).as(method).isEqualTo(403);
            assertThat(send(method, INVERSE, admin, body).statusCode()).as(method).isEqualTo(403);
            assertThat(send(method, REACH, admin, body).statusCode()).as(method).isEqualTo(403);
            assertThat(send(method, STEPS, admin, body).statusCode()).as(method).isEqualTo(403);
        }
        for (String path : List.of(BASE, BASE + "/", EVALUATIONS + "/", EVALUATIONS + "/1", INVERSE + "/", INVERSE + "/1", REACH + "/", REACH + "/1", STEPS + "/", STEPS + "/1",
                BASE + "/export")) {
            assertThat(send("POST", path, admin, body).statusCode()).as(path).isEqualTo(403);
            assertThat(send("GET", path, admin, body).statusCode()).as(path).isEqualTo(403);
        }
        assertThat(eventsAfter(before)).contains("admin.access.denied DENIED").contains(EVALUATIONS, INVERSE, REACH, STEPS, CAPABILITIES, "unmapped")
                .doesNotContain("alice", "admin.access.evaluated");
    }

    // --- Gates 2 and 3: the answers --------------------------------------------------------------

    @Test
    @DisplayName("Gates 2 and 3: every answer is valid, has the server's time, and is what the evaluator says, digests included")
    void sameAsTheEvaluator() throws Exception {
        Path examples = Files.createDirectories(Path.of("target", "access-api"));
        for (var e : answered().entrySet()) {
            Instant before = Instant.now();
            HttpResponse<String> response = ask(e.getValue());
            Instant after = Instant.now();
            assertThat(response.statusCode()).as(e.getKey()).isEqualTo(200);
            assertThat(response.headers().firstValue("Cache-Control").orElse("")).contains("no-store");
            assertThat(response.headers().firstValue("Content-Type").orElse("")).isEqualTo("application/json");
            JsonNode d = JSON.readTree(response.body());
            assertThat(SCHEMA.errors(d)).as(response.body()).isEmpty();
            assertThat(d.get("outcome").asString()).as(e.getKey() + " " + d.get("reasons")).isEqualToIgnoringCase(e.getKey().replaceAll("^.*-", ""));
            assertThat(d.get("definitive").asBoolean()).as("elsewhere the parts are read in separate lists")
                    .isEqualTo(e.getKey().startsWith("directory-") && !e.getKey().endsWith("unknown"));
            Instant at = Instant.parse(d.get("provenance").get("evaluatedAt").asString());
            assertThat(at).isBetween(before.minusMillis(1), after);

            // The evaluator again, without the API, at the time the API reported.
            var question = questions.read(e.getValue().toString().getBytes(StandardCharsets.UTF_8));
            var projection = new JdbcCurrentStateProjection(dataSource, authorization, projectionProperties, ingest.abandonOpenRunsAfter(),
                    Clock.fixed(at, ZoneOffset.UTC));
            Loaded loaded = (Loaded) new SourceLoader(projection, loading.bounds()).load(List.of(question.source()));
            AccessQuestion.Answer answer = (AccessQuestion.Answer) question.evaluator().answer(loaded, projection.read(identity::evaluate), InverseEvaluator.MAX_WORK);
            AccessResult expected = answer.result();
            assertThat(d.get("digests").get("semantic").asString()).isEqualTo(expected.semanticDigest());
            assertThat(d.get("digests").get("content").asString()).isEqualTo(expected.contentDigest());
            assertThat(d.get("digests").get("context").asString()).isEqualTo(expected.contextDigest());
            assertThat(d).isEqualTo(JSON.valueToTree(AccessDocuments.evaluation(question, answer)));
            Files.writeString(examples.resolve(e.getKey() + ".json"), JSON.writerWithDefaultPrettyPrinter().writeValueAsString(d) + "\n");
        }
    }

    @Test
    @DisplayName("Potential access: which step, what is known of the direct access, and what a step that cannot be decided leaves behind")
    void potential() throws Exception {
        Map<String, String> steps = Map.of("kubernetes-create-pod-as-potential", "create-pod-as DENIED",
                "kubernetes-impersonate-potential", "impersonate-service-account DENIED",
                "kubernetes-groups-not-observed-potential", "create-pod-as UNKNOWN",
                "kubernetes-declared-groups-potential", "create-pod-as DENIED",
                "postgresql-set-role-potential", "set-role DENIED",
                "postgresql-admin-self-grant-potential", "admin-self-grant DENIED",
                "postgresql-inherit-not-known-potential", "set-role UNKNOWN");
        for (var e : answered().entrySet()) {
            JsonNode d = JSON.readTree(ask(e.getValue()).body());
            assertThat(d.has("directAccess")).as(e.getKey()).isEqualTo(steps.containsKey(e.getKey()));
            if (steps.containsKey(e.getKey())) {
                JsonNode direct = d.get("directAccess");
                String step = d.get("path").valueStream().filter(s -> s.get("kind").asString().equals("IDENTITY_SWITCH")).findFirst().orElseThrow()
                        .get("name").asString();
                assertThat(step + " " + direct.get("outcome").asString()).as(e.getKey()).isEqualTo(steps.get(e.getKey()));
                assertThat(direct.get("reasons")).as("why it is not known, or how far it is excluded").isNotEmpty();
                assertThat(d.get("definitive").asBoolean()).isFalse();
                assertThat(d.get("residualConditions")).isNotEmpty();
                assertThat(direct.get("evaluator").asString() + "-potential").isEqualTo(d.get("provenance").get("evaluator").asString());
                assertThat(direct.get("contentDigest")).isNotEqualTo(d.get("digests").get("content"));
            }
        }
        JsonNode supposed = JSON.readTree(ask(answered().get("kubernetes-declared-groups-potential")).body());
        assertThat(supposed.get("directAccess").get("conditionalOn").toString()).as("denied only if carol is in no other group").isEqualTo("[\"declared-groups\"]");
        assertThat(supposed.get("conditionalOn")).as("the step does not need the hypothesis").isEmpty();
        for (var e : Map.of("kubernetes-step-not-decided-unknown", "create-pod-as/" + account("reader"),
                "postgresql-step-not-decided-denied", "set-role/16390").entrySet()) {
            JsonNode d = JSON.readTree(ask(answered().get(e.getKey())).body());
            assertThat(d.get("reasons").toString()).contains("step-not-decided", e.getValue());
        }
        assertThat(JSON.readTree(ask(answered().get("denied")).body()).get("reasons").toString()).contains("path-not-modelled", "more-than-one-step");
    }

    @Test
    @DisplayName("The work of a question is bounded for the steps and the direct access together: beyond it there is a refusal, never an outcome")
    void workOfOneQuestion() {
        for (String name : List.of("kubernetes-create-pod-as-potential", "postgresql-set-role-potential", "postgresql-denied")) {
            AccessQuestion question = questions.read(answered().get(name).toString().getBytes(StandardCharsets.UTF_8));
            AccessQuestion.Answer whole = (AccessQuestion.Answer) service.evaluate(question, new Asker("someone", () -> true));
            long enough = 1;
            while (enough < 10_000 && refusedForWork(question, enough)) {
                enough++;
            }
            assertThat(enough).as(name).isBetween(2L, 9_999L);
            assertThat(((AccessQuestion.Answer) service.evaluate(question, new Asker("someone", () -> true), enough)).result().semanticDigest()).isEqualTo(whole.result().semanticDigest());
            if (name.equals("kubernetes-create-pod-as-potential")) {
                // The step was found with less: what was missing is the work of the direct access, which is taken from the same amount.
                SourceFacts s = ((Loaded) new SourceLoader(currentState(), loading.bounds()).load(List.of(K8S_STEPS))).sources().get(K8S_STEPS);
                assertThat(new KubernetesPotentialEvaluator().evaluate(whole.result().query(), new KubernetesFacts(s.state(), s.objects(), s.relationships(),
                        s.coverage()), whole.result().provenance(), Work.atMost(enough - 1)).outcome()).isEqualTo(AccessResult.Outcome.POTENTIAL);
            }
        }
    }

    private JdbcCurrentStateProjection currentState() {
        return new JdbcCurrentStateProjection(dataSource, authorization, projectionProperties, ingest.abandonOpenRunsAfter(), Clock.systemUTC());
    }

    private boolean refusedForWork(AccessQuestion question, long maxWork) {
        try {
            service.evaluate(question, new Asker("someone", () -> true), maxWork);
            return false;
        } catch (AccessRefusal r) {
            assertThat(r.kind() + " " + r.code()).isEqualTo("BOUND work-limit");
            return true;
        }
    }

    @Test
    @DisplayName("Against the direct evaluators: only DENIED and UNKNOWN become POTENTIAL, and what stays keeps its reasons")
    void onlyTheAllowedChanges() {
        var projection = currentState();
        Loaded clusters = (Loaded) new SourceLoader(projection, loading.bounds()).load(List.of(K8S_STEPS));
        Loaded databases = (Loaded) new SourceLoader(projection, loading.bounds()).load(List.of(PG_STEPS));
        SourceFacts k = clusters.sources().get(K8S_STEPS);
        SourceFacts p = databases.sources().get(PG_STEPS);
        var cluster = new KubernetesFacts(k.state(), k.objects(), k.relationships(), k.coverage());
        var database = new PostgresqlFacts(p.state(), p.objects(), p.relationships(), p.coverage());
        Map<String, Integer> changes = new TreeMap<>();
        for (String user : List.of(account("reader"), account("runner"), account("deputy"), account("other"), "carol", "dave", "eve")) {
            for (String resource : List.of("secrets", "configmaps", "pods", "serviceaccounts")) {
                for (String verb : List.of("get", "create", "impersonate")) {
                    compare(changes, clusters, question(K8S_STEPS, user, verb, resource), q -> new KubernetesRbacEvaluator().evaluate(q, cluster,
                            KubernetesRbacEvaluator.provenance(clusters.context(), K8S_STEPS, Optional.empty())));
                }
            }
        }
        for (String role : List.of("10", "16390", "16391", "16392", "16393", "16394", "16395", "6181", "16399")) {
            for (String[] r : new String[][] {{"SELECT", "pg.relation", S + "/5.17000"}, {"INSERT", "pg.relation", S + "/5.17000"},
                {"CONNECT", "pg.database", "5"}, {"CREATE", "pg.database", "5"}, {"USAGE", "pg.role", "16390"}, {"SET", "pg.role", "16390"}}) {
                compare(changes, databases, privilege(PG_STEPS, role, r[0], r[1], r[2]), q -> new PostgresqlEvaluator().evaluate(q, database,
                        PostgresqlEvaluator.provenance(databases.context(), PG_STEPS)));
            }
        }
        assertThat(changes.keySet()).containsExactlyInAnyOrder("CONFIRMED CONFIRMED", "DENIED DENIED", "DENIED POTENTIAL", "UNKNOWN UNKNOWN",
                "UNKNOWN POTENTIAL");
    }

    private void compare(Map<String, Integer> changes, Loaded loaded, ObjectNode asked, Function<AccessQuery, AccessResult> before) {
        AccessQuestion.Answer answer = (AccessQuestion.Answer) questions.read(asked.toString().getBytes(StandardCharsets.UTF_8)).evaluator().answer(loaded, null, InverseEvaluator.MAX_WORK);
        AccessResult now = answer.result();
        AccessResult direct = before.apply(now.query());
        changes.merge(direct.outcome() + " " + now.outcome(), 1, Integer::sum);
        if (now.outcome() == AccessResult.Outcome.POTENTIAL) {
            assertThat(answer.direct()).as(asked.toString()).isEqualTo(direct);
        } else {
            assertThat(answer.direct()).isNull();
            assertThat(now.outcome()).as(asked.toString()).isEqualTo(direct.outcome());
            assertThat(now.reasons()).as(asked.toString()).containsAll(direct.reasons());
        }
    }

    @Test
    @DisplayName("A hypothesis is part of the question and of the answer that depends on it")
    void hypotheses() throws Exception {
        JsonNode ops = JSON.readTree(ask(withGroups(question(K8S, "bob", "get", "secrets"), "ops")).body());
        assertThat(ops.get("outcome").asString()).isEqualTo("CONFIRMED");
        assertThat(ops.get("conditionalOn").toString()).isEqualTo("[\"declared-groups\"]");
        JsonNode none = JSON.readTree(ask(withGroups(question(K8S, "bob", "get", "secrets"))).body());
        assertThat(none.get("outcome").asString()).isEqualTo("DENIED");
        assertThat(none.get("conditionalOn").toString()).isEqualTo("[\"declared-groups\"]");
        assertThat(SCHEMA.errors(ops)).isEmpty();
        assertThat(SCHEMA.errors(none)).isEmpty();
        assertThat(ops.get("digests").get("question")).isNotEqualTo(none.get("digests").get("question"));
    }

    @Test
    @DisplayName("Active Directory: old evidence decides nothing and says so; a person is answered for the one definitive account, or not at all")
    void directoryAndPeople() throws Exception {
        JsonNode old = JSON.readTree(ask(member(AD_OLD, "dan", "team")).body());
        assertThat(old.get("reasons").toString()).contains("evidence-from-superseded-connector");
        assertThat(old.has("association")).isFalse();

        JsonNode ann = JSON.readTree(ask(person(AD, "e1", "division")).body());
        assertThat(ann.get("association").get("account").get("nativeId").asString()).isEqualTo(guid("ann"));
        assertThat(ann.get("association").get("basis").toString()).isEqualTo("[\"employee-id-0\"]");
        assertThat(ann.get("association").get("qualifications").toString()).contains("cross-source-evidence-not-simultaneous");
        assertThat(ann.get("digests").get("semantic")).as("the same answer as about the account")
                .isEqualTo(JSON.readTree(ask(member(AD, "ann", "division")).body()).get("digests").get("semantic"));

        long before = headSequence();
        String several = assertRefused(ask(person(AD, "e2", "team")), 422, "person-not-associated");
        assertThat(several).contains("more than one account");
        assertThat(assertRefused(ask(person(AD, "e3", "team")), 422, "person-not-associated")).contains("no account of the source");
        assertThat(assertRefused(ask(person(AD_OLD, "e1", "team")), 422, "person-not-associated")).as("the account is in another source")
                .contains("no account of the source");
        assertThat(assertRefused(ask(person(AD_OLD, "e4", "team")), 422, "person-not-associated")).contains("not confirmed by current evidence");
        assertThat(assertRefused(ask(person(AD, "e9", "team")), 422, "person-not-associated")).contains("no person");
        assertThat(assertRefused(ask(person(HR, "e1", "team")), 422, "source-of-another-domain")).doesNotContain("e1\"");
        assertThat(eventsAfter(before)).contains("person-not-associated").doesNotContain(guid("team"), guid("bob"), "idv-identity", "more than one");

        assertRefused(ask(member(AD_GONE, "ann", "team")), 422, "source-not-configured");

        // The identities have their own bounds: beyond one there is no answer either.
        var projection = new JdbcCurrentStateProjection(dataSource, authorization, projectionProperties, ingest.abandonOpenRunsAfter(), Clock.systemUTC());
        IdentityProperties p = identity.properties();
        var bounded = new IdentityService(projection, new IdentityProperties(p.authoritativeSource(), p.laboratory(), p.rules(),
                new IdentityProperties.Bounds(null, null, null, 3, null, null, null, null, null, null), p.api()));
        var question = questions.read(person(AD, "e1", "division").toString().getBytes(StandardCharsets.UTF_8));
        assertThatThrownBy(() -> new AccessEvaluationService(new SourceLoader(projection, loading.bounds()), projection, List.of(), bounded, new Metrics(),
                new AccessApiProperties(null, null)).evaluate(question, new Asker("someone", () -> true)))
                .isInstanceOfSatisfying(AccessRefusal.class, r -> assertThat(r.kind() + " " + r.code()).isEqualTo("BOUND identity-max-anchors"));

        // The identities have their own limit of evaluations: it is taken here by somebody else.
        HttpResponse<String> busy = identity.withCapacity(() -> {
            try {
                return ask(person(AD, "e1", "division"));
            } catch (Exception e) {
                throw new IllegalStateException(e);
            }
        });
        assertRefused(busy, 429, "evaluation-running");
        assertThat(busy.headers().firstValue("Retry-After")).contains("5");
        assertThat(ask(person(AD, "e1", "division")).statusCode()).isEqualTo(200);
    }

    /** The same question about everybody. */
    private static ObjectNode everybody(ObjectNode forward) {
        ObjectNode q = forward.deepCopy().put("format", "inverse-access-question/1");
        q.remove(List.of("subject", "hypotheses"));
        return q;
    }

    private JsonNode list(ObjectNode forward) throws Exception {
        HttpResponse<String> r = send("POST", INVERSE, ISSUER.adminToken(), everybody(forward).toString());
        assertThat(r.statusCode()).as(r.body()).isEqualTo(200);
        assertThat(r.headers().firstValue("Cache-Control").orElse("")).contains("no-store");
        JsonNode d = JSON.readTree(r.body());
        assertThat(INVERSE_SCHEMA.errors(d)).as(r.body()).isEmpty();
        JsonNode c = d.get("counts");
        assertThat(c.get("CONFIRMED").asInt() + c.get("POTENTIAL").asInt() + c.get("UNKNOWN").asInt() + c.get("DENIED").asInt()
                + c.get("NOT_EVALUATED").asInt())
                .isEqualTo(c.get("candidates").asInt());
        // A list is as long as its number says: a dropped UNKNOWN would read as "no access".
        for (String outcome : List.of("CONFIRMED", "POTENTIAL", "UNKNOWN")) {
            assertThat(d.get(outcome.toLowerCase(Locale.ROOT))).as(outcome).hasSize(c.get(outcome).asInt());
        }
        return d;
    }

    private static List<String> ids(JsonNode lines) {
        return lines.valueStream().map(l -> l.get("subject").get("type").asString() + "/" + l.get("subject").get("nativeId").asString()).toList();
    }

    @Test
    @DisplayName("Inverse: who has the access, in the three domains; what the lists cannot contain is always said")
    void inverse() throws Exception {
        JsonNode k8s = list(question(K8S, "alice", "get", "pods"));
        assertThat(ids(k8s.get("confirmed"))).contains("k8s.user/alice");
        assertThat(k8s.get("subjectSet").get("enumerable").asBoolean()).isFalse();
        assertThat(k8s.get("provenance").get("evaluator").asString()).isEqualTo("kubernetes-rbac");
        assertThat(k8s.get("limits").toString()).contains("can have a POTENTIAL answer", "impersonation, and what a grant").doesNotContain("in one step only");
        JsonNode pg = list(privilege(PG, "16390", "SELECT", "pg.relation", S + "/5.17000"));
        assertThat(ids(pg.get("confirmed"))).contains("pg.role/16390", "pg.role/10").doesNotContain("pg.role/16391", "pg.public/public");
        assertThat(pg.get("subjectSet").get("enumerable").asBoolean()).isTrue();
        assertThat(pg.get("deniedReasons").toString()).contains("indirect-paths-not-modelled");
        assertThat(pg.get("provenance").get("evaluator").asString()).isEqualTo("postgresql-privileges");
        assertThat(pg.get("limits").toString()).contains("can have a POTENTIAL answer", "without SET ROLE").doesNotContain("in one step only");
        JsonNode ad = list(member(AD, "ann", "division"));
        assertThat(ids(ad.get("confirmed"))).containsExactlyInAnyOrder("ad.user/" + guid("ann"), "ad.group/" + guid("team"));
        assertThat(ad.get("subjectSet").get("notice").asString()).isEqualTo("subject-set-not-enumerable");
        JsonNode old = list(member(AD_OLD, "dan", "team"));
        assertThat(old.get("confirmed")).isEmpty();
        assertThat(old.get("counts").get("DENIED").asInt()).as("old evidence denies nobody").isZero();
        assertThat(old.toString()).contains("evidence-from-superseded-connector");
        for (var e : Map.of("inverse-kubernetes", k8s, "inverse-postgresql", pg, "inverse-directory", ad, "inverse-directory-old", old).entrySet()) {
            Files.writeString(Files.createDirectories(Path.of("target", "access-api")).resolve(e.getKey() + ".json"),
                    JSON.writerWithDefaultPrettyPrinter().writeValueAsString(e.getValue()) + "\n");
        }
        assertThat(k8s.get("notEvaluated").isEmpty() && pg.get("notEvaluated").isEmpty() && ad.get("notEvaluated").isEmpty()).isTrue();
        // The same question with less work than it needs: some are found, the others are named and denied nothing.
        var question = questions.readInverse(everybody(privilege(PG, "10", "SELECT", "pg.relation", S + "/5.17000")).toString().getBytes(StandardCharsets.UTF_8));
        JsonNode cut = null;
        for (long work = 1; cut == null || cut.get("confirmed").isEmpty(); work++) {
            cut = JSON.valueToTree(AccessDocuments.inverse(question, service.evaluate(question, new Asker("someone", () -> true), work)));
        }
        assertThat(INVERSE_SCHEMA.errors(cut)).isEmpty();
        assertThat(cut.get("notEvaluated")).isNotEmpty().hasSize(cut.get("counts").get("NOT_EVALUATED").asInt());
        assertThat(cut.get("counts").get("candidates")).isEqualTo(pg.get("counts").get("candidates"));
        assertThat(cut.get("counts").get("DENIED").asInt()).isLessThan(pg.get("counts").get("DENIED").asInt());
        assertThat(cut.get("subjectSet").get("enumerable").asBoolean()).isFalse();
        assertThat(cut.get("subjectSet").get("reasons").toString()).contains("work-limit-reached");
        assertThat(metrics()).contains("identivyr_access_inverse_evaluation_seconds_count{domain=\"postgresql\",result=\"WORK_LIMIT\"}",
                "identivyr_access_inverse_evaluation_seconds_count{domain=\"kubernetes\",result=\"NOT_ENUMERABLE\"}").doesNotContain(K8S, PG);
        Files.writeString(Path.of("target", "access-api", "inverse-work-limit.json"), JSON.writerWithDefaultPrettyPrinter().writeValueAsString(cut) + "\n");
        // A name is in the list exactly if the forward question confirms it.
        for (String user : List.of("ann", "bob", "bob-admin")) {
            String outcome = JSON.readTree(ask(member(AD, user, "division")).body()).get("outcome").asString();
            assertThat(ids(ad.get("confirmed")).contains("ad.user/" + guid(user))).as(user).isEqualTo(outcome.equals("CONFIRMED"));
        }
    }

    @Test
    @DisplayName("Inverse: refusals, the only place, the audit without the question")
    void inverseRefusals() throws Exception {
        long before = headSequence();
        String token = ISSUER.adminToken();
        ObjectNode ok = member(AD, "ann", "division");
        assertThat(send("POST", INVERSE, token, everybody(ok).toString()).statusCode()).isEqualTo(200);
        assertRefused(send("POST", INVERSE, token, ok.toString()), 422, "unknown-field");
        assertRefused(ask(everybody(ok)), 422, "unknown-format");
        assertRefused(send("POST", INVERSE, token, everybody(ok).put("evaluatedAt", "2020-01-01T00:00:00Z").toString()), 422, "unknown-field");
        assertRefused(send("POST", INVERSE, token, everybody(member(PG, "ann", "team")).toString()), 422, "source-of-another-domain");
        assertRefused(send("POST", INVERSE, token, everybody(member(AD_GONE, "ann", "team")).toString()), 422, "source-not-configured");
        assertRefused(send("POST", INVERSE, token, everybody(question(BIG, "alice", "get", "pods")).toString()), 422, "too-many-items");
        assertRefused(send("POST", INVERSE, token, everybody(privilege(PG, "1", "SELECT", "pg.role", "10")).toString()), 422, "invalid-question");
        HttpResponse<String> busy = service.withPlace(() -> {
            try {
                return send("POST", INVERSE, token, everybody(ok).toString());
            } catch (Exception e) {
                throw new IllegalStateException(e);
            }
        });
        assertRefused(busy, 429, "evaluation-running");
        String events = eventsAfter(before);
        assertThat(events).contains("admin.access.inverse.evaluated SUCCESS", "admin.access.inverse.evaluated FAILURE", "questionDigest")
                .doesNotContain(guid("division"), guid("ann"), "CONFIRMED", "candidates");
    }

    private static ObjectNode reachable(String source, String account, String within) {
        ObjectNode q = JSON.createObjectNode().put("format", "access-reach-question/1").put("domain", "kubernetes-rbac").put("source", source);
        q.putObject("subject").put("kind", "user").put("name", "system:serviceaccount:" + account);
        return q.put("within", within);
    }

    private JsonNode reached(ObjectNode question) throws Exception {
        HttpResponse<String> r = send("POST", REACH, ISSUER.adminToken(), question.toString());
        assertThat(r.statusCode()).as(r.body()).isEqualTo(200);
        assertThat(r.headers().firstValue("Cache-Control").orElse("")).contains("no-store");
        JsonNode d = JSON.readTree(r.body());
        assertThat(REACH_SCHEMA.errors(d)).as(r.body()).isEmpty();
        assertThat(d.get("lines")).hasSize(d.get("counts").get("CONFIRMED").asInt() + d.get("counts").get("UNKNOWN").asInt());
        return d;
    }

    private static void record(String name, JsonNode d) throws Exception {
        Files.writeString(Files.createDirectories(Path.of("target", "access-api")).resolve(name + ".json"),
                JSON.writerWithDefaultPrettyPrinter().writeValueAsString(d) + "\n");
    }

    @Test
    @DisplayName("What an account reaches: its rules, what can be missing, and the same answers as the forward question")
    void reach() throws Exception {
        JsonNode d = reached(reachable(K8S_STEPS, "a:reader", null));
        record("reach-kubernetes", d);
        assertThat(d.get("subjectObserved").asBoolean()).isTrue();
        assertThat(d.get("why").toString()).as("the boundary is every namespace, and a source has the configured ones").contains("only-configured-namespaces");
        JsonNode inA = reached(reachable(K8S_STEPS, "a:reader", "a"));
        record("reach-in-a-namespace", inA);
        assertThat(inA.get("complete").asBoolean()).as(inA.get("why").toString()).isTrue();
        assertThat(inA.get("lines")).isEqualTo(d.get("lines"));
        assertThat(d.get("lines").valueStream().map(l -> l.get("outcome").asString() + " " + l.get("namespace").asString() + " " + l.get("verbs") + l.get("resources")).toList())
                .containsExactlyInAnyOrder("CONFIRMED a [\"get\"][\"secrets\"]", "CONFIRMED a [\"get\"][\"configmaps\"]");
        assertThat(d.get("provenance").get("evaluator").asString()).isEqualTo("kubernetes-rbac-reach");
        assertThat(d.get("limits")).isNotEmpty();
        // The list and the forward question agree, also where the list has nothing.
        for (String resource : List.of("secrets", "configmaps", "pods")) {
            String outcome = JSON.readTree(ask(question(K8S_STEPS, "system:serviceaccount:a:reader", "get", resource)).body()).get("outcome").asString();
            assertThat(d.get("lines").toString().contains("\"" + resource + "\"")).as(resource).isEqualTo(outcome.equals("CONFIRMED"));
        }
        JsonNode deputy = reached(reachable(K8S_STEPS, "a:deputy", "a"));
        record("reach-impersonate", deputy);
        assertThat(deputy.get("lines")).hasSize(1);
        assertThat(deputy.get("lines").get(0).get("names").toString()).isEqualTo("[\"reader\"]");
        JsonNode nobody = reached(reachable(K8S, "a:nobody", null));
        record("reach-not-observed", nobody);
        assertThat(nobody.get("subjectObserved").asBoolean()).as("a name that nobody observed is said to be so").isFalse();
        // With less work than it needs, the bindings that are left are said.
        var question = questions.readReach(reachable(K8S_STEPS, "a:reader", null).toString().getBytes(StandardCharsets.UTF_8));
        JsonNode cut = null;
        for (long work = 1; cut == null || cut.get("lines").isEmpty(); work++) {
            cut = JSON.valueToTree(service.evaluate(question, new Asker("someone", () -> true), work).document(question));
            assertThat(REACH_SCHEMA.errors(cut)).as(cut.toString()).isEmpty();
            assertThat(cut.get("complete").asBoolean()).isFalse();
        }
        record("reach-work-limit", cut);
        assertThat(cut.get("counts").get("NOT_EVALUATED").asInt()).isPositive();
        assertThat(metrics()).contains("identivyr_access_reach_evaluation_seconds_count{domain=\"kubernetes\",result=\"COMPLETE\"}",
                "identivyr_access_reach_evaluation_seconds_count{domain=\"kubernetes\",result=\"WORK_LIMIT\"}").doesNotContain(K8S_STEPS);
    }

    @Test
    @DisplayName("What an account reaches: refusals, the only place, the audit without the question")
    void reachRefusals() throws Exception {
        long before = headSequence();
        String token = ISSUER.adminToken();
        ObjectNode ok = reachable(K8S_STEPS, "a:reader", "a");
        assertThat(send("POST", REACH, token, ok.toString()).statusCode()).isEqualTo(200);
        assertRefused(ask(ok), 422, "unknown-field");
        assertRefused(send("POST", REACH, token, question(K8S, "alice", "get", "pods").toString()), 422, "unknown-field");
        assertRefused(send("POST", REACH, token, ok.deepCopy().put("domain", "postgresql-privileges").toString()), 422, "invalid-question");
        assertRefused(send("POST", REACH, token, ok.deepCopy().put("domain", "postgresql-rows").toString()), 422, "reach-not-supported");
        assertRefused(send("POST", REACH, token, reachable(PG, "a:reader", null).toString()), 422, "source-of-another-domain");
        assertRefused(send("POST", REACH, token, reachable("no-such-source", "a:reader", null).toString()), 422, "unknown-source");
        assertRefused(send("POST", REACH, token, reachable(BIG, "a:reader", null).toString()), 422, "too-many-items");
        assertRefused(send("POST", REACH + "?within=a", token, ok.toString()), 422, "question-in-url");
        assertRefused(send("POST", REACH, token, ok.toString(), "text/plain"), 415, "not-json-media-type");
        HttpResponse<String> busy = service.withPlace(() -> {
            try {
                return send("POST", REACH, token, ok.toString());
            } catch (Exception e) {
                throw new IllegalStateException(e);
            }
        });
        assertRefused(busy, 429, "evaluation-running");
        // A list that is too long is no answer, and the refusal says how to ask for a shorter one.
        ReachQuestion q = questions.readReach(ok.toString().getBytes(StandardCharsets.UTF_8));
        ReachQuestion longer = new ReachQuestion(q.domain(), q.source(), q.connectorType(), q.reads(), q.normalised(), (loaded, work) -> {
            throw new EvaluationRefusedException("reach-max-lines");
        });
        assertThatThrownBy(() -> service.evaluate(longer, new Asker("someone", () -> true))).isInstanceOfSatisfying(AccessRefusal.class, e -> {
            assertThat(e.code()).isEqualTo("reach-max-lines");
            assertThat(e.getMessage()).contains("namespace");
        });
        assertThat(eventsAfter(before)).contains("admin.access.reach.evaluated SUCCESS", "admin.access.reach.evaluated FAILURE", "questionDigest")
                .doesNotContain("a:reader", "CONFIRMED", "secrets");
    }

    private static ObjectNode stepsOf(String source, String account) {
        ObjectNode q = reachable(source, account, null).put("format", "access-steps-question/1");
        q.remove("within");
        return q;
    }

    @Test
    @DisplayName("Whom an account could become is asked by its own route, with its own event and its own metric (ReachAndStepsApiIT has the answers)")
    void stepChains() throws Exception {
        long before = headSequence();
        ObjectNode q = stepsOf(K8S_STEPS, "a:runner");
        JsonNode d = JSON.readTree(send("POST", STEPS, ISSUER.adminToken(), q.toString()).body());
        assertThat(d.get("format").asString()).isEqualTo("access-steps-evaluation/1");
        assertThat(d.get("complete").asBoolean()).as(d.toString()).isTrue();
        assertRefused(send("POST", STEPS, ISSUER.adminToken(), stepsOf(BIG, "a:runner").toString()), 422, "too-many-items");
        assertRefused(service.withPlace(() -> unchecked(() -> send("POST", STEPS, ISSUER.adminToken(), q.toString()))), 429, "evaluation-running");
        assertThat(eventsAfter(before)).contains("admin.access.steps.evaluated SUCCESS", "admin.access.steps.evaluated FAILURE").doesNotContain("a:runner", "admin.access.reach");
        assertThat(metrics()).contains("identivyr_access_steps_evaluation_seconds_count{domain=\"kubernetes\",result=\"COMPLETE\"} 1",
                "identivyr_access_steps_evaluation_seconds_count{domain=\"kubernetes\",result=\"BOUND\"} 1");
        StepsQuestion read = questions.readSteps(q.toString().getBytes(StandardCharsets.UTF_8));
        StepsQuestion longer = new StepsQuestion(read.domain(), read.source(), read.connectorType(), read.reads(), read.normalised(), (loaded, work) -> {
            throw new EvaluationRefusedException("steps-max-lines");
        });
        assertThatThrownBy(() -> service.evaluate(longer, new Asker("someone", () -> true))).isInstanceOfSatisfying(AccessRefusal.class, e -> {
            assertThat(e.kind() + " " + e.code()).isEqualTo("BOUND steps-max-lines");
            assertThat(e.getMessage()).contains("no narrower question");
        });
    }

    @Test
    @DisplayName("The capabilities name the domain, its own sources only, its limits, and what is not supported")
    void capabilities() throws Exception {
        long before = headSequence();
        HttpResponse<String> response = send("GET", CAPABILITIES, ISSUER.adminToken(), null);
        assertThat(response.statusCode()).isEqualTo(200);
        JsonNode domain = JSON.readTree(response.body()).get("domains").get(0);
        assertThat(domain.get("domain").asString()).isEqualTo("kubernetes-rbac");
        assertThat(domain.get("sources").toString()).contains(K8S, BIG).doesNotContain(HR);
        assertThat(domain.get("subjects").get("person").asString()).isEqualTo("not-supported");
        assertThat(domain.get("limits")).hasSizeGreaterThan(4);
        JsonNode postgresql = JSON.readTree(response.body()).get("domains").get(1);
        assertThat(postgresql.get("domain").asString()).isEqualTo("postgresql-privileges");
        // Other tests of this JVM share the database, so their sources can be here too.
        assertThat(postgresql.get("sources").toString()).contains(PG).doesNotContain(K8S).doesNotContain(BIG).doesNotContain(HR);
        JsonNode directory = JSON.readTree(response.body()).get("domains").get(2);
        assertThat(directory.get("domain").asString()).isEqualTo("active-directory-membership");
        assertThat(directory.get("sources").toString()).contains(AD, AD_OLD).doesNotContain(PG).doesNotContain(K8S);
        assertThat(directory.get("subjects").get("person").asString()).isEqualTo("definitive-current-association-only");
        assertThat(domain.get("unmodelledPaths").toString()).contains("impersonation-of-a-user-or-group", "other-authorizers");
        // The steps the API names are those that its answers have, and only the forward question looks for them.
        assertThat(domain.get("steps").toString() + postgresql.get("steps") + directory.get("steps"))
                .isEqualTo("[\"create-pod-as\",\"impersonate-service-account\"][\"set-role\",\"admin-self-grant\"][]");
        for (JsonNode d : List.of(domain, postgresql, directory)) {
            boolean steps = d != directory;
            assertThat(d.get("outcomes").toString().contains("POTENTIAL")).isEqualTo(steps);
            assertThat(d.get("inverseOutcomes").toString()).doesNotContain("POTENTIAL");
            assertThat(d.get("evaluator").equals(d.get("inverseEvaluator"))).isEqualTo(!steps);
            assertThat(d.get("limits").toString().contains("in one step only")).isEqualTo(steps);
            assertThat(d.get("limits").toString()).doesNotContain("impersonation, and what a grant", "without SET ROLE");
        }
        assertThat(eventsAfter(before)).contains("admin.access.capabilities.read SUCCESS");
        Files.createDirectories(Path.of("target", "access-api"));
        Files.writeString(Path.of("target", "access-api", "capabilities.json"),
                JSON.writerWithDefaultPrettyPrinter().writeValueAsString(JSON.readTree(response.body())) + "\n");
    }

    // --- Refusals and gate 6 ---------------------------------------------------------------------

    @Test
    @DisplayName("Gate 6: a refusal has its status and code, and never an outcome")
    void refusals() throws Exception {
        ObjectNode ok = question(K8S, "alice", "get", "pods");
        ObjectNode timed = ok.deepCopy().put("evaluatedAt", "2020-01-01T00:00:00Z");
        ObjectNode person = ok.deepCopy();
        person.putObject("subject").put("kind", "person").put("name", "alice");
        String token = ISSUER.adminToken();
        assertRefused(ask(timed), 422, "unknown-field");
        assertRefused(ask(person), 422, "person-not-supported");
        assertRefused(ask(question(K8S, "alice", "*", "pods")), 422, "invalid-question");
        assertRefused(ask(question(K8S, "alice", "get", "nodes")), 422, "invalid-question");
        assertRefused(ask(question(K8S, "system:serviceaccount:x", "get", "pods")), 422, "invalid-question");
        assertRefused(ask(question("no-such-source", "alice", "get", "pods")), 422, "unknown-source");
        assertRefused(ask(question(HR, "alice", "get", "pods")), 422, "source-of-another-domain");
        assertRefused(ask(question(PG, "alice", "get", "pods")), 422, "source-of-another-domain");
        assertRefused(ask(privilege(K8S, "16390", "SELECT", "pg.relation", S + "/5.17000")), 422, "source-of-another-domain");
        assertRefused(ask(privilege(PG, "alice", "SELECT", "pg.relation", S + "/5.17000")), 422, "invalid-question");
        assertRefused(ask(question(BIG, "alice", "get", "pods")), 422, "too-many-items");
        assertRefused(ask(ok.deepCopy().put("format", "access-question/2")), 422, "unknown-format");
        assertRefused(ask(ok.deepCopy().put("domain", "no-such-domain")), 422, "unknown-domain");
        for (String path : List.of(EVALUATIONS, INVERSE, REACH, STEPS)) {
            assertRefused(send("POST", path, token, "{"), 400, "not-json");
            assertRefused(send("POST", path, token, null), 400, "not-json");
            assertRefused(send("POST", path, token, ok + " ".repeat(1_000_000)), 413, "question-too-large");
            assertRefused(send("POST", path, token, ok.toString(), "text/plain"), 415, "not-json-media-type");
        }
        assertRefused(send("POST", EVALUATIONS + "?user=alice", token, ok.toString()), 422, "question-in-url");
        for (String type : List.of("text/plain", "application/x-www-form-urlencoded", "application/xml", "nonsense")) {
            assertRefused(send("POST", EVALUATIONS, token, ok.toString(), type), 415, "not-json-media-type");
        }
        assertThat(ask(ok).statusCode()).as("and the next question is answered").isEqualTo(200);
    }

    @Test
    @DisplayName("NFR-018: a question is taken only with the fields that the description permits, in both directions")
    void onlyTheDescribedFields() throws Exception {
        ApiDescription api = ApiDescription.read(CoreApiWitness.FILE);
        String token = ISSUER.adminToken();
        // Listed: a request for one object of a namespace needs the namespace, which no schema says.
        ObjectNode url = question(K8S, "alice", "get", "pods");
        url.putObject("request").put("verb", "get").put("url", "/metrics");
        for (ObjectNode q : List.of(withGroups(question(K8S, "alice", "list", "pods"), "staff"), url,
                privilege(PG, "16390", "SELECT", "pg.relation", S + "/5.17000"),
                member(AD, "ann", "division"), person(AD, "e1", "division"))) {
            for (var path : Map.of(EVALUATIONS, q, INVERSE, everybody(q)).entrySet()) {
                for (var variant : api.variants("POST " + path.getKey(), path.getValue().toString()).entrySet()) {
                    assertThat(send("POST", path.getKey(), token, variant.getKey()).statusCode() != 422).as(variant.getKey()).isEqualTo(variant.getValue());
                }
            }
        }
        for (var variant : api.variants("POST " + REACH, reachable(K8S, "a:reader", "a").toString()).entrySet()) {
            assertThat(send("POST", REACH, token, variant.getKey()).statusCode() != 422).as(variant.getKey()).isEqualTo(variant.getValue());
        }
    }

    // --- Gate 4: one at a time -------------------------------------------------------------------

    @Test
    @DisplayName("Gate 4: a second evaluation is refused with Retry-After; the place is free after an answer, an error and a refusal")
    void oneAtATime() throws Exception {
        ObjectNode q = question(K8S, "alice", "get", "pods");
        HttpResponse<String> during = service.withPlace(() -> unchecked(() -> ask(q)));
        assertRefused(during, 429, "evaluation-running");
        assertThat(during.headers().firstValue("Retry-After")).contains("5");
        assertRefused(service.withPlace(() -> unchecked(() -> ask(question(K8S, "alice", "*", "pods")))), 422, "invalid-question");
        assertThat(service.withPlace(() -> unchecked(() -> send("GET", CAPABILITIES, ISSUER.adminToken(), null))).statusCode()).isEqualTo(200);
        assertThat(ask(q).statusCode()).isEqualTo(200);
        ask(question(BIG, "alice", "get", "pods"));
        ask(question(K8S, "system:serviceaccount:x", "get", "pods"));
        assertThat(ask(q).statusCode()).isEqualTo(200);
    }

    @Test
    @DisplayName("Gate 4: a caller that disconnects, and a database that does not answer in time, do not keep the place")
    void disconnectedAndTimedOut() throws Exception {
        ObjectNode q = question(K8S, "alice", "get", "pods");
        try (Connection owner = DB.migrator()) {
            owner.createStatement().execute("SET ROLE identivyr_owner");
            owner.setAutoCommit(false);
            owner.createStatement().execute("LOCK TABLE identivyr.object_observation, identivyr.source_object IN ACCESS EXCLUSIVE MODE");
            byte[] body = q.toString().getBytes(StandardCharsets.UTF_8);
            try (Socket caller = new Socket("127.0.0.1", port)) {
                caller.getOutputStream().write(("POST " + EVALUATIONS + " HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nAuthorization: Bearer "
                        + ISSUER.adminToken() + "\r\nContent-Length: " + body.length + "\r\n\r\n").getBytes(StandardCharsets.UTF_8));
                caller.getOutputStream().write(body);
                caller.getOutputStream().flush();
                waitFor(() -> free() == 0);
                assertThat(ask(q).statusCode()).as("while the first one runs").isEqualTo(429);
                caller.setSoLinger(true, 0); // a reset, not an orderly end
            }
            owner.rollback();
            waitFor(() -> free() == 1);
            assertThat(ask(q).statusCode()).isEqualTo(200);

            owner.createStatement().execute("LOCK TABLE identivyr.object_observation, identivyr.source_object IN ACCESS EXCLUSIVE MODE");
            long before = headSequence();
            assertRefused(ask(q), 503, "source-not-loadable");
            assertThat(eventsAfter(before)).contains("admin.access.evaluated FAILURE").contains("source-not-loadable");
            assertRefused(send("POST", INVERSE, ISSUER.adminToken(), everybody(q).toString()), 503, "source-not-loadable");
            assertRefused(send("POST", REACH, ISSUER.adminToken(), reachable(K8S, "a:reader", null).toString()), 503, "source-not-loadable");
            assertRefused(send("POST", STEPS, ISSUER.adminToken(), stepsOf(K8S, "a:reader").toString()), 503, "source-not-loadable");
            owner.rollback();
        }
        assertThat(ask(q).statusCode()).isEqualTo(200);
    }

    /** 1 if the place is free. It is taken for the time of the check only. */
    private int free() {
        try {
            return service.withPlace(() -> 1);
        } catch (RuntimeException e) {
            return 0;
        }
    }

    private static void waitFor(BooleanSupplier condition) throws InterruptedException {
        Instant deadline = Instant.now().plusSeconds(20);
        while (!condition.getAsBoolean()) {
            assertThat(Instant.now()).as("waited too long").isBefore(deadline);
            Thread.sleep(20);
        }
    }

    // --- Gate 5: what is recorded ----------------------------------------------------------------

    @Test
    @DisplayName("Gate 5: the audit names domain, source, technical outcome and digest; neither it nor the log holds the question or the answer")
    void auditAndLogsWithoutTheQuestion(CapturedOutput output) throws Exception {
        String user = "canary-user";
        long before = headSequence();
        ObjectNode q = withGroups(question(K8S, user, "get", "secrets"), "canary-group");
        ((ObjectNode) q.get("request")).put("name", "canary-name");
        JsonNode answer = JSON.readTree(ask(q).body());
        assertThat(answer.get("outcome").asString()).isEqualTo("DENIED");
        ask(question(K8S, user, "canary-verb*", "pods"));
        ask(question("canary-source", user, "get", "pods"));
        ask(question(BIG, user, "get", "pods"));
        send("POST", EVALUATIONS, ISSUER.adminToken(), "{\"canary-field\":\"canary-value\"");
        send("POST", EVALUATIONS + "?canary-parameter=1", ISSUER.adminToken(), q.toString());

        String events = eventsAfter(before);
        assertThat(events.lines().filter(l -> l.startsWith("admin.access.evaluated SUCCESS")).toList()).singleElement().asString()
                .contains("\"domain\":\"kubernetes-rbac\"", "\"result\":\"answered\"", "\"questionDigest\":" + answer.get("digests").get("question"), K8S);
        assertThat(events.lines().filter(l -> l.startsWith("admin.access.evaluated FAILURE"))).hasSize(5);
        assertThat(events).contains("too-many-items").contains(BIG)
                .doesNotContain("canary", "secrets", "DENIED", "CONFIRMED", "UNKNOWN", answer.get("digests").get("content").asString(),
                        answer.get("digests").get("semantic").asString());
        assertThat(output.getAll()).doesNotContain("canary");
        assertThat(metrics()).contains("identivyr_access_evaluation_seconds_count{domain=\"kubernetes\",result=\"DENIED\"}",
                "identivyr_access_evaluation_seconds_count{domain=\"kubernetes\",result=\"BOUND\"}").doesNotContain("canary", K8S, BIG, "secrets");
    }

    private static String metrics() throws Exception {
        return HttpClient.newHttpClient().send(HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + METRICS_PORT + "/metrics")).build(),
                HttpResponse.BodyHandlers.ofString()).body();
    }

    @Test
    @DisplayName("No answer without its audit event, and nothing is written but the event")
    void failsClosedAndWritesNothing() throws Exception {
        String before = ProjectionApiIT.observationState();
        ask(question(K8S, "alice", "get", "pods"));
        assertThat(ProjectionApiIT.observationState()).isEqualTo(before);
        DB.superuser("REVOKE INSERT ON identivyr.ledger_event FROM identivyr_app");
        try {
            HttpResponse<String> refused = ask(question(K8S, "alice", "get", "pods"));
            assertThat(refused.statusCode()).isEqualTo(503);
            assertThat(refused.body()).isEmpty();
            assertThat(send("GET", CAPABILITIES, ISSUER.adminToken(), null).statusCode()).isEqualTo(503);
        } finally {
            DB.superuser("GRANT INSERT ON identivyr.ledger_event TO identivyr_app");
        }
        assertThat(ask(question(K8S, "alice", "get", "pods")).statusCode()).isEqualTo(200);
    }

    // --- Helpers ---------------------------------------------------------------------------------

    /** The first response of each code, as it was sent: the examples for the console. */
    private static final Map<String, JsonNode> REFUSALS = new TreeMap<>();

    @AfterAll
    static void recordRefusals() throws IOException {
        Files.createDirectories(Path.of("target", "access-api"));
        Files.writeString(Path.of("target", "access-api", "refusals.json"), JSON.writerWithDefaultPrettyPrinter().writeValueAsString(REFUSALS) + "\n");
    }

    private static String assertRefused(HttpResponse<String> r, int status, String code) {
        assertThat(r.statusCode()).as(r.body()).isEqualTo(status);
        JsonNode d = JSON.readTree(r.body());
        assertThat(d.get("format").asString()).isEqualTo("access-refusal/1");
        assertThat(d.get("code").asString()).isEqualTo(code);
        assertThat(new ArrayList<>(d.propertyNames())).containsExactly("format", "code", "why", "meaning");
        ObjectNode sent = JSON.createObjectNode().put("status", status);
        r.headers().firstValue("Retry-After").ifPresent(v -> sent.put("Retry-After", v));
        REFUSALS.putIfAbsent(code, sent.set("body", d));
        return d.get("why").asString();
    }

    private static String eventsAfter(long sequence) {
        return DB.superuser("SELECT string_agg(event_type || ' ' || outcome || ' ' || target_type || ' ' || target_id || ' ' || payload::text, E'\\n' "
                + "ORDER BY sequence) FROM identivyr.ledger_event WHERE sequence > " + sequence);
    }

    private static long headSequence() {
        return Long.parseLong(DB.superuser("SELECT last_sequence FROM identivyr.ledger_head"));
    }

    private interface Call<T> {
        T get() throws IOException, InterruptedException;
    }

    private static <T> T unchecked(Call<T> call) {
        try {
            return call.get();
        } catch (IOException | InterruptedException e) {
            throw new IllegalStateException(e);
        }
    }

    private HttpResponse<String> ask(ObjectNode question) throws IOException, InterruptedException {
        return send("POST", EVALUATIONS, ISSUER.adminToken(), question.toString());
    }

    private HttpResponse<String> send(String method, String path, String token, String body) throws IOException, InterruptedException {
        return send(method, path, token, body, "application/json");
    }

    private HttpResponse<String> send(String method, String path, String token, String body, String type) throws IOException, InterruptedException {
        var builder = HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + port + path)).timeout(Duration.ofSeconds(60)).header("Content-Type", type)
                .method(method, body == null ? HttpRequest.BodyPublishers.noBody() : HttpRequest.BodyPublishers.ofString(body));
        if (token != null) {
            builder.header("Authorization", "Bearer " + token);
        }
        return http.send(builder.build(), HttpResponse.BodyHandlers.ofString());
    }
}
