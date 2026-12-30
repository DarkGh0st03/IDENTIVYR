package io.identivyr.app.core.projection;

import static io.identivyr.app.core.projection.ProjectionLab.grant;
import static org.assertj.core.api.Assertions.assertThat;

import io.identivyr.access.inverse.InverseEvaluator;
import io.identivyr.app.core.access.QuestionReader;
import io.identivyr.app.core.access.SourceLoader;
import io.identivyr.app.core.access.SourceLoader.Loaded;
import io.identivyr.app.core.observation.ObservationIngestProperties.Grant;
import io.identivyr.app.core.persistence.PlatformTestDatabase;
import io.identivyr.app.core.security.LocalIssuer;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Random;
import java.util.TreeMap;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIfSystemProperty;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;
import tools.jackson.databind.node.ObjectNode;

/**
 * How long a question about rows takes through the access API, beside the question about the single privilege of the same role on the same relation
 * (FR-046). A measurement, run by hand with {@code -Didentivyr.rows.latency=<questions of each kind and size>}. The numbers of objects and relationships
 * are about those of the sources of {@link AccessLatencyIT}. The database, the core and the client share one host, and nothing else asks.
 */
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
@EnabledIfSystemProperty(named = "identivyr.rows.latency", matches = "\\d+")
class RowLatencyIT {

    /** Roles, each a member of another one; schemas, and the relations of each: with five grants and one policy. */
    enum Size {
        SMALL(100, 4, 90), MEDIUM(1_000, 20, 180);

        final int roles;
        final int schemas;
        final int relations;
        final String source = ProjectionLab.key("rows-" + name().toLowerCase(Locale.ROOT));

        Size(int roles, int schemas, int relations) {
            this.roles = roles;
            this.schemas = schemas;
            this.relations = relations;
        }
    }

    private static final LocalIssuer ISSUER = new LocalIssuer();
    private static final PlatformTestDatabase DB = PlatformTestDatabase.shared();
    private static final JsonMapper JSON = JsonMapper.builder().build();

    private final HttpClient http = HttpClient.newHttpClient();

    @Value("${local.server.port}")
    private int port;
    @Autowired
    private SourceLoader loader;
    @Autowired
    private QuestionReader questions;

    private static List<Grant> grants(Size s) {
        List<String> links = List.of("pg.owned-by", "pg.acl-on", "pg.acl-grantee");
        List<Grant> out = new ArrayList<>(List.of(grant("cluster", List.of("pg.role", "pg.membership", "pg.database", "pg.acl-entry"),
                List.of("pg.member", "pg.granted-role", "pg.owned-by", "pg.acl-on", "pg.acl-grantee")), grant("database:app", List.of("pg.schema", "pg.acl-entry"), links)));
        for (int n = 0; n < s.schemas; n++) {
            out.add(grant("schema:app.s" + n, List.of("pg.relation", "pg.policy", "pg.acl-entry"),
                    List.of("pg.owned-by", "pg.acl-on", "pg.acl-grantee", "pg.policy-on", "pg.policy-role")));
        }
        return out;
    }

    @DynamicPropertySource
    static void configure(DynamicPropertyRegistry registry) {
        DB.register(registry);
        registry.add("identivyr.security.admin-oidc.issuer-uri", ISSUER::issuer);
        registry.add("identivyr.security.admin-oidc.jwk-set-uri", ISSUER::jwkSetUri);
        registry.add("identivyr.observation-ingest.clients[0].identity", () -> ProjectionLab.PEER);
        for (Size s : Size.values()) {
            String p = "identivyr.observation-ingest.clients[0].connector-instances[" + s.ordinal() + "].";
            Map.of("id", s.source, "source", s.source, "connector-type", "postgresql", "source-identity", "pg-" + s, "modes[0]", "FULL", "capabilities[0]", "FULL_DISCOVERY")
                    .forEach((k, v) -> registry.add(p + k, () -> v));
            List<Grant> grants = grants(s);
            for (int g = 0; g < grants.size(); g++) {
                list(registry, p + "grants[" + g + "].partitions", grants.get(g).partitions());
                list(registry, p + "grants[" + g + "].object-types", grants.get(g).objectTypes());
                list(registry, p + "grants[" + g + "].relationship-types", grants.get(g).relationshipTypes());
            }
        }
    }

    private static void list(DynamicPropertyRegistry registry, String property, List<String> values) {
        for (int i = 0; i < values.size(); i++) {
            String value = values.get(i);
            registry.add(property + "[" + i + "]", () -> value);
        }
    }

    @AfterAll
    static void stopIssuer() {
        ISSUER.close();
    }

    private static void observe(ProjectionLab.Run run, Size s) {
        InverseData.PREDEFINED.forEach((oid, name) -> role(run, oid, name, "false"));
        role(run, "10", "postgres", "true");
        for (int i = 0; i < s.roles; i++) {
            String role = "" + (20_000 + i);
            role(run, role, "r" + i, "false");
            if (i > 0) {
                String m = "" + (90_000 + i);
                run.object("cluster", "pg.membership", m, "inherit_option", "true", "set_option", "true", "admin_option", "false")
                        .relationship("cluster", "pg.member", "pg.membership", m, "pg.role", role)
                        .relationship("cluster", "pg.granted-role", "pg.membership", m, "pg.role", "" + (20_000 + i / 3));
            }
        }
        run.object("cluster", "pg.database", "5", "name", "app", "acl_state", "default", "allow_connections", "true", "connection_limit", "-1")
                .relationship("cluster", "pg.owned-by", "pg.database", "5", "pg.role", "10");
        for (int n = 0; n < s.schemas; n++) {
            String schema = "5." + (30_000 + n);
            run.object("database:app", "pg.schema", schema, "name", "s" + n, "acl_state", "explicit")
                    .relationship("database:app", "pg.owned-by", "pg.schema", schema, "pg.role", "10")
                    .object("database:app", "pg.acl-entry", "schema:" + schema + "/public/10", "object_kind", "schema", "privileges", "USAGE", "grantee_public", "true")
                    .relationship("database:app", "pg.acl-on", "pg.acl-entry", "schema:" + schema + "/public/10", "pg.schema", schema);
            String p = "schema:app.s" + n;
            for (int i = 0; i < s.relations; i++) {
                String table = relation(s, n, i);
                run.object(p, "pg.relation", table, "kind", "table", "acl_state", "explicit", "row_security", "" + (i % 2 == 0), "force_row_security", "false")
                        .relationship(p, "pg.owned-by", "pg.relation", table, "pg.role", "10");
                for (int k = 0; k < 5; k++) {
                    String to = granted(s, n, i, k);
                    String acl = "relation:" + table + "/" + to + "/10";
                    run.object(p, "pg.acl-entry", acl, "object_kind", "relation", "privileges", "SELECT", "grantee_public", "false")
                            .relationship(p, "pg.acl-on", "pg.acl-entry", acl, "pg.relation", table)
                            .relationship(p, "pg.acl-grantee", "pg.acl-entry", acl, "pg.role", to);
                }
                String policy = "5." + (200_000 + n * s.relations + i);
                run.object(p, "pg.policy", policy, "command", "all", "permissive", "true", "applies_to_public", "false", "role_count", "1", "has_using", "true",
                                "has_with_check", "true").relationship(p, "pg.policy-on", "pg.policy", policy, "pg.relation", table)
                        .relationship(p, "pg.policy-role", "pg.policy", policy, "pg.role", granted(s, n, i, 0));
            }
        }
        assertThat(run.publish()).isEqualTo("PUBLISHED");
    }

    private static void role(ProjectionLab.Run run, String oid, String name, String superuser) {
        run.object("cluster", "pg.role", oid, "name", name, "superuser", superuser, "inherit", "true", "can_login", "true", "bypass_rls", "false", "connection_limit", "-1");
    }

    private static String relation(Size s, int schema, int i) {
        return "5." + (40_000 + schema * s.relations + i);
    }

    private static String granted(Size s, int schema, int i, int k) {
        return "" + (20_000 + (schema * 7 + i * 5 + k * 13) % s.roles);
    }

    @Test
    void measure() throws Exception {
        int count = Integer.getInteger("identivyr.rows.latency");
        List<Map<String, Object>> out = new ArrayList<>();
        for (Size s : Size.values()) {
            ProjectionLab lab = new ProjectionLab(DB).configure(s.source, s.source, "postgresql", "pg-" + s, grants(s).toArray(Grant[]::new));
            lab.now = Instant.now().minusSeconds(120);
            observe(lab.run(s.source), s);
            DB.superuser("ANALYZE"); // otherwise it depends on when the database's own maintenance ran
            Random random = new Random(20261224);
            Map<String, List<Double>> times = new TreeMap<>();
            Map<String, Integer> outcomes = new TreeMap<>();
            Loaded loaded = null;
            for (int i = -10; i < count; i++) { // the first ones compile, and are not counted
                int schema = random.nextInt(s.schemas);
                int table = random.nextInt(s.relations);
                String role = random.nextBoolean() ? granted(s, schema, table, random.nextInt(5)) : "" + (20_000 + random.nextInt(s.roles));
                String on = "schema:app.s" + schema + "/" + relation(s, schema, table);
                long loading = System.nanoTime();
                loaded = (Loaded) loader.load(List.of(s.source)); // the same for both questions
                if (i >= 0) {
                    times.computeIfAbsent("load", k -> new ArrayList<>()).add(seconds(loading));
                }
                for (boolean rows : i % 2 == 0 ? new boolean[] {true, false} : new boolean[] {false, true}) {
                    String kind = rows ? "rows" : "privilege";
                    byte[] q = question(s, role, on, rows);
                    long start = System.nanoTime();
                    JsonNode answer = ask(q);
                    double all = seconds(start);
                    start = System.nanoTime();
                    questions.read(q).evaluator().answer(loaded, null, InverseEvaluator.MAX_WORK);
                    double evaluation = seconds(start);
                    if (i >= 0) {
                        times.computeIfAbsent(kind + " http", k -> new ArrayList<>()).add(all);
                        times.computeIfAbsent(kind + " evaluation", k -> new ArrayList<>()).add(evaluation);
                        outcomes.merge(kind + " " + answer.get("outcome").asString(), 1, Integer::sum);
                    }
                }
            }
            Map<String, Object> r = new TreeMap<>(Map.of("size", s.name(), "questions", count, "outcomes", outcomes, "processors", Runtime.getRuntime().availableProcessors(),
                    "objects", loaded.sources().get(s.source).objects().size(), "relationships", loaded.sources().get(s.source).relationships().size()));
            times.forEach((k, v) -> r.put("seconds " + k, summary(v)));
            out.add(r);
            Files.writeString(Path.of("target", "row-latency.json"), JSON.writerWithDefaultPrettyPrinter().writeValueAsString(out) + "\n");
        }
    }

    private static byte[] question(Size s, String role, String on, boolean rows) {
        ObjectNode q = JSON.createObjectNode().put("format", "access-question/1").put("domain", rows ? "postgresql-rows" : "postgresql-privileges").put("source", s.source);
        q.putObject("subject").put("kind", "role").put("nativeId", role);
        q.putObject("request").put(rows ? "command" : "privilege", rows ? "READ_ROWS" : "SELECT").put("type", "pg.relation").put("nativeId", on);
        if (rows) {
            q.putObject("hypotheses").put("login", "admitted-with-password");
        }
        return q.toString().getBytes(StandardCharsets.UTF_8);
    }

    private JsonNode ask(byte[] question) throws Exception {
        HttpRequest request = HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + port + "/api/v1/admin/access/evaluations"))
                .timeout(Duration.ofMinutes(5)).header("Content-Type", "application/json").header("Authorization", "Bearer " + ISSUER.adminToken())
                .POST(HttpRequest.BodyPublishers.ofByteArray(question)).build();
        HttpResponse<String> response = http.send(request, HttpResponse.BodyHandlers.ofString());
        assertThat(response.statusCode()).as(response.body()).isEqualTo(200);
        return JSON.readTree(response.body());
    }

    /** Nearest rank: the 95th percentile is a time that was measured. */
    private static Map<String, Double> summary(List<Double> values) {
        List<Double> sorted = values.stream().sorted().toList();
        return new TreeMap<>(Map.of("p50", rounded(sorted.get((sorted.size() + 1) / 2 - 1)), "p95", rounded(sorted.get((int) Math.ceil(sorted.size() * 0.95) - 1)),
                "max", rounded(sorted.getLast())));
    }

    private static double rounded(double v) {
        return Math.round(v * 1000) / 1000.0;
    }

    private static double seconds(long start) {
        return (System.nanoTime() - start) / 1e9;
    }
}
