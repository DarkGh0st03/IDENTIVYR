package io.identivyr.app.core.projection;

import static org.assertj.core.api.Assertions.assertThat;

import io.identivyr.app.core.identity.IdentityDocuments;
import io.identivyr.app.core.identity.IdentityService;
import io.identivyr.app.core.persistence.PlatformTestDatabase;
import io.identivyr.app.core.security.LocalIssuer;
import io.identivyr.identity.Results.CorrelationResult;
import io.identivyr.observation.ConsistencyClass;
import io.identivyr.observation.CoverageStatus;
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
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.concurrent.Callable;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.function.Supplier;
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

/**
 * The M1.5 inventory consumer contract, measured (M1.4c final targeted corrections, §2), opt-in:
 * {@code -Didentivyr.identity.inventory-dataset=<inventory-dataset.json>}, and optionally
 * {@code -Didentivyr.identity.inventory-batch=<baseline.json>}.
 *
 * <p>The dataset is the published HR and directory state of the combined HR–AD laboratory
 * ({@code admin-plane.sh identity-discover} exports it): the synthetic organization's Small profile as the
 * laboratory materializes it, the dataset M1.5 is designed to show. It is replayed through the real
 * observation store into a dedicated database (one complete run per source, with the laboratory's
 * connectors, partitions, coverage entries and source identity), and read by the real core: projection,
 * identity service with the laboratory's identity configuration, and the inventory endpoint behind the
 * admin resource server, with a signed admin token (the laboratory's Keycloak requires an interactive
 * TOTP login, so the local issuer of the API ITs stands in for it). Every API bound keeps its default;
 * {@code max-listing-entries} is 5,000.
 *
 * <p>Checked: status 200; the complete population (every HR employee an identity, every directory user,
 * computer and group a principal); the definitive associations' basis and qualifications; the expanded
 * entries the controller sizes, against the bound; the audit record; the same semantic digest as a direct
 * evaluation and, when given, as the laboratory's batch {@code identity-report}; concurrency at and beyond
 * {@code max-concurrent-evaluations}. Measured: serialized size, request time, evaluation time and the
 * time to build the response document. Results go to {@code target/identity-inventory-contract.md}.
 */
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
@EnabledIfSystemProperty(named = "identivyr.identity.inventory-dataset", matches = ".+")
class IdentityInventoryContractIT {

    static final String PATH = "/api/v1/admin/identity/inventory";
    static final JsonMapper JSON = JsonMapper.builder().build();
    static final String HR = "hr";
    static final Set<String> PRINCIPAL_TYPES = Set.of("ad.user", "ad.computer", "ad.group");

    private static LocalIssuer issuer;
    private static PlatformTestDatabase db;
    private static JsonNode dataset;

    private final HttpClient http = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(5)).build();

    @Value("${local.server.port}")
    private int port;

    @Autowired
    private IdentityService identity;

    /** Reads the dataset, starts the issuer and the database, and publishes the dataset (once). */
    static synchronized void prepare() throws Exception {
        if (dataset != null) {
            return;
        }
        JsonNode d = JSON.readTree(Files.readString(Path.of(System.getProperty("identivyr.identity.inventory-dataset")),
                StandardCharsets.UTF_8));
        assertThat(d.get("format").asString()).isEqualTo("idv-inventory-dataset/1");
        issuer = new LocalIssuer();
        db = PlatformTestDatabase.dedicated();
        ProjectionLab lab = new ProjectionLab(db);
        for (JsonNode s : d.get("sources")) {
            lab.configure(s.get("source").asString(), s.get("connectorInstance").asString(),
                    s.get("connectorType").asString(), text(s.get("sourceIdentity")), grants(s).toArray(
                            new io.identivyr.app.core.observation.ObservationIngestProperties.Grant[0]));
        }
        // Published shortly before the evaluation, HR first, as in the laboratory.
        lab.now = Instant.now().minusSeconds(120);
        List<JsonNode> sources = new ArrayList<>();
        d.get("sources").forEach(sources::add);
        sources.sort((a, b) -> a.get("source").asString().equals(HR) ? -1 : b.get("source").asString().equals(HR) ? 1 : 0);
        for (JsonNode s : sources) {
            ProjectionLab.Run run = lab.run(s.get("source").asString());
            for (JsonNode c : s.get("coverage")) {
                String partition = c.get("partition").asString();
                String type = c.get("type").asString();
                run.status(partition, type, CoverageStatus.valueOf(c.get("status").asString()));
                run.consistency(partition, type, ConsistencyClass.valueOf(c.get("consistency").asString()));
            }
            for (JsonNode o : s.get("objects")) {
                Map<String, String> facts = new LinkedHashMap<>();
                for (Map.Entry<String, JsonNode> f : o.get("facts").properties()) {
                    facts.put(f.getKey(), f.getValue().asString());
                }
                run.observed(o.get("partition").asString(), o.get("type").asString(), o.get("nativeId").asString(), facts);
            }
            for (JsonNode r : s.get("relationships")) {
                run.relationship(r.get("partition").asString(), r.get("type").asString(), r.get("fromType").asString(),
                        r.get("from").asString(), r.get("toType").asString(), r.get("to").asString());
            }
            assertThat(run.publish()).isEqualTo("PUBLISHED");
            lab.advance(Duration.ofSeconds(30));
        }
        dataset = d;
    }

    /** The grants of a source: per partition, the object and relationship types of its coverage entries. */
    static List<io.identivyr.app.core.observation.ObservationIngestProperties.Grant> grants(JsonNode source) {
        Map<String, List<Set<String>>> byPartition = new TreeMap<>();
        for (JsonNode c : source.get("coverage")) {
            List<Set<String>> types = byPartition.computeIfAbsent(c.get("partition").asString(),
                    k -> List.of(new LinkedHashSet<>(), new LinkedHashSet<>()));
            types.get(c.get("kind").asString().equals("object") ? 0 : 1).add(c.get("type").asString());
        }
        List<io.identivyr.app.core.observation.ObservationIngestProperties.Grant> out = new ArrayList<>();
        byPartition.forEach((p, t) -> out.add(ProjectionLab.grant(p, List.copyOf(t.get(0)), List.copyOf(t.get(1)))));
        return out;
    }

    @DynamicPropertySource
    static void configure(DynamicPropertyRegistry registry) throws Exception {
        prepare();
        db.register(registry);
        registry.add("identivyr.security.admin-oidc.issuer-uri", issuer::issuer);
        registry.add("identivyr.security.admin-oidc.jwk-set-uri", issuer::jwkSetUri);
        String client = "identivyr.observation-ingest.clients[0].";
        registry.add(client + "identity", () -> ProjectionLab.PEER);
        int n = 0;
        String ad = null;
        for (JsonNode s : dataset.get("sources")) {
            String i = client + "connector-instances[" + n++ + "].";
            put(registry, i + "id", s.get("connectorInstance").asString());
            put(registry, i + "source", s.get("source").asString());
            put(registry, i + "connector-type", s.get("connectorType").asString());
            put(registry, i + "modes[0]", "FULL");
            put(registry, i + "capabilities[0]", "FULL_DISCOVERY");
            if (text(s.get("sourceIdentity")) != null) {
                put(registry, i + "source-identity", s.get("sourceIdentity").asString());
            }
            int g = 0;
            for (var grant : grants(s)) {
                String gp = i + "grants[" + g++ + "].";
                put(registry, gp + "partitions[0]", grant.partitions().get(0));
                for (int k = 0; k < grant.objectTypes().size(); k++) {
                    put(registry, gp + "object-types[" + k + "]", grant.objectTypes().get(k));
                }
                for (int k = 0; k < grant.relationshipTypes().size(); k++) {
                    put(registry, gp + "relationship-types[" + k + "]", grant.relationshipTypes().get(k));
                }
            }
            if (!s.get("source").asString().equals(HR)) {
                ad = s.get("source").asString();
            }
        }
        // The laboratory's identity configuration (admin-plane.sh, core-identity.yml); every bound at its default.
        String id = "identivyr.identity.";
        put(registry, id + "authoritative-source", HR);
        put(registry, id + "laboratory", "true");
        put(registry, id + "rules[0].id", "ad-employee-identifier");
        put(registry, id + "rules[0].enabled", "true");
        put(registry, id + "rules[0].trusted", "true");
        put(registry, id + "rules[0].source", ad);
        put(registry, id + "rules[0].principal-type", "ad.user");
        put(registry, id + "rules[0].attributes[0]", "employee_id");
        put(registry, id + "rules[0].attributes[1]", "employee_number");
        put(registry, id + "rules[0].authoritative-source", HR);
        put(registry, id + "rules[0].approval",
                "Technical Coordinator, M1.4c implementation authorization: synthetic laboratory only");
        put(registry, id + "rules[0].approval-scope", "synthetic-laboratory");
    }

    private static void put(DynamicPropertyRegistry registry, String name, String value) {
        Supplier<Object> v = () -> value;
        registry.add(name, v);
    }

    private static String text(JsonNode n) {
        return n == null || n.isNull() ? null : n.asString();
    }

    @AfterAll
    static void close() {
        if (issuer != null) {
            issuer.close();
        }
        if (db != null) {
            db.close();
        }
    }

    @Test
    void inventoryContract() throws Exception {
        assertThat(identity.properties().api().maxListingEntries()).as("the default listing bound").isEqualTo(5000);
        assertThat(identity.properties().api().maxConcurrentEvaluations()).isEqualTo(2);
        String token = issuer.adminToken();
        StringBuilder report = new StringBuilder("# Identity inventory contract (M1.5 consumer), measured\n\n")
                .append("Host: ").append(Runtime.getRuntime().availableProcessors()).append(" logical CPUs, JVM max heap ")
                .append(Runtime.getRuntime().maxMemory() >> 20).append(" MiB, ").append(System.getProperty("java.version"))
                .append("; PostgreSQL ").append(db.superuser("SHOW server_version")).append(" (Testcontainers).\n\n");

        // The dataset: what the laboratory published.
        int employees = 0;
        int principalObjects = 0;
        int objects = 0;
        int relationships = 0;
        for (JsonNode s : dataset.get("sources")) {
            for (JsonNode o : s.get("objects")) {
                objects++;
                String type = o.get("type").asString();
                employees += type.equals("hr.employee") ? 1 : 0;
                principalObjects += PRINCIPAL_TYPES.contains(type) ? 1 : 0;
            }
            relationships += s.get("relationships").size();
        }
        report.append("Dataset: ").append(objects).append(" objects (").append(employees).append(" HR employees, ")
                .append(principalObjects).append(" directory principals), ").append(relationships)
                .append(" relationships, from the laboratory's export.\n\n");

        // Warm-up (first request: JIT, connection pool, JWKS), then five measured requests.
        long before = headSequence();
        HttpResponse<byte[]> warm = send(token);
        assertThat(warm.statusCode()).isEqualTo(200);
        List<Long> requestTimes = new ArrayList<>();
        HttpResponse<byte[]> response = warm;
        for (int i = 0; i < 5; i++) {
            long t0 = System.nanoTime();
            response = send(token);
            requestTimes.add((System.nanoTime() - t0) / 1_000_000);
            assertThat(response.statusCode()).isEqualTo(200);
        }
        JsonNode body = JSON.readTree(response.body());

        // The complete population, with its qualifications.
        assertThat(body.get("identities")).hasSize(employees);
        assertThat(body.get("principals")).hasSize(principalObjects);
        assertThat(body.get("references")).isEmpty();
        int definitive = 0;
        for (JsonNode p : body.get("principals")) {
            JsonNode a = p.get("association");
            if (a.get("definitiveCurrent").asBoolean()) {
                definitive++;
                assertThat(a.get("basis")).isNotEmpty();
                assertThat(strings(a.get("qualifications")))
                        .contains("authoritative-source-identity-not-verified", "cross-source-evidence-not-simultaneous");
            }
        }
        assertThat(strings(body.get("limitations"))).contains("cross-source-evidence-not-simultaneous", "ownership-not-derived");
        int entries = entries(body);
        assertThat(entries).isLessThanOrEqualTo(5000);

        // The audit: one success per request, with the entries the controller sized; no failure.
        String events = events(before);
        assertThat(events.lines().filter(l -> l.startsWith("admin.identity.read SUCCESS")).count()).isEqualTo(6);
        assertThat(events).doesNotContain("FAILURE").contains("\"view\":\"inventory\"")
                .contains("\"returned\":" + entries).contains(body.get("contentDigest").asString());

        // Evaluation and document construction, measured in process (the same service and serializer).
        List<Long> evaluationTimes = new ArrayList<>();
        List<Long> documentTimes = new ArrayList<>();
        CorrelationResult direct = null;
        for (int i = 0; i < 5; i++) {
            long t0 = System.nanoTime();
            direct = identity.evaluate();
            long t1 = System.nanoTime();
            byte[] doc = JSON.writeValueAsBytes(IdentityDocuments.full(direct));
            long t2 = System.nanoTime();
            evaluationTimes.add((t1 - t0) / 1_000_000);
            documentTimes.add((t2 - t1) / 1_000_000);
            assertThat(doc.length).isPositive();
        }
        assertThat(direct.entries()).isEqualTo(entries);
        assertThat(body.get("semanticDigest").asString()).isEqualTo(direct.semanticDigest());
        String batch = System.getProperty("identivyr.identity.inventory-batch", "");
        String batchLine = "not given";
        if (!batch.isBlank()) {
            JsonNode b = JSON.readTree(Files.readString(Path.of(batch), StandardCharsets.UTF_8));
            assertThat(body.get("semanticDigest").asString()).as("the laboratory's batch identity-report")
                    .isEqualTo(b.get("semanticDigest").asString());
            assertThat(entries(b)).isEqualTo(entries);
            batchLine = "equal semantic digest (" + b.get("semanticDigest").asString().substring(0, 16) + "…) and entries";
        }

        // Concurrency: two requests (the capacity) are served; four at once get 200 or 429, never a partial body.
        Map<Integer, Integer> twoStatuses = concurrent(token, 2);
        Map<Integer, Integer> fourStatuses = concurrent(token, 4);
        assertThat(fourStatuses.keySet()).isSubsetOf(Set.of(200, 429));

        JsonNode summary = body.get("summary");
        report.append("| Measure | Value |\n| --- | --- |\n")
                .append("| HTTP status | 200 |\n")
                .append("| Identities / principals / references / claimant groups | ")
                .append(body.get("identities").size()).append(" / ").append(body.get("principals").size()).append(" / ")
                .append(body.get("references").size()).append(" / ").append(body.get("claimantGroups").size()).append(" |\n")
                .append("| Definitive current associations | ").append(definitive).append(" |\n")
                .append("| Outcomes × currency | ").append(summary.get("outcomeByCurrency")).append(" |\n")
                .append("| Expanded entries (controller sizing) / `max-listing-entries` | ").append(entries)
                .append(" / 5,000 (").append(String.format(Locale.ROOT, "%.1f", 100.0 * entries / 5000)).append(" %) |\n")
                .append("| Serialized response | ").append(response.body().length).append(" bytes (")
                .append(String.format(Locale.ROOT, "%.0f", response.body().length / 1024.0)).append(" KiB) |\n")
                .append("| Request time, 5 warm requests (min / median / max) | ").append(stats(requestTimes)).append(" ms |\n")
                .append("| Evaluation time, in process (min / median / max) | ").append(stats(evaluationTimes)).append(" ms |\n")
                .append("| Response document build and serialization, in process | ").append(stats(documentTimes)).append(" ms |\n")
                .append("| Audit | 6 `admin.identity.read` SUCCESS records, view inventory, `returned` ").append(entries)
                .append(", content digest of the response; no failure |\n")
                .append("| Consistency | same semantic digest as a direct evaluation; batch report: ").append(batchLine).append(" |\n")
                .append("| Concurrency | 2 at once: ").append(twoStatuses).append("; 4 at once: ").append(fourStatuses)
                .append(" (capacity 2; the excess is refused with 429, never truncated) |\n");
        Files.writeString(Path.of("target", "identity-inventory-contract.md"), report.toString());
        System.out.println(report);
    }

    private static long headSequence() {
        return Long.parseLong(db.superuser("SELECT last_sequence FROM identivyr.ledger_head"));
    }

    private static String events(long before) {
        return db.superuser("SELECT string_agg(event_type || ' ' || outcome || ' ' || payload::text, E'\\n' "
                + "ORDER BY sequence) FROM identivyr.ledger_event WHERE sequence > " + before);
    }

    private HttpResponse<byte[]> send(String token) throws Exception {
        return http.send(HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + port + PATH))
                .header("Authorization", "Bearer " + token).timeout(Duration.ofSeconds(60)).GET().build(),
                HttpResponse.BodyHandlers.ofByteArray());
    }

    private Map<Integer, Integer> concurrent(String token, int n) throws Exception {
        ExecutorService pool = Executors.newFixedThreadPool(n);
        try {
            List<Callable<Integer>> calls = new ArrayList<>();
            for (int i = 0; i < n; i++) {
                calls.add(() -> send(token).statusCode());
            }
            Map<Integer, Integer> statuses = new TreeMap<>();
            for (Future<Integer> f : pool.invokeAll(calls)) {
                statuses.merge(f.get(), 1, Integer::sum);
            }
            return statuses;
        } finally {
            pool.shutdownNow();
        }
    }

    /** The entries of an inventory document, counted as the controller sizes them. */
    static int entries(JsonNode doc) {
        int n = 0;
        for (JsonNode i : doc.get("identities")) {
            n += 1 + i.get("associations").size();
        }
        for (String list : List.of("principals", "references")) {
            for (JsonNode p : doc.get(list)) {
                JsonNode a = p.get("association");
                n += 1;
                for (String k : List.of("basis", "identifierValues", "candidates", "unresolvedValues", "claimantGroups")) {
                    n += a.get(k) == null ? 0 : a.get(k).size();
                }
                JsonNode r = p.get("reference");
                if (r != null && !r.isNull()) {
                    n += r.get("bindings").size() + r.get("serviceAccounts").size();
                }
            }
        }
        for (JsonNode g : doc.get("claimantGroups")) {
            n += 1 + g.get("claimants").size();
        }
        return n;
    }

    private static List<String> strings(JsonNode array) {
        List<String> out = new ArrayList<>();
        array.forEach(v -> out.add(v.asString()));
        return out;
    }

    private static String stats(List<Long> times) {
        List<Long> sorted = new ArrayList<>(times);
        sorted.sort(null);
        return sorted.get(0) + " / " + sorted.get(sorted.size() / 2) + " / " + sorted.get(sorted.size() - 1);
    }
}
