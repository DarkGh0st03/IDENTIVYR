package io.identivyr.app.core.projection;

import static io.identivyr.app.core.projection.ProjectionLab.grant;
import static org.assertj.core.api.Assertions.assertThat;

import io.identivyr.access.inverse.InverseEvaluator;
import io.identivyr.app.core.access.QuestionReader;
import io.identivyr.app.core.access.AccessQuestion;
import io.identivyr.app.core.access.SourceLoader;
import io.identivyr.app.core.access.SourceLoader.Loaded;
import io.identivyr.app.core.observation.ObservationIngestProperties.Grant;
import io.identivyr.app.core.persistence.PlatformTestDatabase;
import io.identivyr.app.core.security.LocalIssuer;
import java.lang.management.ManagementFactory;
import java.lang.management.MemoryPoolMXBean;
import java.lang.management.MemoryType;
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
 * M2-13, gate 4: how long one Kubernetes question takes through the access API, at Small and at Medium (GT1: p95 of 2 s). A measurement, run by
 * hand with {@code -Didentivyr.access.latency=<questions for each size>}. The source has the shape of {@code infra/kubernetes-lab/volume.py},
 * whose data reach both numbers of a profile. The database, the core and the client share one host, and nothing else asks.
 */
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
@EnabledIfSystemProperty(named = "identivyr.access.latency", matches = "\\d+")
class AccessLatencyIT {

    /** Namespaces, and in each as many accounts and bindings of ten accounts, and half as many roles of two rules. */
    enum Size {
        SMALL(4, 52), MEDIUM(20, 102);

        final int namespaces;
        final int each;
        final String source = ProjectionLab.key("latency-" + name().toLowerCase(Locale.ROOT));

        Size(int namespaces, int each) {
            this.namespaces = namespaces;
            this.each = each;
        }
    }

    private static final List<String> CLUSTER_OBJECTS = List.of("k8s.cluster-role", "k8s.cluster-role-binding", "k8s.policy-rule", "k8s.binding-subject");
    private static final List<String> OBJECTS = List.of("k8s.namespace", "k8s.service-account", "k8s.role", "k8s.role-binding", "k8s.policy-rule",
            "k8s.binding-subject");
    private static final List<String> CLUSTER_LINKS = List.of("k8s.has-rule", "k8s.has-subject", "k8s.binds-role", "k8s.subject-service-account");
    private static final List<String> LINKS = List.of("k8s.in-namespace", "k8s.has-rule", "k8s.has-subject", "k8s.binds-role", "k8s.subject-service-account");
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

    @DynamicPropertySource
    static void configure(DynamicPropertyRegistry registry) {
        DB.register(registry);
        registry.add("identivyr.security.admin-oidc.issuer-uri", ISSUER::issuer);
        registry.add("identivyr.security.admin-oidc.jwk-set-uri", ISSUER::jwkSetUri);
        registry.add("identivyr.observation-ingest.clients[0].identity", () -> ProjectionLab.PEER);
        for (Size s : Size.values()) {
            String p = "identivyr.observation-ingest.clients[0].connector-instances[" + s.ordinal() + "].";
            registry.add(p + "id", () -> s.source);
            registry.add(p + "source", () -> s.source);
            registry.add(p + "connector-type", () -> "kubernetes");
            registry.add(p + "source-identity", () -> "uid-" + s);
            registry.add(p + "modes[0]", () -> "FULL");
            registry.add(p + "capabilities[0]", () -> "FULL_DISCOVERY");
            List<Grant> grants = grants(s);
            for (int g = 0; g < grants.size(); g++) {
                Grant grant = grants.get(g);
                list(registry, p + "grants[" + g + "].partitions", grant.partitions());
                list(registry, p + "grants[" + g + "].object-types", grant.objectTypes());
                list(registry, p + "grants[" + g + "].relationship-types", grant.relationshipTypes());
            }
        }
    }

    private static void list(DynamicPropertyRegistry registry, String property, List<String> values) {
        for (int i = 0; i < values.size(); i++) {
            String value = values.get(i);
            registry.add(property + "[" + i + "]", () -> value);
        }
    }

    private static List<Grant> grants(Size s) {
        List<Grant> out = new ArrayList<>(List.of(grant("cluster", CLUSTER_OBJECTS, CLUSTER_LINKS)));
        for (int n = 0; n < s.namespaces; n++) {
            out.add(grant("namespace:vol-" + n, OBJECTS, LINKS));
        }
        return out;
    }

    @AfterAll
    static void stopIssuer() {
        ISSUER.close();
    }

    /** Observes the whole source once more; {@code verb} is what the second rule of a role gives, so two runs differ. */
    private static void observe(ProjectionLab lab, Size s, String verb) {
        ProjectionLab.Run run = lab.run(s.source);
        for (int n = 0; n < s.namespaces; n++) {
            String name = "vol-" + n;
            String p = "namespace:" + name;
            run.object(p, "k8s.namespace", name, "phase", "Active");
            for (int i = 0; i < s.each; i++) {
                String account = name + "/sa-" + i;
                run.object(p, "k8s.service-account", account, "namespace", name, "name", "sa-" + i);
                run.relationship(p, "k8s.in-namespace", "k8s.service-account", account, "k8s.namespace", name);
            }
            for (int i = 0; i < s.each / 2; i++) {
                String role = name + "/role-" + i;
                run.object(p, "k8s.role", role, "namespace", name, "name", "role-" + i, "rule_count", "2");
                run.relationship(p, "k8s.in-namespace", "k8s.role", role, "k8s.namespace", name);
                run.object(p, "k8s.policy-rule", role + ":1", "verbs", "[\"get\",\"list\"]", "api_groups", "[\"\"]", "resources", "[\"pods\"]");
                run.object(p, "k8s.policy-rule", role + ":2", "verbs", "[\"" + verb + "\"]", "api_groups", "[\"apps\"]", "resources", "[\"deployments\"]",
                        "resource_names", "[\"app-" + i + "\"]");
                run.relationship(p, "k8s.has-rule", "k8s.role", role, "k8s.policy-rule", role + ":1");
                run.relationship(p, "k8s.has-rule", "k8s.role", role, "k8s.policy-rule", role + ":2");
            }
            for (int i = 0; i < s.each; i++) {
                String binding = name + "/binding-" + i;
                String role = "role-" + i % (s.each / 2);
                run.object(p, "k8s.role-binding", binding, "namespace", name, "name", "binding-" + i, "role_ref_kind", "Role", "role_ref_name", role,
                        "role_ref_api_group", "rbac.authorization.k8s.io", "subject_count", "10");
                run.relationship(p, "k8s.in-namespace", "k8s.role-binding", binding, "k8s.namespace", name);
                run.relationship(p, "k8s.binds-role", "k8s.role-binding", binding, "k8s.role", name + "/" + role);
                for (int j = 0; j < 10; j++) {
                    int account = (i * 7 + j) % s.each;
                    String subject = binding + ":" + j;
                    run.object(p, "k8s.binding-subject", subject, "kind", "ServiceAccount", "name", "sa-" + account, "namespace", name);
                    run.relationship(p, "k8s.has-subject", "k8s.role-binding", binding, "k8s.binding-subject", subject);
                    run.relationship(p, "k8s.subject-service-account", "k8s.binding-subject", subject, "k8s.service-account", name + "/sa-" + account);
                }
            }
        }
        assertThat(run.publish()).isEqualTo("PUBLISHED");
    }

    /** An account about pods or a named deployment, half of the times in its own namespace. */
    private static byte[] question(Size s, Random random) {
        int home = random.nextInt(s.namespaces);
        int asked = random.nextBoolean() ? home : random.nextInt(s.namespaces);
        ObjectNode q = JSON.createObjectNode().put("format", "access-question/1").put("domain", "kubernetes-rbac").put("source", s.source);
        q.putObject("subject").put("kind", "user").put("name", "system:serviceaccount:vol-" + home + ":sa-" + random.nextInt(s.each));
        ObjectNode request = q.putObject("request");
        if (random.nextBoolean()) {
            request.put("verb", "get").put("apiGroup", "").put("resource", "pods");
        } else {
            request.put("verb", "get").put("apiGroup", "apps").put("resource", "deployments").put("name", "app-" + random.nextInt(s.each / 2));
        }
        request.put("namespace", "vol-" + asked);
        return q.toString().getBytes(StandardCharsets.UTF_8);
    }

    @Test
    void measure() throws Exception {
        int count = Integer.getInteger("identivyr.access.latency");
        List<Map<String, Object>> out = new ArrayList<>();
        for (Size s : Size.values()) {
            ProjectionLab lab = new ProjectionLab(DB).configure(s.source, s.source, "kubernetes", "uid-" + s, grants(s).toArray(Grant[]::new));
            lab.now = Instant.now().minusSeconds(600);
            observe(lab, s, "get");
            lab.advance(Duration.ofMinutes(5));
            observe(lab, s, "watch");
            if (Boolean.getBoolean("identivyr.access.latency.analyze")) {
                DB.superuser("ANALYZE"); // otherwise the database has what its own maintenance gathered so far, as after any discovery
            }
            out.add(measure(s, count));
            Files.writeString(Path.of("target", "access-latency.json"), JSON.writerWithDefaultPrettyPrinter().writeValueAsString(out) + "\n");
        }
    }

    private Map<String, Object> measure(Size s, int count) throws Exception {
        Random random = new Random(20261223);
        for (int i = 0; i < 3; i++) {
            ask(question(s, random)); // not counted: the first ones compile
        }
        List<Double> http = new ArrayList<>();
        List<Double> load = new ArrayList<>();
        List<Double> evaluation = new ArrayList<>();
        Map<String, Integer> outcomes = new TreeMap<>();
        List<Double> peaks = new ArrayList<>();
        long[] sizes = new long[2];
        for (int i = 0; i < count; i++) {
            byte[] q = question(s, random);
            heapPools().forEach(MemoryPoolMXBean::resetPeakUsage);
            long start = System.nanoTime();
            JsonNode answer = ask(q);
            http.add(seconds(start));
            peaks.add(heapPools().stream().mapToLong(p -> p.getPeakUsage().getUsed()).sum() / 1048576.0);
            outcomes.merge(answer.get("outcome").asString(), 1, Integer::sum);

            // The same question again without HTTP, in its two parts.
            start = System.nanoTime();
            Loaded loaded = (Loaded) loader.load(List.of(s.source));
            load.add(seconds(start));
            start = System.nanoTime();
            var result = ((AccessQuestion.Answer) questions.read(q).evaluator().answer(loaded, null, InverseEvaluator.MAX_WORK)).result(); // no identities: the subject is an account
            evaluation.add(seconds(start));
            assertThat(result.semanticDigest()).isEqualTo(answer.get("digests").get("semantic").asString());
            sizes[0] = loaded.sources().get(s.source).objects().size();
            sizes[1] = loaded.sources().get(s.source).relationships().size();
        }
        long before = usedAfterCollection();
        Loaded held = (Loaded) loader.load(List.of(s.source));
        double heldMiB = (usedAfterCollection() - before) / 1048576.0;
        assertThat(held.sources()).hasSize(1);
        Map<String, Object> r = new TreeMap<>();
        r.put("size", s.name());
        r.put("analyzed", Boolean.getBoolean("identivyr.access.latency.analyze"));
        r.put("objects", sizes[0]);
        r.put("relationships", sizes[1]);
        r.put("questions", count);
        r.put("outcomes", outcomes);
        r.put("httpSeconds", summary(http));
        r.put("loadSeconds", summary(load));
        r.put("evaluationSeconds", summary(evaluation));
        r.put("heapPeakMiB", summary(peaks));
        r.put("heapHeldByLoadMiB", Math.round(heldMiB));
        r.put("maxHeapMiB", Runtime.getRuntime().maxMemory() >> 20);
        r.put("processors", Runtime.getRuntime().availableProcessors());
        return r;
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
        Map<String, Double> out = new TreeMap<>();
        out.put("p50", rounded(sorted.get((sorted.size() + 1) / 2 - 1)));
        out.put("p95", rounded(sorted.get((int) Math.ceil(sorted.size() * 0.95) - 1)));
        out.put("max", rounded(sorted.getLast()));
        return out;
    }

    private static double rounded(double v) {
        return Math.round(v * 1000) / 1000.0;
    }

    private static double seconds(long start) {
        return (System.nanoTime() - start) / 1e9;
    }

    private static List<MemoryPoolMXBean> heapPools() {
        return ManagementFactory.getMemoryPoolMXBeans().stream().filter(p -> p.getType() == MemoryType.HEAP).toList();
    }

    private static long usedAfterCollection() {
        for (int i = 0; i < 3; i++) {
            System.gc();
        }
        return Runtime.getRuntime().totalMemory() - Runtime.getRuntime().freeMemory();
    }
}
