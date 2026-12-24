package io.identivyr.app.core.projection;

import static io.identivyr.app.core.projection.ProjectionLab.grant;
import static org.assertj.core.api.Assertions.assertThat;

import com.sun.management.GarbageCollectionNotificationInfo;
import io.identivyr.app.core.observation.ObservationIngestListener;
import io.identivyr.app.core.observation.ObservationIngestProperties.Grant;
import io.identivyr.app.core.persistence.PlatformTestDatabase;
import io.identivyr.app.core.security.LocalIssuer;
import io.identivyr.observation.CanonicalJson;
import io.identivyr.observation.ConsistencyClass;
import io.identivyr.observation.Coverage;
import io.identivyr.observation.ObjectObservation;
import io.identivyr.observation.ObservationBatch;
import io.identivyr.observation.ObservationWireFormat;
import io.identivyr.observation.RelationshipObservation;
import io.identivyr.observation.RunCompletion;
import io.identivyr.observation.RunOutcome;
import io.identivyr.testsupport.TestServicePki;
import io.identivyr.testsupport.TestServicePki.Store;
import io.identivyr.testsupport.TestServicePki.Usage;
import java.io.IOException;
import java.io.InputStream;
import java.io.UncheckedIOException;
import java.lang.management.GarbageCollectorMXBean;
import java.lang.management.ManagementFactory;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyStore;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Queue;
import java.util.Random;
import java.util.Set;
import java.util.TreeMap;
import java.util.concurrent.ConcurrentLinkedQueue;
import java.util.concurrent.ConcurrentSkipListMap;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;
import java.util.function.Function;
import java.util.stream.Collectors;
import java.util.stream.IntStream;
import java.util.stream.Stream;
import javax.management.NotificationEmitter;
import javax.management.openmbean.CompositeData;
import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;
import javax.net.ssl.TrustManagerFactory;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;
import tools.jackson.databind.node.ObjectNode;

/**
 * v1.0, sustained load at Medium (docs/architecture.md, Load that was measured): several Medium sources deliver together to the real core over
 * mutual TLS while people ask about access over HTTP. A measurement, started by {@code experiments.py}: no build compiles or runs it. The
 * core, PostgreSQL and the clients share one host.
 *
 * <p>Times are only recorded. It fails if a run is lost, if the stored data are not what was delivered, or if an answer is neither the one
 * from before a publication nor the one from after it.
 *
 * <p>Parameters: {@code identivyr.load.sources} (1 to 8), {@code .workers} (publishers), {@code .short} (without the cases in which one or two
 * sources collect), {@code .seconds} (length of the cases with 4 clients, with 8 clients, and with people; 0 leaves the case out).
 */
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
class SustainedLoadIT {

    /** Namespaces, and in each as many accounts and bindings of ten accounts, and half as many roles of two rules: AccessLatencyIT's Medium. */
    record Source(int number, String source, int namespaces, int each) {
    }

    private static final List<Source> SOURCES = IntStream.range(0, 8)
            .mapToObj(i -> new Source(i, ProjectionLab.key("load-" + i), 20, 102)).toList();
    private static final List<String> CLUSTER_OBJECTS = List.of("k8s.cluster-role", "k8s.cluster-role-binding", "k8s.policy-rule", "k8s.binding-subject");
    private static final List<String> OBJECTS = List.of("k8s.namespace", "k8s.service-account", "k8s.role", "k8s.role-binding", "k8s.policy-rule",
            "k8s.binding-subject");
    private static final List<String> CLUSTER_LINKS = List.of("k8s.has-rule", "k8s.has-subject", "k8s.binds-role", "k8s.subject-service-account");
    private static final List<String> LINKS = List.of("k8s.in-namespace", "k8s.has-rule", "k8s.has-subject", "k8s.binds-role", "k8s.subject-service-account");
    private static final LocalIssuer ISSUER = new LocalIssuer();
    private static final PlatformTestDatabase DB = PlatformTestDatabase.dedicated();
    private static final Path DIRECTORY;
    private static final TestServicePki PKI;
    private static final Store SERVER;
    private static final Store CLIENT;
    private static final JsonMapper JSON = JsonMapper.builder().build();

    static {
        try {
            DIRECTORY = Files.createTempDirectory("load");
            PKI = TestServicePki.create(DIRECTORY);
            SERVER = PKI.issue("spiffe://identivyr.lab/core", Usage.SERVER);
            CLIENT = PKI.issue(ProjectionLab.PEER, Usage.CLIENT);
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }

    private final HttpClient http = HttpClient.newHttpClient();
    private HttpClient tls;

    @Value("${local.server.port}")
    private int port;
    @Autowired
    private ObservationIngestListener listener;

    // What the current case has shown so far.
    private final Map<String, Queue<Double>> times = new ConcurrentSkipListMap<>();
    private final Map<String, AtomicInteger> counts = new ConcurrentSkipListMap<>();
    private final AtomicLong heapAfterCollection = new AtomicLong();
    private final AtomicLong longestPause = new AtomicLong();
    private String name;
    private long began;
    private volatile boolean done;

    private final List<Map<String, Object>> report = new ArrayList<>();
    private final Queue<String> wrong = new ConcurrentLinkedQueue<>();

    @DynamicPropertySource
    static void configure(DynamicPropertyRegistry registry) {
        DB.register(registry);
        registry.add("identivyr.security.admin-oidc.issuer-uri", ISSUER::issuer);
        registry.add("identivyr.security.admin-oidc.jwk-set-uri", ISSUER::jwkSetUri);
        String ingest = "identivyr.observation-ingest.";
        registry.add(ingest + "enabled", () -> "true");
        registry.add(ingest + "port", () -> "0");
        registry.add(ingest + "keystore", () -> SERVER.path().toString());
        registry.add(ingest + "keystore-password", SERVER::passwordText);
        registry.add(ingest + "truststore", () -> PKI.truststore().path().toString());
        registry.add(ingest + "truststore-password", () -> PKI.truststore().passwordText());
        registry.add("identivyr.observation-publication.workers", () -> System.getProperty("identivyr.load.workers", "1"));
        registry.add(ingest + "clients[0].identity", () -> ProjectionLab.PEER);
        for (Source s : SOURCES) {
            String p = ingest + "clients[0].connector-instances[" + s.number + "].";
            registry.add(p + "id", () -> s.source);
            registry.add(p + "source", () -> s.source);
            registry.add(p + "connector-type", () -> "kubernetes");
            registry.add(p + "source-identity", () -> "uid-" + s.number);
            registry.add(p + "modes[0]", () -> "FULL");
            registry.add(p + "capabilities[0]", () -> "FULL_DISCOVERY");
            registry.add(p + "capabilities[1]", () -> "POINT_IN_TIME_READ");
            registry.add(p + "consistency[0]", () -> "POINT_IN_TIME");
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

    private static List<Grant> grants(Source s) {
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

    // The runs, prepared as files, so that a client only sends.

    record Prepared(Source source, String id, Path directory, int batches, long objects, long relationships) {
    }

    /** Observes the whole source once more; {@code verb} is what the second rule of a role gives, so two runs differ. */
    private static Prepared observe(ProjectionLab lab, Source s, String verb) {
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
        return prepare(run, s);
    }

    /** An account about pods or a named deployment, half of the times in its own namespace. */
    private static byte[] question(Source s, Random random) {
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

    private static Prepared prepare(ProjectionLab.Run run, Source s) {
        try {
            Path d = Files.createDirectory(DIRECTORY.resolve(run.id.toString()));
            Files.writeString(d.resolve("start"), CanonicalJson.write(ObservationWireFormat.encode(run.start())));
            for (String type : List.of("k8s.in-namespace", "k8s.binds-role", "k8s.subject-service-account")) {
                run.boundary.keySet().forEach(partition -> run.consistency(partition, type, ConsistencyClass.FUZZY));
            }
            List<Object> items = new ArrayList<>(run.objects);
            items.addAll(run.relationships);
            int batches = 0;
            for (int i = 0; i < items.size(); i += 500) {
                List<ObjectObservation> objects = new ArrayList<>();
                List<RelationshipObservation> relationships = new ArrayList<>();
                for (Object item : items.subList(i, Math.min(items.size(), i + 500))) {
                    if (item instanceof ObjectObservation o) {
                        objects.add(o);
                    } else {
                        relationships.add((RelationshipObservation) item);
                    }
                }
                Files.writeString(d.resolve("batch-" + batches),
                        CanonicalJson.write(ObservationWireFormat.encode(new ObservationBatch(run.id, batches, objects, relationships))));
                batches++;
            }
            List<Coverage> coverage = run.coverage(false);
            Files.writeString(d.resolve("completion"), CanonicalJson.write(ObservationWireFormat.encode(new RunCompletion(run.id,
                    RunOutcome.of(coverage), RunCompletion.consistencyOf(coverage), batches, run.objects.size(), run.relationships.size(), coverage,
                    List.of(), Optional.empty(), Optional.empty(), Optional.of("uid-" + s.number), Instant.now()))));
            return new Prepared(s, run.id.toString(), d, batches, run.objects.size(), run.relationships.size());
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }

    private static List<Prepared> observeAll(ProjectionLab lab, String verb, List<Source> sources) {
        lab.now = Instant.now();
        return sources.stream().map(s -> observe(lab, s, verb)).toList();
    }

    // The clients.

    private static HttpClient tls() throws Exception {
        TrustManagerFactory trusted = TrustManagerFactory.getInstance("PKIX");
        trusted.init(store(PKI.truststore()));
        KeyManagerFactory own = KeyManagerFactory.getInstance("PKIX");
        own.init(store(CLIENT), CLIENT.password());
        SSLContext context = SSLContext.getInstance("TLSv1.3");
        context.init(own.getKeyManagers(), trusted.getTrustManagers(), null);
        return HttpClient.newBuilder().sslContext(context).version(HttpClient.Version.HTTP_1_1).connectTimeout(Duration.ofSeconds(5)).build();
    }

    private static KeyStore store(Store s) throws Exception {
        KeyStore out = KeyStore.getInstance("PKCS12");
        try (InputStream in = Files.newInputStream(s.path())) {
            out.load(in, s.password());
        }
        return out;
    }

    /** As CoreDelivery: 30 s for each request, three attempts for what may be transient. */
    private int put(String path, Path body, String kind) throws Exception {
        for (int attempt = 1;; attempt++) {
            long start = System.nanoTime();
            int status;
            String text;
            try {
                HttpResponse<String> r = tls.send(HttpRequest.newBuilder(
                        URI.create("https://127.0.0.1:" + listener.localPort() + "/service/v1/observation-runs/" + path)).timeout(Duration.ofSeconds(30))
                        .header("Content-Type", "application/json").PUT(HttpRequest.BodyPublishers.ofFile(body)).build(),
                        HttpResponse.BodyHandlers.ofString());
                status = r.statusCode();
                text = r.body();
            } catch (IOException e) {
                status = -1;
                text = e.getClass().getSimpleName();
            }
            time(kind, seconds(start));
            if (status / 100 == 2) {
                return status;
            }
            count(kind + " answered " + status + " " + text);
            if (attempt == 3 || status > 0 && status < 500) {
                throw new IllegalStateException(kind + " " + status + " " + text);
            }
            Thread.sleep(1000L * attempt);
        }
    }

    private void deliver(Prepared p) {
        try {
            long start = System.nanoTime();
            put(p.id, p.directory.resolve("start"), "start");
            for (int b = 0; b < p.batches; b++) {
                put(p.id + "/batches/" + b, p.directory.resolve("batch-" + b), "batch");
            }
            time("delivery", seconds(start));
            long received = System.nanoTime();
            for (int wait = 1000; put(p.id + "/completion", p.directory.resolve("completion"), "completion") == 202; wait = Math.min(10_000, wait * 2)) {
                Thread.sleep(wait);
            }
            time("publication, from the receipt", seconds(received));
            time("published, from the first request", seconds(start));
            count("published");
        } catch (Exception e) {
            wrong.add(name + ": a run was lost: " + e);
        }
    }

    private HttpResponse<String> admin(String path, byte[] body, String who) throws Exception {
        HttpRequest.Builder b = HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + port + path)).timeout(Duration.ofMinutes(2))
                .header("Authorization", "Bearer " + ISSUER.token(c -> c.subject(who)));
        if (body != null) {
            b.header("Content-Type", "application/json").POST(HttpRequest.BodyPublishers.ofByteArray(body));
        }
        return http.send(b.build(), HttpResponse.BodyHandlers.ofString());
    }

    /** One question, asked again after a refusal as long as the refusal says. Null: no answer, and it is counted. */
    private String ask(byte[] question, String who) throws Exception {
        long first = System.nanoTime();
        while (true) {
            long start = System.nanoTime();
            HttpResponse<String> r;
            try {
                r = admin("/api/v1/admin/access/evaluations", question, who);
            } catch (IOException e) {
                count("question: " + e.getClass().getSimpleName());
                return null;
            }
            if (r.statusCode() == 200) {
                time("question, the wait for the turn included", seconds(start));
                time("question, the refusals before it included", seconds(first));
                time("client " + who, seconds(first));
                JsonNode n = JSON.readTree(r.body());
                return n.get("outcome").asString() + " " + n.get("digests").get("semantic").asString();
            }
            count("question answered " + r.statusCode());
            time("question refused", seconds(start));
            if (r.statusCode() != 429) {
                wrong.add(name + ": a question was answered " + r.statusCode() + " " + r.body());
                return null;
            }
            Thread.sleep(1000L * Long.parseLong(r.headers().firstValue("Retry-After").orElse("1")));
        }
    }

    private List<String> askAll(List<byte[]> questions) throws Exception {
        List<String> out = new ArrayList<>();
        for (byte[] q : questions) {
            out.add(ask(q, "one"));
        }
        return out;
    }

    /** Asks one question after the other until the case ends. {@code seen} gets every answer, by the number of the question. */
    private Runnable client(List<byte[]> questions, int from, Queue<Map.Entry<Integer, String>> seen) {
        return quietly(() -> {
            for (int i = from; !done; i++) {
                String answer = ask(questions.get(i % questions.size()), "c" + from);
                if (answer == null) {
                    Thread.sleep(500);
                } else {
                    seen.add(Map.entry(i % questions.size(), answer));
                }
            }
        });
    }

    private Runnable person(List<byte[]> questions, int number, Queue<Map.Entry<Integer, String>> seen) {
        return quietly(() -> {
            Random random = new Random(number);
            Thread.sleep(random.nextInt(15_000));
            while (!done) {
                int q = random.nextInt(questions.size());
                String answer = ask(questions.get(q), "p" + number);
                if (answer != null) {
                    seen.add(Map.entry(q, answer));
                }
                Thread.sleep(5_000 + random.nextInt(20_000));
            }
        });
    }

    /** Reads the objects of a source page by page, and starts again when it is published in the meantime. */
    private Runnable reader(Source s) {
        return quietly(() -> {
            String cursor = null;
            while (!done) {
                long start = System.nanoTime();
                HttpResponse<String> r = admin("/api/v1/admin/projection/sources/" + s.source + "/objects?limit=100" + (cursor == null ? "" : "&cursor=" + cursor),
                        null, "reader");
                time("page", seconds(start));
                if (r.statusCode() != 200) {
                    count("page answered " + r.statusCode());
                    cursor = null;
                    Thread.sleep(500);
                    continue;
                }
                JsonNode next = JSON.readTree(r.body()).get("next");
                cursor = next == null || next.isNull() ? null : next.asString();
                Thread.sleep(200);
            }
        });
    }

    private interface Work {
        void run() throws Exception;
    }

    private Runnable quietly(Work work) {
        return () -> {
            try {
                work.run();
            } catch (Exception e) {
                wrong.add(name + ": a client stopped: " + e);
            }
        };
    }

    // The cases.

    private void open(String what) throws Exception {
        times.clear();
        counts.clear();
        for (int i = 0; i < 3; i++) {
            System.gc();
        }
        Thread.sleep(200);
        heapAfterCollection.set(0);
        longestPause.set(0);
        name = what;
        began = System.nanoTime();
        System.out.println("LOAD " + what + " " + Instant.now());
    }

    private void close() throws IOException {
        Map<String, Object> r = new LinkedHashMap<>();
        r.put("case", name);
        r.put("seconds", rounded(seconds(began)));
        r.put("times", times.entrySet().stream().collect(Collectors.toMap(Map.Entry::getKey, e -> summary(e.getValue()), (a, b) -> a, TreeMap::new)));
        r.put("counts", counts.entrySet().stream().collect(Collectors.toMap(Map.Entry::getKey, e -> e.getValue().get(), (a, b) -> a, TreeMap::new)));
        r.put("heapMostAfterCollectionMiB", heapAfterCollection.get() >> 20);
        r.put("longestPauseMs", longestPause.get());
        report.add(r);
        write();
    }

    private void write() throws IOException {
        Files.writeString(Path.of("target", "sustained-load.json"), JSON.writerWithDefaultPrettyPrinter().writeValueAsString(Map.of("cases", report,
                "wrong", List.copyOf(wrong), "sources", sources().size(), "publishers", Integer.getInteger("identivyr.load.workers", 1),
                "maxHeapMiB", Runtime.getRuntime().maxMemory() >> 20, "processors", Runtime.getRuntime().availableProcessors())) + "\n");
    }

    /** Runs the first ones to their end, and the others until then. */
    private void together(List<Runnable> work, List<Runnable> until) throws InterruptedException {
        done = false;
        List<Thread> others = until.stream().map(r -> Thread.ofPlatform().start(r)).toList();
        for (Thread t : work.stream().map(r -> Thread.ofPlatform().start(r)).toList()) {
            t.join();
        }
        done = true;
        for (Thread t : others) {
            t.join();
        }
    }

    private List<Runnable> deliveries(List<Prepared> runs) {
        return runs.stream().map(p -> (Runnable) () -> deliver(p)).toList();
    }

    private Runnable pause(int seconds) {
        return quietly(() -> Thread.sleep(1000L * seconds));
    }

    private void checkStored(List<Prepared> runs) {
        for (Prepared p : runs) {
            String observed = " WHERE source_system = '" + p.source.source + "' AND presence = 'OBSERVED' AND last_run_id = '" + p.id + "')";
            String got = DB.superuser("SELECT (SELECT count(*) FROM identivyr.source_object" + observed + " || ' ' || (SELECT count(*) FROM"
                    + " identivyr.source_relationship" + observed + " || ' ' || (SELECT status || ' ' || publication_attempts FROM identivyr.observation_run"
                    + " WHERE run_id = '" + p.id + "')");
            String expected = p.objects + " " + p.relationships + " PUBLISHED 1";
            if (got.equals(expected)) {
                count("stored as delivered, first attempt");
            } else {
                wrong.add(name + ": stored " + got + " instead of " + expected);
            }
        }
    }

    /** Each answer has to be one of those given to the same question before or after the case. */
    private void checkAnswers(Queue<Map.Entry<Integer, String>> seen, List<String> before, List<String> after) {
        for (Map.Entry<Integer, String> e : seen) {
            Set<String> expected = Stream.of(before, after).map(a -> String.valueOf(a.get(e.getKey()))).collect(Collectors.toSet());
            if (expected.contains(e.getValue())) {
                count("answers checked");
            } else {
                wrong.add(name + ": question " + e.getKey() + " was answered " + e.getValue() + " instead of " + expected);
            }
        }
    }

    private static List<Source> sources() {
        return SOURCES.subList(0, Integer.getInteger("identivyr.load.sources", 4));
    }

    @Test
    void measure() throws Exception {
        tls = tls();
        assertThat(new ProcessBuilder("docker", "update", "--memory", "512m", "--memory-swap", "1g", DB.container().getContainerId()).inheritIO().start()
                .waitFor()).isZero();
        watchTheHeap();
        ProjectionLab lab = new ProjectionLab(DB);
        List<Source> all = sources();
        for (Source s : all) {
            lab.configure(s.source, s.source, "kubernetes", "uid-" + s.number, grants(s).toArray(Grant[]::new));
        }
        Random fixed = new Random(7);
        List<byte[]> questions = IntStream.range(0, 12).mapToObj(i -> question(all.getFirst(), fixed)).toList();
        int[] seconds = Stream.of(System.getProperty("identivyr.load.seconds", "40,60,150").split(",")).mapToInt(Integer::parseInt).toArray();

        List<Prepared> runs = observeAll(lab, "get", all);
        open("first collection of all, nobody asks");
        together(deliveries(runs), List.of());
        checkStored(runs);
        close();
        assertThat(wrong).isEmpty();

        name = "warming up";
        askAll(questions);
        open("nothing collects, one asks");
        List<String> before = askAll(questions);
        close();

        if (!Boolean.getBoolean("identivyr.load.short")) {
            collecting(lab, "one source collects, one asks about another", all.subList(1, 2), questions, before);
            collecting(lab, "two sources collect, one asks about another", all.subList(2, 4), questions, before);
        }

        runs = observeAll(lab, "watch", all);
        open("all collect again, four ask without pauses, one reads pages");
        Queue<Map.Entry<Integer, String>> seen = new ConcurrentLinkedQueue<>();
        together(deliveries(runs), Stream.concat(IntStream.of(0, 3, 6, 9).mapToObj(i -> client(questions, i, seen)),
                Stream.of(reader(all.get(Math.min(1, all.size() - 1))))).toList());
        checkStored(runs);
        Map<String, Queue<Double>> measured = new TreeMap<>(); // the questions asked for the comparison are no part of the case
        times.forEach((what, values) -> measured.put(what, new ConcurrentLinkedQueue<>(values)));
        long end = System.nanoTime();
        List<String> after = askAll(questions);
        began += System.nanoTime() - end;
        times.clear();
        times.putAll(measured);
        checkAnswers(seen, before, after);
        close();

        quiet("nothing collects, four ask without pauses", seconds[0], IntStream.of(0, 3, 6, 9).mapToObj(i -> answers -> client(questions, i, answers)), after);
        quiet("nothing collects, eight ask without pauses", seconds[1], IntStream.range(0, 8).mapToObj(i -> answers -> client(questions, i, answers)), after);
        for (int people : new int[] {4, 8}) {
            quiet("nothing collects, " + people + " people, each 5 to 25 s after the last answer", seconds[2],
                    IntStream.range(0, people).mapToObj(i -> answers -> person(questions, i, answers)), after);
        }
        String errors = DB.container().getLogs().lines().filter(l -> l.contains("ERROR") || l.contains("FATAL")).distinct().limit(5).collect(Collectors.joining("; "));
        if (!errors.isEmpty()) {
            wrong.add("the database logged: " + errors);
        }
        name = "database at the end";
        report.add(Map.of("case", name, "databaseMiB", Long.parseLong(DB.superuser("SELECT pg_database_size('identivyr') / 1048576")),
                "runs", Long.parseLong(DB.superuser("SELECT count(*) FROM identivyr.observation_run"))));
        write();
        assertThat(wrong).isEmpty();
    }

    private void collecting(ProjectionLab lab, String what, List<Source> sources, List<byte[]> questions, List<String> before) throws Exception {
        List<Prepared> runs = observeAll(lab, "watch", sources);
        open(what);
        Queue<Map.Entry<Integer, String>> seen = new ConcurrentLinkedQueue<>();
        together(deliveries(runs), List.of(client(questions, 0, seen)));
        checkStored(runs);
        checkAnswers(seen, before, before);
        close();
    }

    private void quiet(String what, int seconds, Stream<Function<Queue<Map.Entry<Integer, String>>, Runnable>> clients, List<String> expected) throws Exception {
        if (seconds == 0) {
            return;
        }
        open(what);
        Queue<Map.Entry<Integer, String>> seen = new ConcurrentLinkedQueue<>();
        together(List.of(pause(seconds)), clients.map(c -> c.apply(seen)).toList());
        checkAnswers(seen, expected, expected);
        close();
    }

    private void watchTheHeap() {
        for (GarbageCollectorMXBean g : ManagementFactory.getGarbageCollectorMXBeans()) {
            ((NotificationEmitter) g).addNotificationListener((n, x) -> {
                if (!n.getType().equals(GarbageCollectionNotificationInfo.GARBAGE_COLLECTION_NOTIFICATION)) {
                    return;
                }
                var info = GarbageCollectionNotificationInfo.from((CompositeData) n.getUserData());
                heapAfterCollection.accumulateAndGet(info.getGcInfo().getMemoryUsageAfterGc().entrySet().stream()
                        .filter(e -> e.getKey().matches(".*(Gen|Eden|Survivor).*")).mapToLong(e -> e.getValue().getUsed()).sum(), Math::max);
                if (!info.getGcName().contains("Concurrent")) {
                    longestPause.accumulateAndGet(info.getGcInfo().getDuration(), Math::max);
                }
            }, null, null);
        }
    }

    private void time(String what, double seconds) {
        times.computeIfAbsent(what, x -> new ConcurrentLinkedQueue<>()).add(seconds);
    }

    private void count(String what) {
        counts.computeIfAbsent(what, x -> new AtomicInteger()).incrementAndGet();
    }

    /** Nearest rank: the 95th percentile is a time that was measured. */
    private static Map<String, Object> summary(Queue<Double> values) {
        List<Double> sorted = values.stream().sorted().toList();
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("n", sorted.size());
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
}
