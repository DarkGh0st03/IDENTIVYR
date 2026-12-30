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
import io.identivyr.observation.CoverageBoundary;
import io.identivyr.observation.CoverageStatus;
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
import java.lang.management.MemoryPoolMXBean;
import java.lang.management.MemoryType;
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
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Random;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicLong;
import java.util.UUID;
import java.util.function.Function;
import java.util.function.Supplier;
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
import tools.jackson.databind.node.ArrayNode;
import tools.jackson.databind.node.ObjectNode;

/**
 * VR-014 and NFR-002: one size of docs/architecture.md, Large sources, in a process and a database of its own. A measurement, started by
 * {@code experiments.py}: no build compiles or runs it. The core has its default limits; it, PostgreSQL and the client share one host.
 *
 * <p>A refusal of the product is a result: it is counted with its code, and its time stands apart. The measurement fails only if something is
 * wrong: what is stored is not what was delivered, a page is missing, or an answer is not the one that follows from how the data are made.
 *
 * <p>Parameters: {@code identivyr.scale.namespaces} and {@code .accounts} (in each), {@code .employees} (and half as many users more),
 * {@code .later} (collections after the first), {@code .reads}, {@code .identities}, {@code .forward}, {@code .inverse} (repetitions, 0 leaves
 * the operation out), {@code .wide} (starts a run of 45 and one of 46 namespaces), {@code .others} (more clusters of the same size, each a
 * source of its own, delivered before anything is asked), {@code .together} (two evaluations of the identities and a question about access at
 * the same time, so many times each), {@code .during} (questions while the cluster is collected and published again, if 1).
 */
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
class ScaleIT {

    private static final int NAMESPACES = Integer.getInteger("identivyr.scale.namespaces");
    private static final int ACCOUNTS = Integer.getInteger("identivyr.scale.accounts");
    private static final int EMPLOYEES = Integer.getInteger("identivyr.scale.employees", 0);
    private static final int USERS = EMPLOYEES + EMPLOYEES / 2;
    private static final int WIDE = 46;
    private static final String CLUSTER = ProjectionLab.key("scale-k8s");
    private static final String WIDE_CLUSTER = ProjectionLab.key("scale-wide");
    private static final String OTHER = ProjectionLab.key("scale-other");
    private static final String ANOTHER = ProjectionLab.key("scale-another");
    private static final String HR = ProjectionLab.key("scale-hr");
    private static final String AD = ProjectionLab.key("scale-ad");
    private static final String OU = "subtree:ou=people,dc=lab";
    private static final int BATCH = 500;
    private static final int PAGE = 100;
    // The defaults of the read plane (DiscoverCommand, CoreDelivery).
    private static final Duration REQUEST = Duration.ofSeconds(30);
    private static final double PUBLICATION_SECONDS = 600;

    private static final List<String> CLUSTER_OBJECTS = List.of("k8s.cluster-role", "k8s.cluster-role-binding", "k8s.policy-rule", "k8s.binding-subject");
    private static final List<String> OBJECTS = List.of("k8s.namespace", "k8s.service-account", "k8s.role", "k8s.role-binding", "k8s.policy-rule",
            "k8s.binding-subject");
    private static final List<String> CLUSTER_LINKS = List.of("k8s.has-rule", "k8s.has-subject", "k8s.binds-role", "k8s.subject-service-account");
    private static final List<String> LINKS = List.of("k8s.in-namespace", "k8s.has-rule", "k8s.has-subject", "k8s.binds-role", "k8s.subject-service-account");
    private static final Set<String> FUZZY = Set.of("k8s.in-namespace", "k8s.binds-role", "k8s.subject-service-account");
    private static final LocalIssuer ISSUER = new LocalIssuer();
    private static final PlatformTestDatabase DB = PlatformTestDatabase.dedicated();
    private static final Path DIRECTORY;
    private static final TestServicePki PKI;
    private static final Store SERVER;
    private static final Store CLIENT;
    private static final JsonMapper JSON = JsonMapper.builder().build();

    static {
        try {
            DIRECTORY = Files.createTempDirectory("scale");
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

    // What the current operation has shown so far.
    private final Map<String, List<Double>> times = new TreeMap<>();
    private final Map<String, Integer> outcomes = new TreeMap<>();
    private final AtomicLong heapAfterCollection = new AtomicLong();
    private final AtomicLong databaseMemory = new AtomicLong();
    private String name;

    private final List<Map<String, Object>> report = new ArrayList<>();
    private final List<String> wrong = new ArrayList<>();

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
        registry.add(ingest + "clients[0].identity", () -> ProjectionLab.PEER);
        source(registry, 0, CLUSTER, "kubernetes", cluster(NAMESPACES));
        source(registry, 1, HR, "hr-csv", people());
        source(registry, 2, AD, "active-directory", directory());
        source(registry, 3, WIDE_CLUSTER, "kubernetes", cluster(WIDE));
        List<String> others = List.of(OTHER, ANOTHER).subList(0, Integer.getInteger("identivyr.scale.others", 0));
        for (int i = 0; i < others.size(); i++) {
            source(registry, 4 + i, others.get(i), "kubernetes", cluster(NAMESPACES));
        }
        String id = "identivyr.identity.";
        registry.add(id + "authoritative-source", () -> HR);
        registry.add(id + "laboratory", () -> "true");
        registry.add(id + "rules[0].id", () -> "scale");
        registry.add(id + "rules[0].enabled", () -> "true");
        registry.add(id + "rules[0].trusted", () -> "true");
        registry.add(id + "rules[0].source", () -> AD);
        registry.add(id + "rules[0].principal-type", () -> "ad.user");
        registry.add(id + "rules[0].attributes[0]", () -> "employee_id");
        registry.add(id + "rules[0].authoritative-source", () -> HR);
        registry.add(id + "rules[0].approval", () -> "measurement of scale");
        registry.add(id + "rules[0].approval-scope", () -> "synthetic-laboratory");
    }

    private static void source(DynamicPropertyRegistry registry, int number, String source, String type, List<Grant> grants) {
        String p = "identivyr.observation-ingest.clients[0].connector-instances[" + number + "].";
        registry.add(p + "id", () -> source);
        registry.add(p + "source", () -> source);
        registry.add(p + "connector-type", () -> type);
        registry.add(p + "source-identity", () -> "uid-" + number);
        registry.add(p + "modes[0]", () -> "FULL");
        registry.add(p + "capabilities[0]", () -> "FULL_DISCOVERY");
        if (type.equals("kubernetes")) {
            registry.add(p + "capabilities[1]", () -> "POINT_IN_TIME_READ");
            registry.add(p + "consistency[0]", () -> "POINT_IN_TIME");
        }
        for (int g = 0; g < grants.size(); g++) {
            Grant grant = grants.get(g);
            list(registry, p + "grants[" + g + "].partitions", grant.partitions());
            list(registry, p + "grants[" + g + "].object-types", grant.objectTypes());
            list(registry, p + "grants[" + g + "].relationship-types", grant.relationshipTypes());
        }
    }

    private static void list(DynamicPropertyRegistry registry, String property, List<String> values) {
        for (int i = 0; i < values.size(); i++) {
            String value = values.get(i);
            registry.add(property + "[" + i + "]", () -> value);
        }
    }

    private static List<Grant> cluster(int namespaces) {
        List<Grant> out = new ArrayList<>(List.of(grant("cluster", CLUSTER_OBJECTS, CLUSTER_LINKS)));
        for (int n = 0; n < namespaces; n++) {
            out.add(grant("namespace:vol-" + n, OBJECTS, LINKS));
        }
        return out;
    }

    private static List<Grant> people() {
        return List.of(grant("source", List.of("hr.employee"), List.of()));
    }

    private static List<Grant> directory() {
        return List.of(grant(OU, List.of("ad.user"), List.of()));
    }

    @AfterAll
    static void stopIssuer() {
        ISSUER.close();
    }

    // The runs, written to files a part at a time, so that the client adds little to the memory of the core.

    record Prepared(String source, String id, Path directory, int batches, long objects, long relationships) {
    }

    /** Fills {@code run} with part {@code number} of the source. */
    private interface Part {
        void add(ProjectionLab.Run run, int number);
    }

    private static Prepared prepare(ProjectionLab.Run run, int parts, Part part) {
        try {
            Path d = Files.createDirectory(DIRECTORY.resolve(run.id.toString()));
            Files.writeString(d.resolve("start"), CanonicalJson.write(ObservationWireFormat.encode(run.start())));
            Map<String, Long> observed = new HashMap<>();
            int batches = 0;
            long objects = 0;
            long relationships = 0;
            for (int n = 0; n < parts; n++) {
                part.add(run, n);
                run.objects.forEach(o -> observed.merge(o.partition().value() + " " + o.object().type().value(), 1L, Long::sum));
                run.relationships.forEach(r -> observed.merge(r.partition().value() + " " + r.type().value(), 1L, Long::sum));
                objects += run.objects.size();
                relationships += run.relationships.size();
                int items = run.objects.size() + run.relationships.size();
                for (int i = 0; i < items; i += BATCH) {
                    int to = Math.min(items, i + BATCH);
                    int split = run.objects.size();
                    List<ObjectObservation> os = run.objects.subList(Math.min(i, split), Math.min(to, split));
                    List<RelationshipObservation> rs = run.relationships.subList(Math.max(i - split, 0), Math.max(to - split, 0));
                    Files.writeString(d.resolve("batch-" + batches),
                            CanonicalJson.write(ObservationWireFormat.encode(new ObservationBatch(run.id, batches, List.copyOf(os), List.copyOf(rs)))));
                    batches++;
                }
                run.objects.clear();
                run.relationships.clear();
            }
            List<Coverage> coverage = new ArrayList<>();
            for (CoverageBoundary.Entry e : run.coverageBoundary().entries()) {
                boolean point = run.type.equals("kubernetes") && !FUZZY.contains(e.type().value());
                coverage.add(new Coverage(e.partition(), e.type(), CoverageStatus.COMPLETE, point ? ConsistencyClass.POINT_IN_TIME : ConsistencyClass.FUZZY,
                        observed.getOrDefault(e.partition().value() + " " + e.type().value(), 0L), 0));
            }
            Files.writeString(d.resolve("completion"), CanonicalJson.write(ObservationWireFormat.encode(new RunCompletion(run.id, RunOutcome.of(coverage),
                    RunCompletion.consistencyOf(coverage), batches, objects, relationships, coverage, List.of(), Optional.empty(), Optional.empty(),
                    Optional.ofNullable(run.identity), Instant.now()))));
            return new Prepared(run.source, run.id.toString(), d, batches, objects, relationships);
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }

    /** One namespace; {@code verb} is what the second rule of a role gives, so two runs differ. The shape of SustainedLoadIT. */
    private static void namespace(ProjectionLab.Run run, int n, String verb) {
        String name = "vol-" + n;
        String p = "namespace:" + name;
        run.object(p, "k8s.namespace", name, "phase", "Active");
        for (int i = 0; i < ACCOUNTS; i++) {
            String account = name + "/sa-" + i;
            run.object(p, "k8s.service-account", account, "namespace", name, "name", "sa-" + i);
            run.relationship(p, "k8s.in-namespace", "k8s.service-account", account, "k8s.namespace", name);
        }
        for (int i = 0; i < ACCOUNTS / 2; i++) {
            String role = name + "/role-" + i;
            run.object(p, "k8s.role", role, "namespace", name, "name", "role-" + i, "rule_count", "2");
            run.relationship(p, "k8s.in-namespace", "k8s.role", role, "k8s.namespace", name);
            run.object(p, "k8s.policy-rule", role + ":1", "verbs", "[\"get\",\"list\"]", "api_groups", "[\"\"]", "resources", "[\"pods\"]");
            run.object(p, "k8s.policy-rule", role + ":2", "verbs", "[\"" + verb + "\"]", "api_groups", "[\"apps\"]", "resources", "[\"deployments\"]",
                    "resource_names", "[\"app-" + i + "\"]");
            run.relationship(p, "k8s.has-rule", "k8s.role", role, "k8s.policy-rule", role + ":1");
            run.relationship(p, "k8s.has-rule", "k8s.role", role, "k8s.policy-rule", role + ":2");
        }
        for (int i = 0; i < ACCOUNTS; i++) {
            String binding = name + "/binding-" + i;
            String role = "role-" + i % (ACCOUNTS / 2);
            run.object(p, "k8s.role-binding", binding, "namespace", name, "name", "binding-" + i, "role_ref_kind", "Role", "role_ref_name", role,
                    "role_ref_api_group", "rbac.authorization.k8s.io", "subject_count", "10");
            run.relationship(p, "k8s.in-namespace", "k8s.role-binding", binding, "k8s.namespace", name);
            run.relationship(p, "k8s.binds-role", "k8s.role-binding", binding, "k8s.role", name + "/" + role);
            for (int j = 0; j < 10; j++) {
                int account = account(i, j);
                String subject = binding + ":" + j;
                run.object(p, "k8s.binding-subject", subject, "kind", "ServiceAccount", "name", "sa-" + account, "namespace", name);
                run.relationship(p, "k8s.has-subject", "k8s.role-binding", binding, "k8s.binding-subject", subject);
                run.relationship(p, "k8s.subject-service-account", "k8s.binding-subject", subject, "k8s.service-account", name + "/sa-" + account);
            }
        }
    }

    private static int account(int binding, int subject) {
        return (binding * 7 + subject) % ACCOUNTS;
    }

    /** The accounts that a binding to role {@code role} names. Every account is in some binding, and every role may get the pods. */
    private static Set<Integer> bound(int role) {
        return IntStream.of(role, role + ACCOUNTS / 2).flatMap(b -> IntStream.range(0, 10).map(j -> account(b, j))).boxed().collect(Collectors.toSet());
    }

    private static final int PEOPLE = 1000;

    private static void employees(ProjectionLab.Run run, int part) {
        IntStream.range(part * PEOPLE, Math.min(EMPLOYEES, (part + 1) * PEOPLE))
                .forEach(i -> run.object("source", "hr.employee", "E%06d".formatted(i), "employment_status", "active"));
    }

    private static void users(ProjectionLab.Run run, int part) {
        IntStream.range(part * PEOPLE, Math.min(USERS, (part + 1) * PEOPLE)).forEach(i -> {
            if (i % 16 == 1) {
                run.object(OU, "ad.user", "u" + i, "sam_account_name", "svc" + i);
            } else {
                run.object(OU, "ad.user", "u" + i, "employee_id", "E%06d".formatted(i % EMPLOYEES));
            }
        });
    }

    private static int parts(int people) {
        return (people + PEOPLE - 1) / PEOPLE;
    }

    // The client.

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


    private HttpResponse<String> send(String path, HttpRequest.BodyPublisher body) throws Exception {
        return tls.send(HttpRequest.newBuilder(URI.create("https://127.0.0.1:" + listener.localPort() + "/service/v1/observation-runs/" + path))
                .timeout(REQUEST).header("Content-Type", "application/json").PUT(body).build(), HttpResponse.BodyHandlers.ofString());
    }

    /** As CoreDelivery: 30 s for each request, three attempts for what may be transient. Null: it did not succeed, and why is counted. */
    private Integer put(String path, Path body, String kind) throws Exception {
        for (int attempt = 1;; attempt++) {
            long start = System.nanoTime();
            int status = -1;
            String text;
            try {
                HttpResponse<String> r = send(path, HttpRequest.BodyPublishers.ofFile(body));
                status = r.statusCode();
                text = r.body();
            } catch (IOException e) {
                text = e.getClass().getSimpleName();
            }
            time(kind, seconds(start));
            if (status / 100 == 2) {
                return status;
            }
            count(kind + " answered " + (status < 0 ? text : status + " " + text));
            if (attempt == 3 || status > 0 && status < 500) {
                return null;
            }
            Thread.sleep(1000L * attempt);
        }
    }

    /** Whether the run was published in time. If not, the read plane would have ended there, and so does this. */
    private boolean deliver(Prepared p) throws Exception {
        long start = System.nanoTime();
        if (put(p.id, p.directory.resolve("start"), "start") == null) {
            return notPublished("the start was refused");
        }
        for (int b = 0; b < p.batches; b++) {
            if (put(p.id + "/batches/" + b, p.directory.resolve("batch-" + b), "batch") == null) {
                return notPublished("a batch was refused");
            }
        }
        double delivered = seconds(start);
        long received = System.nanoTime();
        Integer status;
        for (int wait = 1000; (status = put(p.id + "/completion", p.directory.resolve("completion"), "completion")) != null && status == 202;
                wait = Math.min(10_000, wait * 2)) {
            if (seconds(received) > PUBLICATION_SECONDS) {
                return notPublished("not published within 10 minutes");
            }
            Thread.sleep(wait);
        }
        if (status == null) {
            return notPublished("the publication failed");
        }
        time("delivery", delivered);
        // Exact, from the core: the client asks every 10 s at most, which would round the time up.
        time("publication", Double.parseDouble(DB.superuser("SELECT extract(epoch FROM closed_at - completion_received_at) FROM identivyr.observation_run WHERE run_id = '"
                + p.id + "'")));
        time("from the first request to the answer that it is published", seconds(start));
        count("published");
        String observed = " WHERE source_system = '" + p.source + "' AND presence = 'OBSERVED' AND last_run_id = '" + p.id + "')";
        String stored = DB.superuser("SELECT (SELECT count(*) FROM identivyr.source_object" + observed + " || ' ' || (SELECT count(*) FROM"
                + " identivyr.source_relationship" + observed + " || ' ' || (SELECT status || ' ' || publication_attempts FROM identivyr.observation_run"
                + " WHERE run_id = '" + p.id + "')");
        check("stored as delivered", p.objects + " " + p.relationships + " PUBLISHED 1", stored);
        return true;
    }

    private boolean notPublished(String why) {
        count("not published: " + why);
        return false;
    }

    private HttpResponse<String> admin(String path, byte[] body) throws Exception {
        HttpRequest.Builder b = HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + port + path)).timeout(Duration.ofMinutes(5))
                .header("Authorization", "Bearer " + ISSUER.adminToken());
        if (body != null) {
            b.header("Content-Type", "application/json").POST(HttpRequest.BodyPublishers.ofByteArray(body));
        }
        return http.send(b.build(), HttpResponse.BodyHandlers.ofString());
    }

    /** The answer; null if it was refused, which is counted with the code that the core recorded. */
    private JsonNode timed(String what, String path, byte[] body) throws Exception {
        long start = System.nanoTime();
        HttpResponse<String> r;
        try {
            r = admin(path, body);
        } catch (IOException e) {
            time(what + ", without an answer", seconds(start));
            count("no answer: " + e.getClass().getSimpleName());
            return null;
        }
        if (r.statusCode() == 200) {
            time(what, seconds(start));
            count("answered");
            return JSON.readTree(r.body());
        }
        time(what + ", refused", seconds(start));
        String code = r.body().startsWith("{") && JSON.readTree(r.body()).has("code") ? JSON.readTree(r.body()).get("code").asString()
                : DB.superuser("SELECT coalesce(payload::jsonb ->> 'refusal', payload::jsonb ->> 'result', 'no code') FROM identivyr.ledger_event ORDER BY sequence DESC LIMIT 1");
        count("refused: " + r.statusCode() + " " + code);
        return null;
    }

    // The operations.

    private interface Operation {
        void run() throws Exception;
    }

    private void operation(String what, Operation work) throws Exception {
        times.clear();
        outcomes.clear();
        for (int i = 0; i < 3; i++) {
            System.gc();
        }
        Thread.sleep(200);
        heapAfterCollection.set(0);
        databaseMemory.set(0);
        heapPools().forEach(MemoryPoolMXBean::resetPeakUsage);
        name = what;
        System.out.println("SCALE " + what + " " + Instant.now());
        long start = System.nanoTime();
        work.run();
        Map<String, Object> r = new LinkedHashMap<>();
        r.put("operation", what);
        r.put("seconds", rounded(seconds(start)));
        r.put("outcomes", new TreeMap<>(outcomes));
        Map<String, Object> summaries = new LinkedHashMap<>();
        times.forEach((k, v) -> summaries.put(k, summary(v)));
        r.put("times", summaries);
        r.put("heapPeakMiB", heapPools().stream().mapToLong(p -> p.getPeakUsage().getUsed()).sum() >> 20);
        r.put("heapMostAfterCollectionMiB", heapAfterCollection.get() >> 20);
        r.put("databaseMemoryMiB", databaseMemory.get() >> 20);
        report.add(r);
        write();
        System.out.println(r);
    }

    private void write() throws Exception {
        String resident = Files.exists(Path.of("/proc/self/status")) ? Files.readAllLines(Path.of("/proc/self/status")).stream()
                .filter(l -> l.startsWith("VmHWM")).map(l -> l.replaceAll("\\D", "")).findFirst().orElse("0") : "0";
        List<String> cancelled = DB.container().getLogs().lines().filter(l -> l.contains("ERROR") || l.contains("FATAL"))
                .map(l -> l.replaceFirst(".*(ERROR|FATAL)", "$1")).toList();
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("namespaces", NAMESPACES);
        out.put("accounts", ACCOUNTS);
        out.put("employees", EMPLOYEES);
        out.put("users", USERS);
        out.put("operations", report);
        out.put("residentMostMiB", Long.parseLong(resident) >> 10);
        out.put("databaseMiB", Long.parseLong(DB.superuser("SELECT pg_database_size('identivyr') / 1048576")));
        out.put("databaseErrors", cancelled.stream().collect(Collectors.groupingBy(l -> l, TreeMap::new, Collectors.counting())));
        out.put("maxHeapMiB", Runtime.getRuntime().maxMemory() >> 20);
        out.put("processors", Runtime.getRuntime().availableProcessors());
        out.put("wrong", wrong);
        Files.writeString(Path.of("target", "scale.json"), JSON.writerWithDefaultPrettyPrinter().writeValueAsString(out) + "\n");
    }

    @Test
    void measure() throws Exception {
        tls = tls();
        assertThat(new ProcessBuilder("docker", "update", "--memory", "512m", "--memory-swap", "1g", DB.container().getContainerId()).inheritIO().start()
                .waitFor()).isZero();
        watchTheHeap();
        Process watching = watchTheDatabase();
        try {
            ProjectionLab lab = new ProjectionLab(DB).configure(CLUSTER, CLUSTER, "kubernetes", "uid-0", cluster(NAMESPACES).toArray(Grant[]::new))
                    .configure(HR, HR, "hr-csv", "uid-1", people().toArray(Grant[]::new)).configure(AD, AD, "active-directory", "uid-2", directory().toArray(Grant[]::new))
                    .configure(OTHER, OTHER, "kubernetes", "uid-4", cluster(NAMESPACES).toArray(Grant[]::new))
                    .configure(ANOTHER, ANOTHER, "kubernetes", "uid-5", cluster(NAMESPACES).toArray(Grant[]::new))
                    .configure(WIDE_CLUSTER, WIDE_CLUSTER, "kubernetes", "uid-3", cluster(WIDE - 1).toArray(Grant[]::new));
            boolean published = clusters(lab);
            if (published) {
                others(lab);
                read();
            }
            if (EMPLOYEES > 0) {
                identities(lab);
            }
            if (published) {
                forward();
                inverse();
                together();
                during(lab);
            }
            if (Boolean.getBoolean("identivyr.scale.wide")) {
                operation("a run of 45 namespaces, and one of 46", () -> wide(lab));
            }
        } finally {
            watching.destroy();
        }
        write();
        assertThat(wrong).isEmpty();
        assertThat(report).isNotEmpty();
    }

    private Prepared collection(ProjectionLab lab, String verb) {
        lab.now = Instant.now();
        return prepare(lab.run(CLUSTER), NAMESPACES, (run, n) -> namespace(run, n, verb));
    }

    /** The last collection of the source gives "get", so that the answers are the same at every size. */
    private boolean clusters(ProjectionLab lab) throws Exception {
        int later = Integer.getInteger("identivyr.scale.later", 0);
        boolean[] published = new boolean[1];
        Prepared first = collection(lab, later % 2 == 0 ? "get" : "watch");
        operation("cluster: first collection", () -> published[0] = deliver(first));
        remove(first);
        if (published[0] && later > 0) {
            operation("cluster: later collections", () -> {
                for (int i = 1; i <= later && published[0]; i++) {
                    Prepared p = collection(lab, (later - i) % 2 == 0 ? "get" : "watch");
                    published[0] = deliver(p);
                    remove(p);
                }
            });
        }
        return published[0];
    }

    private void others(ProjectionLab lab) throws Exception {
        for (String source : List.of(OTHER, ANOTHER).subList(0, Integer.getInteger("identivyr.scale.others", 0))) {
            lab.now = Instant.now();
            Prepared p = prepare(lab.run(source), NAMESPACES, (run, n) -> namespace(run, n, "watch"));
            operation("another cluster of the same size", () -> check("published", true, deliver(p)));
            remove(p);
        }
    }

    private static void remove(Prepared p) throws IOException {
        try (Stream<Path> files = Files.list(p.directory)) {
            for (Path f : files.toList()) {
                Files.delete(f);
            }
        }
    }

    private void read() throws Exception {
        int reads = Integer.getInteger("identivyr.scale.reads", 0);
        int each = ACCOUNTS / 2;
        long objects = (long) NAMESPACES * (1 + ACCOUNTS + 3L * each + 11L * ACCOUNTS);
        long relationships = (long) NAMESPACES * (ACCOUNTS + 3L * each + 22L * ACCOUNTS);
        for (Map.Entry<String, Long> view : reads == 0 ? List.<Map.Entry<String, Long>>of() : List.of(Map.entry("objects", objects), Map.entry("relationships", relationships))) {
            operation("reading the projection: " + view.getKey(), () -> {
                for (int i = 0; i < reads; i++) {
                    long start = System.nanoTime();
                    long items = 0;
                    String cursor = null;
                    do {
                        JsonNode page = timed("one page", "/api/v1/admin/projection/sources/" + CLUSTER + "/" + view.getKey() + "?limit=" + PAGE
                                + (cursor == null ? "" : "&cursor=" + cursor), null);
                        if (page == null) {
                            return;
                        }
                        items += page.get(view.getKey()).size();
                        JsonNode next = page.get("next");
                        cursor = next == null || next.isNull() ? null : next.asString();
                    } while (cursor != null);
                    time("everything", seconds(start));
                    check("items read", view.getValue(), items);
                }
            });
        }
    }

    private void identities(ProjectionLab lab) throws Exception {
        boolean[] published = new boolean[1];
        lab.now = Instant.now();
        Prepared hr = prepare(lab.run(HR), parts(EMPLOYEES), ScaleIT::employees);
        Prepared ad = prepare(lab.run(AD), parts(USERS), ScaleIT::users);
        operation("employees: first collection", () -> published[0] = deliver(hr));
        operation("directory: first collection", () -> published[0] &= deliver(ad));
        if (!published[0]) {
            return;
        }
        long without = IntStream.range(0, USERS).filter(i -> i % 16 == 1).count();
        operation("correlation of the identities", () -> {
            for (int i = 0; i < Integer.getInteger("identivyr.scale.identities", 0); i++) {
                JsonNode a = timed("one evaluation", "/api/v1/admin/identity/summary", null);
                if (a != null) {
                    JsonNode s = a.get("summary");
                    check("identities, principals: the accounts of the cluster are principals too", EMPLOYEES + " " + (USERS + NAMESPACES * ACCOUNTS), s.get("identities").asLong() + " " + s.get("principals").asLong());
                    check("users with a number", USERS - without, a.get("scan").get("claims").asLong());
                    Map<String, Long> by = new TreeMap<>();
                    s.get("outcomeBySource").get(AD).properties().forEach(e -> by.put(e.getKey(), e.getValue().asLong()));
                    check("users by outcome", expectedUsers(), by);
                }
            }
        });
    }

    /** A number that one user has is theirs; one that two have is nobody's for certain; no number, no person. */
    private static Map<String, Long> expectedUsers() {
        Map<String, Long> having = IntStream.range(0, USERS).filter(i -> i % 16 != 1).boxed()
                .collect(Collectors.groupingBy(i -> String.valueOf(i % EMPLOYEES), Collectors.counting()));
        long alone = having.values().stream().filter(n -> n == 1).count();
        long together = having.values().stream().filter(n -> n > 1).mapToLong(n -> n).sum();
        return new TreeMap<>(Map.of("CONFIRMED", alone, "AMBIGUOUS", together, "UNRESOLVED", USERS - alone - together));
    }

    private static ObjectNode request(ObjectNode question, int namespace, int deployment) {
        ObjectNode request = question.putObject("request");
        if (deployment < 0) {
            request.put("verb", "get").put("apiGroup", "").put("resource", "pods");
        } else {
            request.put("verb", "get").put("apiGroup", "apps").put("resource", "deployments").put("name", "app-" + deployment);
        }
        request.put("namespace", "vol-" + namespace);
        return question;
    }

    private static ObjectNode question(String format) {
        return JSON.createObjectNode().put("format", format).put("domain", "kubernetes-rbac").put("source", CLUSTER);
    }

    private static Supplier<Object[]> forwardQuestions(int seed) {
        return forwardQuestions(seed, false);
    }

    /** With {@code mostlyBound} two of three questions are about a deployment and an account that a binding gives it to: chance alone hardly asks one. */
    private static Supplier<Object[]> forwardQuestions(int seed, boolean mostlyBound) {
        Random random = new Random(seed);
        return () -> {
            if (mostlyBound && random.nextInt(3) > 0) {
                int home = random.nextInt(NAMESPACES);
                int deployment = random.nextInt(ACCOUNTS / 2);
                List<Integer> bound = List.copyOf(new TreeSet<>(bound(deployment)));
                ObjectNode q = question("access-question/1");
                q.putObject("subject").put("kind", "user").put("name", "system:serviceaccount:vol-" + home + ":sa-" + bound.get(random.nextInt(bound.size())));
                return new Object[] {request(q, home, deployment).toString().getBytes(StandardCharsets.UTF_8), "CONFIRMED", true};
            }
            int home = random.nextInt(NAMESPACES);
            int asked = random.nextBoolean() ? home : random.nextInt(NAMESPACES);
            int account = random.nextInt(ACCOUNTS);
            int deployment = random.nextBoolean() ? -1 : random.nextInt(ACCOUNTS / 2);
            ObjectNode q = question("access-question/1");
            q.putObject("subject").put("kind", "user").put("name", "system:serviceaccount:vol-" + home + ":sa-" + account);
            boolean has = home == asked && (deployment < 0 || bound(deployment).contains(account));
            return new Object[] {request(q, asked, deployment).toString().getBytes(StandardCharsets.UTF_8), has ? "CONFIRMED" : "DENIED", has && deployment >= 0};
        };
    }

    private void forward() throws Exception {
        int questions = Integer.getInteger("identivyr.scale.forward", 0);
        Supplier<Object[]> next = forwardQuestions(20261224);
        ask("access: one forward question", "/api/v1/admin/access/evaluations", 3, questions, next, a -> a.get("outcome").asString());
    }

    private void inverse() throws Exception {
        int questions = Integer.getInteger("identivyr.scale.inverse", 0);
        Random random = new Random(20261224);
        Supplier<Object[]> next = () -> {
            int namespace = random.nextInt(NAMESPACES);
            int deployment = random.nextBoolean() ? -1 : random.nextInt(ACCOUNTS / 2);
            int has = deployment < 0 ? ACCOUNTS : bound(deployment).size();
            return new Object[] {request(question("inverse-access-question/1"), namespace, deployment).toString().getBytes(StandardCharsets.UTF_8), has + " 0 0 0"};
        };
        ask("access: one inverse question", "/api/v1/admin/access/inverse-evaluations", 2, questions, next, a -> Stream.of("CONFIRMED", "POTENTIAL", "UNKNOWN", "NOT_EVALUATED")
                .map(o -> a.get("counts").get(o).asString()).collect(Collectors.joining(" ")));
    }

    /** As much at once as the core lets in: two evaluations of the identities, and one question about access with others that wait. */
    private void together() throws Exception {
        int times = Integer.getInteger("identivyr.scale.together", 0);
        if (times == 0) {
            return;
        }
        operation("everything at the same time", () -> {
            try (ExecutorService threads = Executors.newFixedThreadPool(4)) {
                List<Future<?>> running = new ArrayList<>();
                for (int t = 0; t < 2; t++) {
                    running.add(threads.submit(() -> {
                        for (int i = 0; i < times; i++) {
                            JsonNode a = timed("identities, one evaluation", "/api/v1/admin/identity/summary", null);
                            if (a != null) {
                                check("identities together", (long) EMPLOYEES, a.get("summary").get("identities").asLong());
                            }
                        }
                        return null;
                    }));
                }
                for (int t = 0; t < 2; t++) {
                    Supplier<Object[]> next = forwardQuestions(t);
                    running.add(threads.submit(() -> {
                        for (int i = 0; i < times; i++) {
                            Object[] q = next.get();
                            JsonNode a = timed("access, one question of two that take turns", "/api/v1/admin/access/evaluations", (byte[]) q[0]);
                            if (a != null) {
                                check("question together", q[1], a.get("outcome").asString());
                            }
                        }
                        return null;
                    }));
                }
                for (Future<?> f : running) {
                    f.get();
                }
            }
        });
    }

    /**
     * The new collection takes the deployments away from everybody. An answer is the one of before or the one of after, and after the first one
     * of after there is none of before. At least one of before must have been seen.
     */
    private void during(ProjectionLab lab) throws Exception {
        if (Integer.getInteger("identivyr.scale.during", 0) == 0) {
            return;
        }
        Prepared p = collection(lab, "watch");
        operation("questions while the cluster is collected and published again", () -> {
            AtomicBoolean end = new AtomicBoolean();
            try (ExecutorService thread = Executors.newSingleThreadExecutor()) {
                Future<Boolean> asking = thread.submit(() -> {
                    Supplier<Object[]> next = forwardQuestions(1, true);
                    boolean before = false;
                    boolean after = false;
                    while (!end.get()) {
                        Object[] q = next.get();
                        JsonNode a = timed("one question", "/api/v1/admin/access/evaluations", (byte[]) q[0]);
                        if (a == null) {
                            continue;
                        }
                        String outcome = a.get("outcome").asString();
                        if ((boolean) q[2]) {
                            count(outcome.equals("CONFIRMED") ? "answer of before" : "answer of after");
                            before |= outcome.equals("CONFIRMED");
                            after |= outcome.equals("DENIED");
                            check("an answer of before or of after, never of before again", true, outcome.equals("DENIED") || outcome.equals("CONFIRMED") && !after);
                        } else {
                            check("a question that the collection does not change", q[1], outcome);
                        }
                    }
                    return before;
                });
                try {
                    check("published", true, deliver(p));
                } finally {
                    end.set(true);
                }
                check("at least one question about what the collection takes away, before it", true, asking.get());
            }
        });
        remove(p);
        Supplier<Object[]> next = forwardQuestions(2, true);
        operation("access: forward, after it", () -> {
            for (int i = 0; i < 5; i++) {
                Object[] q = next.get();
                JsonNode a = timed("one question", "/api/v1/admin/access/evaluations", (byte[]) q[0]);
                count((boolean) q[2] ? "about what the collection took away" : "about what it left");
                check("question after " + i, (boolean) q[2] ? "DENIED" : q[1], a == null ? null : a.get("outcome").asString());
            }
        });
    }

    private void ask(String what, String path, int first, int questions, Supplier<Object[]> next, Function<JsonNode, String> answer) throws Exception {
        if (questions == 0) {
            return;
        }
        for (int i = 0; i < first; i++) {
            admin(path, (byte[]) next.get()[0]); // not counted: the first ones compile
        }
        operation(what, () -> {
            for (int i = 0; i < questions; i++) {
                Object[] q = next.get();
                JsonNode a = timed("one question", path, (byte[]) q[0]);
                if (a != null) {
                    count("answer " + (what.contains("forward") ? answer.apply(a) : "list"));
                    check("question " + i, q[1], answer.apply(a));
                }
            }
        });
    }

    /** The second is the first with one more namespace: the model of the read plane cannot even express it. */
    private void wide(ProjectionLab lab) throws Exception {
        ObjectNode start = (ObjectNode) JSON.readTree(CanonicalJson.write(ObservationWireFormat.encode(lab.run(WIDE_CLUSTER).start())));
        String id = start.get("run").asString();
        HttpResponse<String> r = send(id, HttpRequest.BodyPublishers.ofString(start.toString()));
        count("45 namespaces: " + r.statusCode());
        String other = UUID.randomUUID().toString();
        ArrayNode partitions = (ArrayNode) start.get("boundary").get("partitions");
        partitions.add(JSON.readTree(partitions.get(partitions.size() - 1).toString().replace("vol-44", "vol-45")));
        r = send(other, HttpRequest.BodyPublishers.ofString(start.toString().replace(id, other)));
        count("46 namespaces: " + r.statusCode() + " " + r.body());
        assertThat(partitions.size()).isEqualTo(47);
    }

    private synchronized void check(String what, Object expected, Object found) {
        if (!expected.equals(found)) {
            wrong.add(name + ": " + what + ": " + found + " instead of " + expected);
        }
    }

    // Memory.

    private static List<MemoryPoolMXBean> heapPools() {
        return ManagementFactory.getMemoryPoolMXBeans().stream().filter(p -> p.getType() == MemoryType.HEAP).toList();
    }

    private void watchTheHeap() {
        for (GarbageCollectorMXBean g : ManagementFactory.getGarbageCollectorMXBeans()) {
            ((NotificationEmitter) g).addNotificationListener((n, x) -> {
                if (n.getType().equals(GarbageCollectionNotificationInfo.GARBAGE_COLLECTION_NOTIFICATION)) {
                    heapAfterCollection.accumulateAndGet(GarbageCollectionNotificationInfo.from((CompositeData) n.getUserData()).getGcInfo().getMemoryUsageAfterGc()
                            .entrySet().stream().filter(e -> e.getKey().matches(".*(Gen|Eden|Survivor).*")).mapToLong(e -> e.getValue().getUsed()).sum(), Math::max);
                }
            }, null, null);
        }
    }

    /** Every second, what the processes of PostgreSQL hold and the shared memory: the cache of files, which fills whatever is left, is not in it. */
    private Process watchTheDatabase() throws IOException {
        Process p = new ProcessBuilder("docker", "exec", DB.container().getContainerId(), "sh", "-c",
                "f=/sys/fs/cgroup/memory/memory.stat; [ -e $f ] || f=/sys/fs/cgroup/memory.stat; while sleep 1; do awk '"
                        + "$1==\"total_rss\"||$1==\"anon\"||$1==\"total_shmem\"||$1==\"shmem\"{v[$1]=$2} "
                        + "END{print (\"anon\" in v ? v[\"anon\"]+v[\"shmem\"] : v[\"total_rss\"]+v[\"total_shmem\"])}' $f; done").redirectErrorStream(true).start();
        Thread.ofPlatform().daemon().start(() -> p.inputReader().lines().filter(l -> l.matches("\\d+")).forEach(l -> databaseMemory.accumulateAndGet(Long.parseLong(l), Math::max)));
        return p;
    }

    private synchronized void time(String what, double seconds) {
        times.computeIfAbsent(what, x -> new ArrayList<>()).add(seconds);
    }

    private synchronized void count(String what) {
        outcomes.merge(what, 1, Integer::sum);
    }

    /** Nearest rank: the 95th percentile is a time that was measured. */
    private static Map<String, Object> summary(List<Double> values) {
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
