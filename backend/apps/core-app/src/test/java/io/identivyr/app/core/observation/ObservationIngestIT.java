package io.identivyr.app.core.observation;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.identivyr.app.core.api.CoreApiWitness;
import io.identivyr.app.core.persistence.PlatformTestDatabase;
import io.identivyr.app.core.security.LocalIssuer;
import io.identivyr.observation.CanonicalJson;
import io.identivyr.observation.ConnectorInstanceId;
import io.identivyr.observation.ConsistencyClass;
import io.identivyr.observation.Coverage;
import io.identivyr.observation.CoverageBoundary;
import io.identivyr.observation.CoverageStatus;
import io.identivyr.observation.Cursor;
import io.identivyr.observation.DiscoveryMode;
import io.identivyr.observation.ErrorClass;
import io.identivyr.observation.Facts;
import io.identivyr.observation.ObjectObservation;
import io.identivyr.observation.ObjectType;
import io.identivyr.observation.ObservationBatch;
import io.identivyr.observation.ObservationId;
import io.identivyr.observation.ObservationWireFormat;
import io.identivyr.observation.ObservedType;
import io.identivyr.observation.Problem;
import io.identivyr.observation.RelationshipObservation;
import io.identivyr.observation.RelationshipType;
import io.identivyr.observation.RunCompletion;
import io.identivyr.observation.RunId;
import io.identivyr.observation.RunOutcome;
import io.identivyr.observation.RunStart;
import io.identivyr.observation.SourceLocator;
import io.identivyr.observation.SourceObjectRef;
import io.identivyr.observation.SourceSystemKey;
import io.identivyr.observation.Uncertainty;
import io.identivyr.testsupport.TestPorts;
import io.identivyr.testsupport.TestServicePki;
import io.identivyr.testsupport.TestServicePki.Store;
import io.identivyr.testsupport.TestServicePki.Usage;
import io.identivyr.testsupport.TestServicePki.Validity;
import io.identivyr.testsupport.api.ApiDescription;
import io.identivyr.testsupport.api.ShowsApi;
import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.UncheckedIOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpRequest.BodyPublisher;
import java.net.http.HttpRequest.BodyPublishers;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyStore;
import java.sql.Connection;
import java.sql.SQLException;
import java.sql.Statement;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.Callable;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.regex.Pattern;
import java.util.stream.Stream;
import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.TrustManagerFactory;
import org.junit.jupiter.api.AfterAll;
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
import tools.jackson.databind.json.JsonMapper;

/**
 * Observation ingestion through the core's real mutual-TLS listener and a real platform database
 * (M1.1): run lifecycle, idempotent and conflicting delivery, atomic publication and rollback,
 * versioned facts, absence versus coverage, concurrency, certificate and identity checks, admin
 * credentials refused as service credentials, request limits, secret-value denial, and the runtime
 * role's inability to rewrite history. Requirement and test identifiers:
 * docs/08-engineering/m1.1-traceability.md
 *
 * <p>Each test uses its own source system (one connector instance each), so tests do not share
 * runs or published objects.
 */
@ShowsApi(value = {"PUT /service/v1/observation-runs/{run}",
        "PUT /service/v1/observation-runs/{run}/batches/{sequence}",
        "PUT /service/v1/observation-runs/{run}/completion"},
        also = {"PUT /service/v1/observation-runs/* 4*", "PUT /service/v1/observation-runs/* 503"},
        except = "PUT /service/v1/observation-runs/{run}/*403")
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
@ExtendWith(OutputCaptureExtension.class)
class ObservationIngestIT {

    private static final String CORE = "spiffe://identivyr.lab/core";
    private static final String READ_PLANE = "spiffe://identivyr.lab/read-plane/default";
    private static final String OTHER_READ_PLANE = "spiffe://identivyr.lab/read-plane/other";
    private static final List<String> SOURCES = List.of("hr-happy", "hr-replay", "hr-conflict", "hr-missing",
            "hr-interrupt", "hr-rollback", "hr-concurrent", "hr-race", "hr-absence", "hr-partial", "hr-failed",
            "hr-limits", "hr-secret", "hr-db", "hr-auth", "hr-owner", "hr-fuzzy", "hr-mixed", "hr-consistent",
            "hr-incremental", "hr-scope");
    private static final String OTHER_SOURCE = "hr-other";
    private static final String RUNS = ObservationIngestController.RUNS;
    private static final int MAX_REQUEST_BYTES = 64 * 1024;
    private static final Pattern RESPONSE_BODY = Pattern.compile("|\\{\"(status|error)\":\"[A-Za-z-]+\"\\}");

    private static final ObjectType EMPLOYEE = new ObjectType("hr.employee");
    private static final RelationshipType REPORTS_TO = new RelationshipType("hr.reports-to");
    private static final Instant T0 = Instant.parse("2026-12-01T09:00:00Z");
    private static final Set<String> CLAIMED = Set.of("FULL_DISCOVERY", "INCREMENTAL_DISCOVERY", "CHANGE_BRACKETING",
            "POINT_IN_TIME_READ");

    private static final LocalIssuer ISSUER = new LocalIssuer();
    /** Not the shared one: this core publishes, by its own policy, every received run it finds (ADR-047). Reaped at the end. */
    private static final PlatformTestDatabase DB = PlatformTestDatabase.dedicated();
    private static final Path PKI_DIRECTORY;
    private static final TestServicePki PKI;
    private static final Store SERVER;
    private static final Store CLIENT;
    private static final Store OTHER_CLIENT;

    static {
        try {
            PKI_DIRECTORY = Files.createTempDirectory("identivyr-ingest-pki");
            PKI = TestServicePki.create(PKI_DIRECTORY);
            SERVER = PKI.issue(CORE, Usage.SERVER);
            CLIENT = PKI.issue(READ_PLANE, Usage.CLIENT);
            OTHER_CLIENT = PKI.issue(OTHER_READ_PLANE, Usage.CLIENT);
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }

    private static final int METRICS_PORT = TestPorts.reserve();

    private final Map<Store, HttpClient> clients = new HashMap<>();

    @Autowired
    private ObservationIngestListener listener;

    @Value("${local.server.port}")
    private int adminPort;

    @DynamicPropertySource
    static void configure(DynamicPropertyRegistry registry) {
        DB.register(registry);
        registry.add("identivyr.security.admin-oidc.issuer-uri", ISSUER::issuer);
        registry.add("identivyr.security.admin-oidc.jwk-set-uri", ISSUER::jwkSetUri);
        String p = "identivyr.observation-ingest.";
        registry.add(p + "enabled", () -> "true");
        registry.add("identivyr.metrics.port", () -> METRICS_PORT);
        registry.add(p + "port", () -> "0");
        registry.add(p + "keystore", () -> SERVER.path().toString());
        registry.add(p + "keystore-password", SERVER::passwordText);
        registry.add(p + "truststore", () -> PKI.truststore().path().toString());
        registry.add(p + "truststore-password", () -> PKI.truststore().passwordText());
        registry.add(p + "max-request-bytes", () -> Integer.toString(MAX_REQUEST_BYTES));
        registry.add(p + "abandon-open-runs-after", () -> "3s");
        registry.add("identivyr.observation-publication.retry-pause", () -> "1s");
        registry.add(p + "clients[0].identity", () -> READ_PLANE);
        for (int i = 0; i < SOURCES.size(); i++) {
            String source = SOURCES.get(i);
            hrPolicy(p + "clients[0].connector-instances[" + i + "].", source).forEach((k, v) -> registry.add(k, () -> v));
        }
        registry.add(p + "clients[1].identity", () -> OTHER_READ_PLANE);
        hrPolicy(p + "clients[1].connector-instances[0].", OTHER_SOURCE).forEach((k, v) -> registry.add(k, () -> v));
    }

    /** The core's policy for an HR test instance: the whole source, both types, every claim the tests make. */
    static Map<String, String> hrPolicy(String prefix, String source) {
        Map<String, String> m = new java.util.LinkedHashMap<>();
        m.put(prefix + "id", instance(source));
        m.put(prefix + "source", source);
        m.put(prefix + "connector-type", "hr-csv");
        m.put(prefix + "modes", "FULL,INCREMENTAL");
        m.put(prefix + "grants[0].partitions", "source");
        m.put(prefix + "grants[0].object-types", EMPLOYEE.value());
        m.put(prefix + "grants[0].relationship-types", REPORTS_TO.value());
        m.put(prefix + "consistency", "POINT_IN_TIME,BRACKETED");
        m.put(prefix + "capabilities", String.join(",", CLAIMED));
        return m;
    }

    @AfterAll
    static void cleanUp() throws IOException {
        ISSUER.close();
        try (Stream<Path> files = Files.walk(PKI_DIRECTORY)) {
            for (Path file : files.sorted(Comparator.reverseOrder()).toList()) {
                Files.deleteIfExists(file);
            }
        }
    }

    // --- Publication, versions, provenance --------------------------------------------------------

    @Test
    @DisplayName("SR-011/SR-013: a delivered run is published atomically as versioned, provenance-carrying observations")
    void runIsPublishedAsVersionedObservations() throws Exception {
        String source = "hr-happy";
        RunId first = RunId.random();
        // Each has a time and a place of its own, so that no other value can pass for them.
        Instant adaAt = T0.plusMillis(1_001);
        Instant relationshipAt = T0.plusMillis(2_002);
        var ada = new ObjectObservation(ObservationId.random(), SourceObjectRef.of(source, EMPLOYEE.value(), "E1"),
                Facts.of(Map.of("display_name", "Ada Example", "employment_status", "active")),
                new SourceLocator("employees.csv:line-2"), adaAt, Set.of());
        var bob = employee(source, "E2", "Bob Example");
        var reportsTo = new RelationshipObservation(ObservationId.random(), REPORTS_TO, SourceObjectRef.of(source, EMPLOYEE.value(), "E2"),
                SourceObjectRef.of(source, EMPLOYEE.value(), "E1"), new SourceLocator("employees.csv:line-3"), relationshipAt, Set.of());
        deliver(source, first, List.of(batch(first, 0, List.of(ada, bob), List.of()),
                batch(first, 1, List.of(), List.of(reportsTo))), CoverageStatus.COMPLETE, 0);

        assertThat(sql("SELECT status || ' ' || outcome || ' ' || consistency || ' ' || delivered_by || ' ' || connector_instance"
                + " || ' ' || connector_type || ' ' || connector_version FROM identivyr.observation_run WHERE run_id = '" + first + "'"))
                .isEqualTo("PUBLISHED COMPLETE BRACKETED " + READ_PLANE + " " + instance(source) + " hr-csv 0.1.0");
        assertThat(sql("SELECT string_agg(native_id || ':' || presence || ':' || current_version, ',' ORDER BY native_id)"
                + " FROM identivyr.source_object WHERE source_system = '" + source + "'"))
                .isEqualTo("E1:OBSERVED:1,E2:OBSERVED:1");
        assertThat(sql("SELECT count(*) FROM identivyr.source_relationship WHERE source_system = '" + source + "'")).isEqualTo("1");
        // Provenance: each version points at the run and the observation that produced it.
        assertThat(sql("SELECT v.observation_id FROM identivyr.source_object_version v JOIN identivyr.source_object o"
                + " USING (object_id) WHERE o.source_system = '" + source + "' AND o.native_id = 'E1'"))
                .isEqualTo(ada.id().value().toString());
        // DR-004, DR-005, FR-011: where in the source it was read, and when, as the connector said it.
        assertThat(sql("SELECT locator FROM identivyr.object_observation WHERE observation_id = '" + ada.id().value() + "'"))
                .isEqualTo("employees.csv:line-2");
        assertThat(sql("SELECT locator FROM identivyr.relationship_observation WHERE observation_id = '" + reportsTo.id().value() + "'"))
                .isEqualTo("employees.csv:line-3");
        assertThat(sql("SELECT count(*) FROM identivyr.object_observation WHERE observation_id = '" + ada.id().value()
                + "' AND observed_at = '" + adaAt + "'")).as("time of the object's observation").isEqualTo("1");
        assertThat(sql("SELECT count(*) FROM identivyr.relationship_observation WHERE observation_id = '" + reportsTo.id().value()
                + "' AND observed_at = '" + relationshipAt + "'")).as("time of the relationship's observation").isEqualTo("1");
        assertThat(sql("SELECT count(*) FROM identivyr.source_object o JOIN identivyr.source_object_version v USING (object_id)"
                + " WHERE o.source_system = '" + source + "' AND o.native_id = 'E1' AND o.first_observed_at = '" + adaAt
                + "' AND o.last_observed_at = '" + adaAt + "' AND v.observed_at = '" + adaAt + "'")).as("time of the published object").isEqualTo("1");
        assertThat(sql("SELECT count(*) FROM identivyr.source_relationship WHERE source_system = '" + source + "' AND first_observed_at = '"
                + relationshipAt + "' AND last_observed_at = '" + relationshipAt + "'")).as("time of the published relationship").isEqualTo("1");

        RunId second = RunId.random();
        var bobRenamed = employee(source, "E2", "Bob Renamed");
        deliver(source, second, List.of(batch(second, 0, List.of(employee(source, "E1", "Ada Example"), bobRenamed),
                List.of(reportsTo(source, "E2", "E1")))), CoverageStatus.COMPLETE, 0);

        // Unchanged facts add no version; changed facts add one and keep the old one (no overwrite).
        assertThat(sql("SELECT string_agg(native_id || ':' || current_version, ',' ORDER BY native_id)"
                + " FROM identivyr.source_object WHERE source_system = '" + source + "'")).isEqualTo("E1:1,E2:2");
        assertThat(sql("SELECT string_agg(v.version || '=' || (v.facts->>'display_name') || '@' || (v.run_id = '" + second
                + "'), ',' ORDER BY v.version) FROM identivyr.source_object_version v JOIN identivyr.source_object o USING (object_id)"
                + " WHERE o.source_system = '" + source + "' AND o.native_id = 'E2'"))
                .isEqualTo("1=Bob Example@false,2=Bob Renamed@true");
        assertThat(sql("SELECT first_run_id || ' ' || last_run_id FROM identivyr.source_object"
                + " WHERE source_system = '" + source + "' AND native_id = 'E1'")).isEqualTo(first + " " + second);
        // Observations are separate from what is published: both runs' observations are kept.
        assertThat(sql("SELECT count(*) FROM identivyr.object_observation WHERE source_system = '" + source + "'")).isEqualTo("4");
    }

    @Test
    @DisplayName("SR-016: repeated start, batch and completion deliveries are idempotent")
    void repeatedDeliveryIsIdempotent() throws Exception {
        String source = "hr-replay";
        RunId run = RunId.random();
        String start = json(start(run, source));
        String batch = json(batch(run, 0, List.of(employee(source, "E1", "Ada Example")), List.of()));
        String completion = json(completion(run, 1, 1, 0, CoverageStatus.COMPLETE, 0));

        assertResponse(put(CLIENT, RUNS + "/" + run, start), 201, "{\"status\":\"created\"}");
        assertResponse(put(CLIENT, RUNS + "/" + run, start), 200, "{\"status\":\"duplicate\"}");
        assertResponse(put(CLIENT, RUNS + "/" + run + "/batches/0", batch), 201, "{\"status\":\"created\"}");
        // Same content, different formatting: recognised by the digest of its canonical form.
        assertResponse(put(CLIENT, RUNS + "/" + run + "/batches/0", " " + batch + "\n"), 200, "{\"status\":\"duplicate\"}");
        assertResponse(put(CLIENT, RUNS + "/" + run + "/completion", completion), 202, "{\"status\":\"COMPLETING\"}");
        assertResponse(settled(run, completion), 200, "{\"status\":\"PUBLISHED\"}");
        assertResponse(put(CLIENT, RUNS + "/" + run + "/completion", completion), 200, "{\"status\":\"PUBLISHED\"}");
        assertResponse(put(CLIENT, RUNS + "/" + run + "/batches/0", batch), 200, "{\"status\":\"duplicate\"}");

        assertThat(sql("SELECT count(*) FROM identivyr.object_observation WHERE run_id = '" + run + "'")).isEqualTo("1");
        assertThat(sql("SELECT count(*) FROM identivyr.source_object_version v JOIN identivyr.source_object o USING (object_id)"
                + " WHERE o.source_system = '" + source + "'")).isEqualTo("1");
    }

    @Test
    @DisplayName("SR-016: a redelivery with different content is a conflict, never a silent overwrite")
    void conflictingRedeliveryIsRejected() throws Exception {
        String source = "hr-conflict";
        RunId run = RunId.random();
        RunStart start = start(run, source);
        assertResponse(put(CLIENT, RUNS + "/" + run, json(start)), 201, "{\"status\":\"created\"}");
        RunStart restated = new RunStart(run, start.source(), start.instance(), start.connectorType(), start.connectorVersion(),
                start.mode(), start.fromCursor(), start.boundary(), start.capabilities(), T0.plusSeconds(1));
        assertResponse(put(CLIENT, RUNS + "/" + run, json(restated)), 409, "{\"error\":\"run-conflict\"}");

        put(CLIENT, RUNS + "/" + run + "/batches/0", json(batch(run, 0, List.of(employee(source, "E1", "Ada Example")), List.of())));
        var conflicting = put(CLIENT, RUNS + "/" + run + "/batches/0",
                json(batch(run, 0, List.of(employee(source, "E1", "Eve Example")), List.of())));
        assertResponse(conflicting, 409, "{\"error\":\"batch-conflict\"}");
        assertThat(sql("SELECT string_agg(facts->>'display_name', ',') FROM identivyr.object_observation WHERE run_id = '" + run + "'"))
                .isEqualTo("Ada Example");
    }

    @Test
    @DisplayName("SR-016: a run is not published until every batch and count it announces has arrived")
    void completionRequiresEveryBatch() throws Exception {
        String source = "hr-missing";
        RunId run = RunId.random();
        put(CLIENT, RUNS + "/" + run, json(start(run, source)));
        put(CLIENT, RUNS + "/" + run + "/batches/1", json(batch(run, 1, List.of(employee(source, "E1", "Ada Example")), List.of())));

        assertResponse(put(CLIENT, RUNS + "/" + run + "/completion", json(completion(run, 2, 2, 0, CoverageStatus.COMPLETE, 0))),
                409, "{\"error\":\"batches-missing\"}");
        put(CLIENT, RUNS + "/" + run + "/batches/0", json(batch(run, 0, List.of(employee(source, "E2", "Bob Example")), List.of())));
        assertResponse(put(CLIENT, RUNS + "/" + run + "/completion", json(completion(run, 2, 3, 0, CoverageStatus.COMPLETE, 0))),
                409, "{\"error\":\"counts-mismatch\"}");

        assertThat(sql("SELECT status FROM identivyr.observation_run WHERE run_id = '" + run + "'")).isEqualTo("OPEN");
        assertThat(published(source)).isEqualTo("0");
        assertResponse(settled(run, json(completion(run, 2, 2, 0, CoverageStatus.COMPLETE, 0))),
                200, "{\"status\":\"PUBLISHED\"}");
        assertThat(published(source)).isEqualTo("2");
    }

    @Test
    @DisplayName("SR-016: an interrupted run publishes nothing, blocks its source while fresh, and is abandoned when stale")
    void interruptedRunIsAbandonedNotPublished() throws Exception {
        String source = "hr-interrupt";
        RunId interrupted = RunId.random();
        put(CLIENT, RUNS + "/" + interrupted, json(start(interrupted, source)));
        put(CLIENT, RUNS + "/" + interrupted + "/batches/0",
                json(batch(interrupted, 0, List.of(employee(source, "E1", "Ada Example")), List.of())));
        RunId next = RunId.random();

        assertResponse(put(CLIENT, RUNS + "/" + next, json(start(next, source))), 409, "{\"error\":\"run-in-progress\"}");
        assertThat(published(source)).isEqualTo("0");

        Thread.sleep(3_500);
        assertResponse(put(CLIENT, RUNS + "/" + next, json(start(next, source))), 201, "{\"status\":\"created\"}");
        assertThat(sql("SELECT status || ':' || close_reason || ':' || (closed_by IS NULL) || ':' || (close_event_id IS NULL)"
                + " FROM identivyr.observation_run WHERE run_id = '" + interrupted + "'")).isEqualTo("ABANDONED:STALE:true:true");
        // History is kept: what the abandoned run staged is still there, unpublished.
        assertThat(sql("SELECT count(*) FROM identivyr.object_observation WHERE run_id = '" + interrupted + "'")).isEqualTo("1");
        assertResponse(put(CLIENT, RUNS + "/" + interrupted + "/batches/1",
                json(batch(interrupted, 1, List.of(employee(source, "E2", "Bob Example")), List.of()))), 409, "{\"error\":\"run-closed\"}");
        assertResponse(put(CLIENT, RUNS + "/" + interrupted + "/completion",
                json(completion(interrupted, 1, 1, 0, CoverageStatus.COMPLETE, 0))), 409, "{\"error\":\"run-closed\"}");
        assertThat(published(source)).isEqualTo("0");
    }

    @Test
    @DisplayName("SR-016: a publication that fails part-way is rolled back entirely and tried again by the core")
    void failedPublicationRollsBack(CapturedOutput output) throws Exception {
        String source = "hr-rollback";
        RunId run = RunId.random();
        put(CLIENT, RUNS + "/" + run, json(start(run, source)));
        put(CLIENT, RUNS + "/" + run + "/batches/0", json(batch(run, 0,
                List.of(employee(source, "E1", "Ada Example"), employee(source, "E2", "Bob Example")), List.of())));
        String completion = json(completion(run, 1, 2, 0, CoverageStatus.COMPLETE, 0));

        DB.superuser("REVOKE INSERT ON identivyr.source_object_version FROM identivyr_app");
        try {
            assertResponse(put(CLIENT, RUNS + "/" + run + "/completion", completion), 202, "{\"status\":\"COMPLETING\"}");
            for (int i = 0; i < 100 && !output.getAll().contains("Observation run " + run + " was not published by attempt 1 of 3"); i++) {
                Thread.sleep(50);
            }
            assertThat(output.getAll()).contains("Observation run " + run + " was not published by attempt 1 of 3");
            assertThat(published(source)).isEqualTo("0");
            assertThat(sql("SELECT status FROM identivyr.observation_run WHERE run_id = '" + run + "'")).isEqualTo("COMPLETING");
            assertThat(sql("SELECT count(*) FROM identivyr.observation_coverage WHERE run_id = '" + run + "'")).isEqualTo("0");
        } finally {
            DB.superuser("GRANT INSERT ON identivyr.source_object_version TO identivyr_app");
        }
        // The core tries again by itself; the read plane only asks.
        assertResponse(settled(run, completion), 200, "{\"status\":\"PUBLISHED\"}");
        assertThat(published(source)).isEqualTo("2");
    }

    // --- Concurrency ------------------------------------------------------------------------------

    @Test
    @DisplayName("SR-016: concurrent deliveries of one batch store it once")
    void concurrentDuplicateBatchesAreStoredOnce() throws Exception {
        String source = "hr-concurrent";
        RunId run = RunId.random();
        put(CLIENT, RUNS + "/" + run, json(start(run, source)));
        String batch = json(batch(run, 0, List.of(employee(source, "E1", "Ada Example")), List.of()));

        List<Integer> statuses = concurrently(8, () -> put(CLIENT, RUNS + "/" + run + "/batches/0", batch).statusCode());

        assertThat(statuses).containsOnly(201, 200).filteredOn(s -> s == 201).hasSize(1);
        assertThat(sql("SELECT count(*) FROM identivyr.observation_batch WHERE run_id = '" + run + "'")).isEqualTo("1");
        assertThat(sql("SELECT count(*) FROM identivyr.object_observation WHERE run_id = '" + run + "'")).isEqualTo("1");
    }

    @Test
    @DisplayName("SR-016: concurrent runs of one source are refused: a single writer per source system")
    void concurrentStartsForOneSourceOpenOneRun() throws Exception {
        String source = "hr-race";
        List<Integer> statuses = concurrently(6, () -> {
            RunId run = RunId.random();
            return put(CLIENT, RUNS + "/" + run, json(start(run, source))).statusCode();
        });

        assertThat(statuses).containsOnly(201, 409).filteredOn(s -> s == 201).hasSize(1);
        assertThat(sql("SELECT count(*) FROM identivyr.observation_run WHERE source_system = '" + source + "' AND status = 'OPEN'"))
                .isEqualTo("1");
    }

    // --- Coverage versus absence ------------------------------------------------------------------

    @Test
    @DisplayName("SR-013: only a complete full run marks unseen objects, and only as not observed; nothing is deleted")
    void absenceOnlyFromCompleteFullRuns() throws Exception {
        String source = "hr-absence";
        RunId first = RunId.random();
        deliver(source, first, List.of(batch(first, 0, List.of(employee(source, "E1", "Ada Example"),
                employee(source, "E2", "Bob Example")), List.of(reportsTo(source, "E2", "E1")))), CoverageStatus.COMPLETE, 0);
        RunId second = RunId.random();
        deliver(source, second, List.of(batch(second, 0, List.of(employee(source, "E1", "Ada Example")), List.of())),
                CoverageStatus.COMPLETE, 0);

        assertThat(presence(source)).isEqualTo("E1:OBSERVED:" + second + ",E2:NOT_OBSERVED_IN_COMPLETE_RUN:" + second);
        assertThat(sql("SELECT presence FROM identivyr.source_relationship WHERE source_system = '" + source + "'"))
                .isEqualTo("NOT_OBSERVED_IN_COMPLETE_RUN");
        assertThat(sql("SELECT count(*) FROM identivyr.source_object_version v JOIN identivyr.source_object o USING (object_id)"
                + " WHERE o.source_system = '" + source + "' AND o.native_id = 'E2'")).isEqualTo("1");

        RunId third = RunId.random();
        deliver(source, third, List.of(batch(third, 0, List.of(employee(source, "E1", "Ada Example"),
                employee(source, "E2", "Bob Example")), List.of())), CoverageStatus.COMPLETE, 0);
        assertThat(presence(source)).isEqualTo("E1:OBSERVED:" + third + ",E2:OBSERVED:" + third);
    }

    @Test
    @DisplayName("SR-013: a partial run publishes what it saw and concludes nothing from what it did not see")
    void partialRunImpliesNoAbsence() throws Exception {
        String source = "hr-partial";
        RunId first = RunId.random();
        deliver(source, first, List.of(batch(first, 0, List.of(employee(source, "E1", "Ada Example"),
                employee(source, "E2", "Bob Example")), List.of())), CoverageStatus.COMPLETE, 0);
        RunId second = RunId.random();
        deliver(source, second, List.of(batch(second, 0, List.of(employee(source, "E1", "Ada Renamed")), List.of())),
                CoverageStatus.PARTIAL, 1);

        assertThat(sql("SELECT status || ' ' || outcome FROM identivyr.observation_run WHERE run_id = '" + second + "'"))
                .isEqualTo("PUBLISHED PARTIAL");
        assertThat(presence(source)).isEqualTo("E1:OBSERVED:" + second + ",E2:OBSERVED:" + first);
        assertThat(sql("SELECT status || ':' || observed || ':' || rejected FROM identivyr.observation_coverage"
                + " WHERE run_id = '" + second + "' AND observed_type = 'hr.employee'")).isEqualTo("PARTIAL:1:1");
        assertThat(sql("SELECT error_class || ':' || code || ':' || occurrences FROM identivyr.observation_problem"
                + " WHERE run_id = '" + second + "'")).isEqualTo("INVALID_SOURCE_DATA:hr.invalid-record:1");
    }

    @Test
    @DisplayName("SR-013: a failed discovery publishes nothing and is no evidence that anything disappeared")
    void failedRunPublishesNothing() throws Exception {
        String source = "hr-failed";
        RunId first = RunId.random();
        deliver(source, first, List.of(batch(first, 0, List.of(employee(source, "E1", "Ada Example")), List.of())),
                CoverageStatus.COMPLETE, 0);
        RunId failed = RunId.random();
        put(CLIENT, RUNS + "/" + failed, json(start(failed, source)));
        List<Coverage> coverage = List.of(cov(EMPLOYEE, CoverageStatus.FAILED, 0, 0),
                cov(REPORTS_TO, CoverageStatus.FAILED, 0, 0));
        RunCompletion completion = new RunCompletion(failed, RunOutcome.of(coverage), ConsistencyClass.FUZZY, 0, 0, 0, coverage,
                List.of(Problem.general(ErrorClass.UNAVAILABLE, "hr.source-unavailable")), Optional.empty(), Optional.empty(),
                Optional.empty(), T0.plusSeconds(60));

        assertResponse(put(CLIENT, RUNS + "/" + failed + "/completion", json(completion)), 201, "{\"status\":\"FAILED\"}");
        assertThat(sql("SELECT status || ' ' || outcome FROM identivyr.observation_run WHERE run_id = '" + failed + "'"))
                .isEqualTo("FAILED FAILED");
        assertThat(presence(source)).isEqualTo("E1:OBSERVED:" + first);
    }

    @Test
    @DisplayName("R01: a complete full run with fuzzy consistency keeps what it saw, with its uncertainty, and concludes no absence")
    void completeFuzzyRunImpliesNoAbsence(CapturedOutput output) throws Exception {
        String source = "hr-fuzzy";
        RunId first = RunId.random();
        deliver(source, first, List.of(batch(first, 0, List.of(employee(source, "E1", "Ada Example"),
                employee(source, "E2", "Bob Example")), List.of(reportsTo(source, "E2", "E1")))), CoverageStatus.COMPLETE, 0);
        RunId fuzzy = RunId.random();
        ObjectObservation ada = employee(source, "E1", "Ada Renamed", Set.of(Uncertainty.CONCURRENT_CHANGE_POSSIBLE));
        deliver(start(fuzzy, source), List.of(batch(fuzzy, 0, List.of(ada), List.of())), completion(fuzzy,
                ConsistencyClass.FUZZY, 1, List.of(cov(EMPLOYEE, CoverageStatus.COMPLETE, 1, 0),
                        cov(REPORTS_TO, CoverageStatus.COMPLETE, 0, 0)), Optional.empty()));

        assertThat(runSummary(fuzzy)).isEqualTo("PUBLISHED FULL COMPLETE FUZZY");
        // Nothing unseen is classified as not observed: neither the object nor the relationship.
        assertThat(presence(source)).isEqualTo("E1:OBSERVED:" + fuzzy + ",E2:OBSERVED:" + first);
        assertThat(relationshipPresence(source)).isEqualTo("E2>E1:OBSERVED:" + first);
        // What the run did see is kept: a new fact version, its uncertainty and its provenance.
        assertThat(sql("SELECT current_version || ':' || last_run_id FROM identivyr.source_object"
                + " WHERE source_system = '" + source + "' AND native_id = 'E1'")).isEqualTo("2:" + fuzzy);
        assertThat(sql("SELECT array_to_string(uncertainties, ',') || ':' || run_id FROM identivyr.object_observation"
                + " WHERE observation_id = '" + ada.id().value() + "'")).isEqualTo("CONCURRENT_CHANGE_POSSIBLE:" + fuzzy);
        assertThat(output.getOut()).contains("Observation run " + fuzzy + " PUBLISHED").contains("negative observations insufficient-consistency");
    }

    @Test
    @DisplayName("R01: a partial run concludes no absence, even for a type it covered completely (objects and relationships)")
    void mixedCoveragePartialRunImpliesNoAbsence() throws Exception {
        String source = "hr-mixed";
        RunId first = RunId.random();
        deliver(source, first, List.of(batch(first, 0, List.of(employee(source, "E1", "Ada Example"),
                employee(source, "E2", "Bob Example")), List.of(reportsTo(source, "E2", "E1")))), CoverageStatus.COMPLETE, 0);

        // Employees partial, reporting lines complete (and empty).
        RunId second = RunId.random();
        deliver(source, second, List.of(batch(second, 0, List.of(employee(source, "E1", "Ada Example")), List.of())),
                CoverageStatus.PARTIAL, 1);
        assertThat(runSummary(second)).isEqualTo("PUBLISHED FULL PARTIAL BRACKETED");
        assertThat(sql("SELECT string_agg(observed_type || '=' || status, ',' ORDER BY observed_type)"
                + " FROM identivyr.observation_coverage WHERE run_id = '" + second + "'"))
                .isEqualTo("hr.employee=PARTIAL,hr.reports-to=COMPLETE");
        assertThat(presence(source)).isEqualTo("E1:OBSERVED:" + second + ",E2:OBSERVED:" + first);
        assertThat(relationshipPresence(source)).isEqualTo("E2>E1:OBSERVED:" + first);

        // Employees complete, reporting lines partial.
        RunId third = RunId.random();
        deliver(start(third, source), List.of(batch(third, 0, List.of(employee(source, "E1", "Ada Example")), List.of())),
                completion(third, ConsistencyClass.BRACKETED, 1, List.of(cov(EMPLOYEE, CoverageStatus.COMPLETE, 1, 0),
                        cov(REPORTS_TO, CoverageStatus.PARTIAL, 0, 1)), Optional.empty()));
        assertThat(runSummary(third)).isEqualTo("PUBLISHED FULL PARTIAL BRACKETED");
        assertThat(presence(source)).isEqualTo("E1:OBSERVED:" + third + ",E2:OBSERVED:" + first);
        assertThat(relationshipPresence(source)).isEqualTo("E2>E1:OBSERVED:" + first);
    }

    @Test
    @DisplayName("R01: complete full point-in-time and bracketed runs mark unseen objects and relationships as not observed, never deleted")
    void completeConsistentFullRunsMarkNotObserved() throws Exception {
        String source = "hr-consistent";
        RunId first = RunId.random();
        deliver(source, first, List.of(batch(first, 0, List.of(employee(source, "E1", "Ada Example"),
                employee(source, "E2", "Bob Example"), employee(source, "E3", "Cy Example")),
                List.of(reportsTo(source, "E2", "E1"), reportsTo(source, "E3", "E1")))), CoverageStatus.COMPLETE, 0);

        RunId pointInTime = RunId.random();
        deliver(start(pointInTime, source), List.of(batch(pointInTime, 0, List.of(employee(source, "E1", "Ada Example"),
                employee(source, "E2", "Bob Example")), List.of(reportsTo(source, "E2", "E1")))), completion(pointInTime,
                ConsistencyClass.POINT_IN_TIME, 1, List.of(cov(EMPLOYEE, CoverageStatus.COMPLETE, 2, 0),
                        cov(REPORTS_TO, CoverageStatus.COMPLETE, 1, 0)), Optional.empty()));
        assertThat(runSummary(pointInTime)).isEqualTo("PUBLISHED FULL COMPLETE POINT_IN_TIME");
        assertThat(presence(source)).isEqualTo("E1:OBSERVED:" + pointInTime + ",E2:OBSERVED:" + pointInTime
                + ",E3:NOT_OBSERVED_IN_COMPLETE_RUN:" + pointInTime);
        assertThat(relationshipPresence(source)).isEqualTo("E2>E1:OBSERVED:" + pointInTime
                + ",E3>E1:NOT_OBSERVED_IN_COMPLETE_RUN:" + pointInTime);

        RunId bracketed = RunId.random();
        deliver(source, bracketed, List.of(batch(bracketed, 0, List.of(employee(source, "E1", "Ada Example")), List.of())),
                CoverageStatus.COMPLETE, 0);
        // A later run does not take over an earlier "not observed": E3 keeps the run that first missed it.
        assertThat(presence(source)).isEqualTo("E1:OBSERVED:" + bracketed + ",E2:NOT_OBSERVED_IN_COMPLETE_RUN:" + bracketed
                + ",E3:NOT_OBSERVED_IN_COMPLETE_RUN:" + pointInTime);
        assertThat(relationshipPresence(source)).isEqualTo("E2>E1:NOT_OBSERVED_IN_COMPLETE_RUN:" + bracketed
                + ",E3>E1:NOT_OBSERVED_IN_COMPLETE_RUN:" + pointInTime);
        // Nothing is deleted: every object keeps its identity, its versions and its last observation.
        assertThat(sql("SELECT string_agg(native_id || ':' || current_version || ':' || last_run_id, ',' ORDER BY native_id)"
                + " FROM identivyr.source_object WHERE source_system = '" + source + "'"))
                .isEqualTo("E1:1:" + bracketed + ",E2:1:" + pointInTime + ",E3:1:" + first);

        RunId again = RunId.random();
        deliver(source, again, List.of(batch(again, 0, List.of(employee(source, "E1", "Ada Example"),
                employee(source, "E2", "Bob Example"), employee(source, "E3", "Cy Example")),
                List.of(reportsTo(source, "E2", "E1"), reportsTo(source, "E3", "E1")))), CoverageStatus.COMPLETE, 0);
        assertThat(presence(source)).isEqualTo("E1:OBSERVED:" + again + ",E2:OBSERVED:" + again + ",E3:OBSERVED:" + again);
        assertThat(relationshipPresence(source)).isEqualTo("E2>E1:OBSERVED:" + again + ",E3>E1:OBSERVED:" + again);
    }

    @Test
    @DisplayName("R01: a complete incremental run publishes its changes and concludes no absence")
    void incrementalRunImpliesNoAbsence() throws Exception {
        String source = "hr-incremental";
        RunId first = RunId.random();
        deliver(source, first, List.of(batch(first, 0, List.of(employee(source, "E1", "Ada Example"),
                employee(source, "E2", "Bob Example")), List.of(reportsTo(source, "E2", "E1")))), CoverageStatus.COMPLETE, 0);
        RunId incremental = RunId.random();
        deliver(start(incremental, source, DiscoveryMode.INCREMENTAL, Optional.of(new Cursor("usn=100")), List.of(EMPLOYEE, REPORTS_TO)),
                List.of(batch(incremental, 0, List.of(employee(source, "E1", "Ada Renamed")), List.of())),
                completion(incremental, ConsistencyClass.BRACKETED, 1, List.of(cov(EMPLOYEE, CoverageStatus.COMPLETE, 1, 0),
                        cov(REPORTS_TO, CoverageStatus.COMPLETE, 0, 0)), Optional.of(new Cursor("usn=120"))));

        assertThat(runSummary(incremental)).isEqualTo("PUBLISHED INCREMENTAL COMPLETE BRACKETED");
        assertThat(presence(source)).isEqualTo("E1:OBSERVED:" + incremental + ",E2:OBSERVED:" + first);
        assertThat(relationshipPresence(source)).isEqualTo("E2>E1:OBSERVED:" + first);
        assertThat(sql("SELECT current_version FROM identivyr.source_object WHERE source_system = '" + source
                + "' AND native_id = 'E1'")).isEqualTo("2");
    }

    @Test
    @DisplayName("R02: absence is concluded only against what a run of the same instance and an equivalent scope observed")
    void absenceRequiresAnEquivalentScope() throws Exception {
        String source = "hr-scope";
        RunId first = RunId.random();
        deliver(source, first, List.of(batch(first, 0, List.of(employee(source, "E1", "Ada Example"),
                employee(source, "E2", "Bob Example")), List.of(reportsTo(source, "E2", "E1")))), CoverageStatus.COMPLETE, 0);

        // A complete, bracketed full run of a narrower scope: E2 was last observed under another scope.
        RunId narrower = RunId.random();
        deliver(start(narrower, source, DiscoveryMode.FULL, Optional.empty(), List.of(EMPLOYEE)),
                List.of(batch(narrower, 0, List.of(employee(source, "E1", "Ada Example")), List.of())),
                completion(narrower, ConsistencyClass.BRACKETED, 1, List.of(cov(EMPLOYEE, CoverageStatus.COMPLETE, 1, 0)),
                        Optional.empty()));
        assertThat(runSummary(narrower)).isEqualTo("PUBLISHED FULL COMPLETE BRACKETED");
        assertThat(presence(source)).isEqualTo("E1:OBSERVED:" + narrower + ",E2:OBSERVED:" + first);
        assertThat(relationshipPresence(source)).isEqualTo("E2>E1:OBSERVED:" + first);

        // A complete, bracketed full run of the original scope does.
        RunId same = RunId.random();
        deliver(source, same, List.of(batch(same, 0, List.of(employee(source, "E1", "Ada Example")), List.of())),
                CoverageStatus.COMPLETE, 0);
        assertThat(presence(source)).isEqualTo("E1:OBSERVED:" + same + ",E2:NOT_OBSERVED_IN_COMPLETE_RUN:" + same);
        assertThat(relationshipPresence(source)).isEqualTo("E2>E1:NOT_OBSERVED_IN_COMPLETE_RUN:" + same);
    }

    // --- Transport authentication (mTLS, service identity) ----------------------------------------

    @Test
    @DisplayName("SR-015: without a client certificate the TLS handshake fails")
    void clientCertificateIsRequired() {
        assertThatThrownBy(() -> put(null, RUNS + "/" + RunId.random(), "{}")).isInstanceOf(IOException.class);
    }

    @Test
    @DisplayName("SR-015: expired, not yet valid and untrusted client certificates fail the handshake")
    void invalidClientCertificatesFailTheHandshake() throws Exception {
        for (Store certificate : List.of(PKI.issue(READ_PLANE, Usage.CLIENT, Validity.EXPIRED, true),
                PKI.issue(READ_PLANE, Usage.CLIENT, Validity.NOT_YET_VALID, true),
                PKI.issue(READ_PLANE, Usage.CLIENT, Validity.VALID, false))) {
            RunId run = RunId.random();
            assertThatThrownBy(() -> put(certificate, RUNS + "/" + run, json(start(run, "hr-auth")))).isInstanceOf(IOException.class);
        }
        assertThat(sql("SELECT count(*) FROM identivyr.observation_run WHERE source_system = 'hr-auth'")).isEqualTo("0");
    }

    @Test
    @DisplayName("SR-015: a certificate issued for server authentication is not accepted as a client certificate")
    void serverCertificateIsNotAClientCertificate() throws Exception {
        Store serverUsage = PKI.issue(READ_PLANE, Usage.SERVER);
        RunId run = RunId.random();
        assertThatThrownBy(() -> put(serverUsage, RUNS + "/" + run, json(start(run, "hr-auth")))).isInstanceOf(IOException.class);
    }

    @Test
    @DisplayName("SR-015: a trusted certificate with another identity, or with none, is not authenticated")
    void wrongOrMissingIdentityIsUnauthorized() throws Exception {
        for (Store certificate : List.of(PKI.issue("spiffe://identivyr.lab/read-plane/rogue", Usage.CLIENT),
                PKI.issue(null, Usage.CLIENT), PKI.issue("spiffe://identivyr.lab/read-plane/default/extra", Usage.CLIENT))) {
            RunId run = RunId.random();
            for (String path : List.of(RUNS + "/" + run, RUNS + "/" + run + "/batches/0", RUNS + "/" + run + "/completion")) {
                assertResponse(put(certificate, path, json(start(run, "hr-auth"))), 401, "");
            }
        }
        assertThat(sql("SELECT count(*) FROM identivyr.observation_run WHERE source_system = 'hr-auth'")).isEqualTo("0");
    }

    @Test
    @DisplayName("SR-015/SR-028: admin browser tokens and passwords are never service credentials")
    void adminCredentialsAreNotServiceCredentials() throws Exception {
        String token = ISSUER.adminToken();
        Store rogue = PKI.issue("spiffe://identivyr.lab/read-plane/rogue", Usage.CLIENT);
        RunId run = RunId.random();
        String start = json(start(run, "hr-auth"));

        assertResponse(put(rogue, RUNS + "/" + run, start, Map.of("Authorization", "Bearer " + token)), 401, "");
        assertResponse(put(rogue, RUNS + "/" + run, start, Map.of("Authorization", "Basic aWRlbnRpdnlyOmlkZW50aXZ5cg==")), 401, "");

        // The ingest API does not exist on the admin port, whatever the credential.
        var onAdminPort = http(HttpClient.newHttpClient(), HttpRequest.newBuilder(
                URI.create("http://127.0.0.1:" + adminPort + RUNS + "/" + run)).header("Authorization", "Bearer " + token)
                .header("Content-Type", "application/json").PUT(BodyPublishers.ofString(start)));
        assertThat(onAdminPort.statusCode()).isIn(401, 403);
        assertThat(sql("SELECT count(*) FROM identivyr.observation_run WHERE source_system = 'hr-auth'")).isEqualTo("0");
    }

    @Test
    @DisplayName("SR-015: deny by default on the ingest port: admin API, actuator and other methods are refused")
    void ingestPortDeniesEverythingElse() throws Exception {
        String token = ISSUER.adminToken();
        for (String path : List.of("/api/v1/admin/session", "/api/v1/sign-in", "/actuator/health", RUNS + "/" + RunId.random())) {
            var response = http(client(CLIENT), HttpRequest.newBuilder(ingest(path)).header("Authorization", "Bearer " + token).GET());
            assertThat(response.statusCode()).as(path).isEqualTo(403);
        }
    }

    @Test
    @DisplayName("SR-015: a read plane delivers only for its own connector instances, source systems and runs")
    void deliveryIsAuthorizedPerInstanceSourceAndRun() throws Exception {
        RunId foreignInstance = RunId.random();
        RunStart viaOther = new RunStart(foreignInstance, new SourceSystemKey(OTHER_SOURCE), new ConnectorInstanceId(instance(OTHER_SOURCE)),
                "hr-csv", "0.1.0", DiscoveryMode.FULL, Optional.empty(), wholeSource(OTHER_SOURCE, List.of(EMPLOYEE, REPORTS_TO)),
                CLAIMED, T0);
        assertResponse(put(CLIENT, RUNS + "/" + foreignInstance, json(viaOther)), 403, "{\"error\":\"instance-not-authorized\"}");

        RunId wrongSource = RunId.random();
        RunStart mismatched = new RunStart(wrongSource, new SourceSystemKey("hr-db"), new ConnectorInstanceId(instance("hr-auth")),
                "hr-csv", "0.1.0", DiscoveryMode.FULL, Optional.empty(), wholeSource("hr-db", List.of(EMPLOYEE, REPORTS_TO)),
                CLAIMED, T0);
        assertResponse(put(CLIENT, RUNS + "/" + wrongSource, json(mismatched)), 403, "{\"error\":\"source-not-authorized\"}");

        RunId run = RunId.random();
        assertResponse(put(CLIENT, RUNS + "/" + run, json(start(run, "hr-owner"))), 201, "{\"status\":\"created\"}");
        var probe = put(OTHER_CLIENT, RUNS + "/" + run + "/batches/0",
                json(batch(run, 0, List.of(employee("hr-owner", "E1", "Ada Example")), List.of())));
        assertResponse(probe, 404, "{\"error\":\"unknown-run\"}");
    }

    // --- Request validation -----------------------------------------------------------------------

    @Test
    @DisplayName("SR-016: bodies are bounded, typed, well-formed and consistent with the path")
    void requestsAreBoundedAndValidated() throws Exception {
        String source = "hr-limits";
        RunId run = RunId.random();
        String start = json(start(run, source));
        String path = RUNS + "/" + run;

        assertResponse(put(CLIENT, path, " ".repeat(MAX_REQUEST_BYTES + 1)), 413, "{\"error\":\"too-large\"}");
        assertResponse(send(CLIENT, path, BodyPublishers.ofInputStream(() -> stream(start)), "application/json", Map.of()),
                411, "{\"error\":\"length-required\"}");
        assertResponse(send(CLIENT, path, BodyPublishers.ofString(start), "text/plain", Map.of()), 415, "{\"error\":\"json-required\"}");
        for (String malformed : List.of("{", "{\"format\":2,\"format\":2}", start + " {}", "[".repeat(40) + "]".repeat(40))) {
            assertResponse(put(CLIENT, path, malformed), 400, "{\"error\":\"malformed-json\"}");
        }
        assertResponse(put(CLIENT, path, "{\"format\":2}"), 422, "{\"error\":\"contract-violation\"}");
        assertResponse(put(CLIENT, RUNS + "/" + RunId.random(), start), 400, "{\"error\":\"path-mismatch\"}");
        // Version 1 (M1.1) is no longer accepted: it has no boundary to authorize.
        assertResponse(put(CLIENT, path, start.replace("\"format\":2", "\"format\":1")), 422, "{\"error\":\"contract-violation\"}");
        assertThat(sql("SELECT count(*) FROM identivyr.observation_run WHERE source_system = '" + source + "'")).isEqualTo("0");

        String batch = json(batch(run, 0, List.of(employee(source, "E1", "Ada Example")), List.of()));
        String completion = json(completion(run, 1, 1, 0, CoverageStatus.COMPLETE, 0));
        for (var later : Map.of(path + "/batches/0", batch, path + "/completion", completion).entrySet()) {
            String at = later.getKey();
            String body = later.getValue();
            assertResponse(put(CLIENT, at, " ".repeat(MAX_REQUEST_BYTES + 1)), 413, "{\"error\":\"too-large\"}");
            assertResponse(send(CLIENT, at, BodyPublishers.ofInputStream(() -> stream(body)), "application/json", Map.of()),
                    411, "{\"error\":\"length-required\"}");
            assertResponse(send(CLIENT, at, BodyPublishers.ofString(body), "text/plain", Map.of()), 415, "{\"error\":\"json-required\"}");
            assertResponse(put(CLIENT, at, "{"), 400, "{\"error\":\"malformed-json\"}");
            assertResponse(put(CLIENT, at.replace(run.toString(), RunId.random().toString()), body), 400, "{\"error\":\"path-mismatch\"}");
            assertResponse(put(CLIENT, at, "{\"format\":2}"), 422, "{\"error\":\"contract-violation\"}");
            assertResponse(put(CLIENT, at, body), 404, "{\"error\":\"unknown-run\"}");
        }
    }

    @Test
    @DisplayName("NFR-018: a delivery is taken only with the fields that the description permits, in both directions")
    void onlyTheDescribedFields() throws Exception {
        ApiDescription api = ApiDescription.read(CoreApiWitness.FILE);
        RunId run = RunId.random();
        String source = "hr-not-of-this-client";
        String path = RUNS + "/" + run;
        Cursor cursor = new Cursor("x");
        RunCompletion failed = completion(run, 1, 1, 1, CoverageStatus.PARTIAL, 1);
        for (String[] r : new String[][] {{"", json(start(run, source, DiscoveryMode.INCREMENTAL, Optional.of(cursor), List.of(EMPLOYEE, REPORTS_TO)))},
            {"/batches/{sequence}", json(batch(run, 0, List.of(employee(source, "E1", "Ada Example", Set.of(Uncertainty.values()[0]))),
                    List.of(reportsTo(source, "E1", "E2"))))}, {"/completion", json(failed)}}) {
            for (var variant : api.variants("PUT " + RUNS + "/{run}" + r[0], r[1]).entrySet()) {
                HttpResponse<String> answer = put(CLIENT, path + r[0].replace("{sequence}", "0"), variant.getKey());
                assertThat(answer.statusCode()).as(answer.body()).isIn(403, 404, 422);
                assertThat(answer.statusCode() != 422).as(variant.getKey()).isEqualTo(variant.getValue());
            }
        }
    }

    @Test
    @DisplayName("Without the database nothing is taken: every delivery is answered 503, to be sent again")
    void withoutTheDatabaseNothingIsTaken() throws Exception {
        RunId run = RunId.random();
        String path = RUNS + "/" + run;
        DB.superuser("ALTER TABLE identivyr.observation_run RENAME TO hidden");
        try {
            for (var delivery : Map.of(path, json(start(run, "hr-limits")), path + "/batches/0", json(batch(run, 0, List.of(employee("hr-limits", "E1", "Ada Example")), List.of())),
                    path + "/completion", json(completion(run, 1, 1, 0, CoverageStatus.COMPLETE, 0))).entrySet()) {
                assertThat(put(CLIENT, delivery.getKey(), delivery.getValue()).statusCode()).as(delivery.getKey()).isEqualTo(503);
            }
        } finally {
            DB.superuser("ALTER TABLE identivyr.hidden RENAME TO observation_run");
        }
    }

    @Test
    @DisplayName("SR-028: secret-named attributes and secret-shaped values are refused and never stored or logged")
    void secretValuesAreRefused(CapturedOutput output) throws Exception {
        String source = "hr-secret";
        RunId run = RunId.random();
        put(CLIENT, RUNS + "/" + run, json(start(run, source)));
        String batch = json(batch(run, 0, List.of(employee(source, "E1", "Ada Example")), List.of()));
        String pem = "-----BEGIN PRIVATE KEY-----MIIEvQIBADANBgkqhkiG9w0BAQEFAASC";
        String jwt = "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJ4In0.c2lnbmF0dXJlc2lnbmF0dXJl";

        for (String tampered : List.of(batch.replace("Ada Example", pem), batch.replace("Ada Example", jwt),
                batch.replace("\"display_name\"", "\"password\""), batch.replace("\"display_name\"", "\"api_token\""))) {
            assertResponse(put(CLIENT, RUNS + "/" + run + "/batches/0", tampered), 422, "{\"error\":\"contract-violation\"}");
        }
        assertThat(sql("SELECT count(*) FROM identivyr.object_observation WHERE run_id = '" + run + "'")).isEqualTo("0");
        assertThat(output.getAll()).doesNotContain(pem, jwt, "MIIEvQIBADANBgkqhkiG9w0BAQEFAASC");
    }

    @Test
    @DisplayName("ST12/SR-011: fact values reach neither the log nor any response")
    void contentStaysOutOfLogsAndResponses(CapturedOutput output) throws Exception {
        String source = "hr-db";
        RunId run = RunId.random();
        deliver(source, run, List.of(batch(run, 0, List.of(employee(source, "E1", "Zelda Logcheck")), List.of())),
                CoverageStatus.COMPLETE, 0);
        assertThat(output.getAll()).contains(run.toString()).doesNotContain("Zelda Logcheck");
        for (String secret : List.of(SERVER.passwordText(), CLIENT.passwordText(), PKI.truststore().passwordText())) {
            assertThat(output.getAll()).doesNotContain(secret);
        }
        // NFR-021: one JSON object per line, whatever the message holds.
        String line = output.getOut().lines().filter(l -> l.contains(run.toString())).findFirst().orElseThrow();
        assertThat(JsonMapper.shared().readTree(line).get("message").asString()).contains(run.toString());
        assertThat(JsonMapper.shared().readTree(line).get("log").get("level").asString()).isNotEmpty();
        // NFR-022: counted, without saying what or whose.
        String metrics = HttpClient.newHttpClient().send(HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + METRICS_PORT + "/metrics")).build(),
                HttpResponse.BodyHandlers.ofString()).body();
        assertThat(metrics).contains("identivyr_publication_seconds_count{result=\"published\"}", "identivyr_observation_runs{status=\"COMPLETING\"} ",
                "identivyr_http_requests_seconds_count{route=\"" + RUNS + "/{run}/completion\",method=\"PUT\",status=\"202\"}")
                .doesNotContain("Zelda", run.toString(), source, READ_PLANE);
    }

    // --- Database privileges ----------------------------------------------------------------------

    @Test
    @DisplayName("SR-013/SR-016: the runtime role cannot delete, truncate or rewrite observations, versions or closed runs")
    void runtimeRoleCannotRewriteHistory() throws Exception {
        String source = "hr-db";
        RunId run = RunId.random();
        deliver(source, run, List.of(batch(run, 0, List.of(employee(source, "E9", "Ivy Example")), List.of())),
                CoverageStatus.COMPLETE, 0);
        List<String> forbidden = List.of(
                "DELETE FROM identivyr.source_object",
                "DELETE FROM identivyr.source_object_version",
                "DELETE FROM identivyr.object_observation",
                "DELETE FROM identivyr.observation_run",
                "TRUNCATE identivyr.object_observation",
                "TRUNCATE identivyr.source_object_version CASCADE",
                "UPDATE identivyr.source_object SET native_id = 'X' WHERE source_system = '" + source + "'",
                "UPDATE identivyr.source_object_version SET facts = '{}'::jsonb",
                "UPDATE identivyr.object_observation SET facts = '{}'::jsonb",
                "UPDATE identivyr.observation_run SET status = 'OPEN', outcome = NULL WHERE run_id = '" + run + "'",
                "UPDATE identivyr.observation_run SET delivered_by = 'x' WHERE run_id = '" + run + "'");
        try (Connection app = DB.app(); Statement statement = app.createStatement()) {
            for (String sql : forbidden) {
                assertThatThrownBy(() -> statement.execute(sql)).as(sql).isInstanceOf(SQLException.class);
            }
        }
        assertThat(sql("SELECT native_id || ':' || current_version FROM identivyr.source_object"
                + " WHERE source_system = '" + source + "' AND native_id = 'E9'")).isEqualTo("E9:1");
    }

    // --- Helpers ----------------------------------------------------------------------------------

    private static String instance(String source) {
        return "ci-" + source;
    }

    private static RunStart start(RunId run, String source) {
        return start(run, source, DiscoveryMode.FULL, Optional.empty(), List.of(EMPLOYEE, REPORTS_TO));
    }

    private static RunStart start(RunId run, String source, DiscoveryMode mode, Optional<Cursor> from, List<ObservedType> scope) {
        return new RunStart(run, new SourceSystemKey(source), new ConnectorInstanceId(instance(source)), "hr-csv", "0.1.0",
                mode, from, wholeSource(source, scope), CLAIMED, T0);
    }

    private static CoverageBoundary wholeSource(String source, List<ObservedType> types) {
        return CoverageBoundary.wholeSource(new SourceSystemKey(source), types);
    }

    /** Whole-source coverage; observing entries are bracketed unless a completion helper says otherwise. */
    private static Coverage cov(ObservedType type, CoverageStatus status, long observed, long rejected) {
        boolean observing = status == CoverageStatus.COMPLETE || status == CoverageStatus.PARTIAL;
        return Coverage.of(type, status, observing ? ConsistencyClass.BRACKETED : ConsistencyClass.FUZZY, observed, rejected);
    }

    private static ObjectObservation employee(String source, String number, String name) {
        return employee(source, number, name, Set.of());
    }

    private static ObjectObservation employee(String source, String number, String name, Set<Uncertainty> uncertainties) {
        return new ObjectObservation(ObservationId.random(), SourceObjectRef.of(source, EMPLOYEE.value(), number),
                Facts.of(Map.of("display_name", name, "employment_status", "active")),
                new SourceLocator("employees.csv:" + number), T0, uncertainties);
    }

    private static RelationshipObservation reportsTo(String source, String from, String to) {
        return new RelationshipObservation(ObservationId.random(), REPORTS_TO, SourceObjectRef.of(source, EMPLOYEE.value(), from),
                SourceObjectRef.of(source, EMPLOYEE.value(), to), new SourceLocator("employees.csv:" + from), T0, Set.of());
    }

    private static ObservationBatch batch(RunId run, int sequence, List<ObjectObservation> objects,
            List<RelationshipObservation> relationships) {
        return new ObservationBatch(run, sequence, objects, relationships);
    }

    private static RunCompletion completion(RunId run, int batches, long objects, long relationships, CoverageStatus employees,
            long rejected) {
        List<Coverage> coverage = List.of(cov(EMPLOYEE, employees, objects, rejected),
                cov(REPORTS_TO, CoverageStatus.COMPLETE, relationships, 0));
        List<Problem> problems = rejected == 0 ? List.of()
                : List.of(new Problem(ErrorClass.INVALID_SOURCE_DATA, "hr.invalid-record", Optional.empty(), rejected));
        return new RunCompletion(run, RunOutcome.of(coverage), ConsistencyClass.BRACKETED, batches, objects, relationships,
                coverage, problems, Optional.empty(), Optional.of("employees.csv=sha256:00"), Optional.empty(), T0.plusSeconds(60));
    }

    /** A completion with any consistency and coverage; counts and problems follow from the coverage. */
    private static RunCompletion completion(RunId run, ConsistencyClass consistency, int batches, List<Coverage> entries,
            Optional<Cursor> next) {
        // Whole-source runs: the one marker covers every entry, so every observing entry has the run's class.
        List<Coverage> coverage = entries.stream().map(c -> c.status() == CoverageStatus.COMPLETE || c.status() == CoverageStatus.PARTIAL
                ? new Coverage(c.partition(), c.type(), c.status(), consistency, c.observed(), c.rejected()) : c).toList();
        long objects = coverage.stream().filter(c -> c.type() instanceof ObjectType).mapToLong(Coverage::observed).sum();
        long relationships = coverage.stream().filter(c -> c.type() instanceof RelationshipType).mapToLong(Coverage::observed).sum();
        long rejected = coverage.stream().mapToLong(Coverage::rejected).sum();
        List<Problem> problems = rejected == 0 ? List.of()
                : List.of(new Problem(ErrorClass.INVALID_SOURCE_DATA, "hr.invalid-record", Optional.empty(), rejected));
        return new RunCompletion(run, RunOutcome.of(coverage), RunCompletion.consistencyOf(coverage), batches, objects,
                relationships, coverage, problems, next, Optional.of("employees.csv=sha256:00"), Optional.empty(), T0.plusSeconds(60));
    }

    private static String json(RunStart start) {
        return CanonicalJson.write(ObservationWireFormat.encode(start));
    }

    private static String json(ObservationBatch batch) {
        return CanonicalJson.write(ObservationWireFormat.encode(batch));
    }

    private static String json(RunCompletion completion) {
        return CanonicalJson.write(ObservationWireFormat.encode(completion));
    }

    /** Delivers a whole run and checks that each step is accepted. */
    private void deliver(String source, RunId run, List<ObservationBatch> batches, CoverageStatus employees, long rejected)
            throws Exception {
        assertResponse(put(CLIENT, RUNS + "/" + run, json(start(run, source))), 201, "{\"status\":\"created\"}");
        long objects = 0;
        long relationships = 0;
        for (ObservationBatch batch : batches) {
            assertResponse(put(CLIENT, RUNS + "/" + run + "/batches/" + batch.sequence(), json(batch)), 201, "{\"status\":\"created\"}");
            objects += batch.objects().size();
            relationships += batch.relationships().size();
        }
        assertResponse(settled(run, json(completion(run, batches.size(), objects, relationships, employees, rejected))), 200, "{\"status\":\"PUBLISHED\"}");
    }

    /** Delivers a whole run, with any start and completion, and checks that it is published. */
    private void deliver(RunStart start, List<ObservationBatch> batches, RunCompletion completion) throws Exception {
        assertResponse(put(CLIENT, RUNS + "/" + start.run(), json(start)), 201, "{\"status\":\"created\"}");
        for (ObservationBatch batch : batches) {
            assertResponse(put(CLIENT, RUNS + "/" + start.run() + "/batches/" + batch.sequence(), json(batch)), 201,
                    "{\"status\":\"created\"}");
        }
        assertResponse(settled(start.run(), json(completion)), 200, "{\"status\":\"PUBLISHED\"}");
    }

    /** Sends a completion, and again while the answer is "received", as the read plane does. */
    private HttpResponse<String> settled(RunId run, String completion) throws Exception {
        for (int i = 0; i < 400; i++) {
            HttpResponse<String> response = put(CLIENT, RUNS + "/" + run + "/completion", completion);
            if (response.statusCode() != 202) {
                return response;
            }
            Thread.sleep(50);
        }
        throw new AssertionError("run " + run + " stays received");
    }

    private static String runSummary(RunId run) {
        return sql("SELECT status || ' ' || mode || ' ' || outcome || ' ' || consistency FROM identivyr.observation_run"
                + " WHERE run_id = '" + run + "'");
    }

    private static String relationshipPresence(String source) {
        return sql("SELECT string_agg(from_native_id || '>' || to_native_id || ':' || presence || ':' || presence_run_id, ','"
                + " ORDER BY from_native_id, to_native_id) FROM identivyr.source_relationship WHERE source_system = '" + source + "'");
    }

    private static String published(String source) {
        return sql("SELECT count(*) FROM identivyr.source_object WHERE source_system = '" + source + "'");
    }

    private static String presence(String source) {
        return sql("SELECT string_agg(native_id || ':' || presence || ':' || presence_run_id, ',' ORDER BY native_id)"
                + " FROM identivyr.source_object WHERE source_system = '" + source + "'");
    }

    private static String sql(String query) {
        return DB.superuser(query);
    }

    private static void assertResponse(HttpResponse<String> response, int status, String body) {
        assertThat(response.statusCode()).as(response.body()).isEqualTo(status);
        assertThat(response.body()).isEqualTo(body);
    }

    private URI ingest(String path) {
        return URI.create("https://127.0.0.1:" + listener.localPort() + path);
    }

    private HttpResponse<String> put(Store certificate, String path, String body) throws IOException, InterruptedException {
        return put(certificate, path, body, Map.of());
    }

    private HttpResponse<String> put(Store certificate, String path, String body, Map<String, String> headers)
            throws IOException, InterruptedException {
        return send(certificate, path, BodyPublishers.ofString(body), "application/json", headers);
    }

    private HttpResponse<String> send(Store certificate, String path, BodyPublisher body, String contentType,
            Map<String, String> headers) throws IOException, InterruptedException {
        HttpRequest.Builder request = HttpRequest.newBuilder(ingest(path)).header("Content-Type", contentType).PUT(body);
        headers.forEach(request::header);
        return http(client(certificate), request);
    }

    private static HttpResponse<String> http(HttpClient client, HttpRequest.Builder request) throws IOException, InterruptedException {
        HttpResponse<String> response = client.send(request.timeout(Duration.ofSeconds(15)).build(),
                HttpResponse.BodyHandlers.ofString());
        // Responses carry a status or an error code, never delivered content or credentials.
        assertThat(response.body()).matches(RESPONSE_BODY);
        return response;
    }

    private static InputStream stream(String text) {
        return new ByteArrayInputStream(text.getBytes(StandardCharsets.UTF_8));
    }

    /** A TLS 1.3 client presenting the given certificate ({@code null}: none), trusting the service CA only. */
    private synchronized HttpClient client(Store certificate) {
        return clients.computeIfAbsent(certificate == null ? PKI.truststore() : certificate, key -> {
            try {
                KeyStore trust = KeyStore.getInstance("PKCS12");
                try (InputStream in = Files.newInputStream(PKI.truststore().path())) {
                    trust.load(in, PKI.truststore().password());
                }
                TrustManagerFactory tmf = TrustManagerFactory.getInstance("PKIX");
                tmf.init(trust);
                KeyManagerFactory kmf = null;
                if (certificate != null) {
                    KeyStore keys = KeyStore.getInstance("PKCS12");
                    try (InputStream in = Files.newInputStream(certificate.path())) {
                        keys.load(in, certificate.password());
                    }
                    kmf = KeyManagerFactory.getInstance("PKIX");
                    kmf.init(keys, certificate.password());
                }
                SSLContext context = SSLContext.getInstance("TLSv1.3");
                context.init(kmf == null ? null : kmf.getKeyManagers(), tmf.getTrustManagers(), null);
                SSLParameters parameters = new SSLParameters();
                parameters.setProtocols(new String[] {"TLSv1.3"});
                return HttpClient.newBuilder().sslContext(context).sslParameters(parameters)
                        .version(HttpClient.Version.HTTP_1_1).connectTimeout(Duration.ofSeconds(5)).build();
            } catch (Exception e) {
                throw new IllegalStateException(e);
            }
        });
    }

    private static <T> List<T> concurrently(int threads, Callable<T> task) throws Exception {
        ExecutorService pool = Executors.newFixedThreadPool(threads);
        try {
            CountDownLatch ready = new CountDownLatch(threads);
            CountDownLatch go = new CountDownLatch(1);
            List<Future<T>> futures = new ArrayList<>();
            for (int i = 0; i < threads; i++) {
                futures.add(pool.submit(() -> {
                    ready.countDown();
                    go.await();
                    return task.call();
                }));
            }
            ready.await();
            go.countDown();
            List<T> results = new ArrayList<>();
            for (Future<T> future : futures) {
                results.add(future.get());
            }
            return results;
        } finally {
            pool.shutdownNow();
        }
    }
}
