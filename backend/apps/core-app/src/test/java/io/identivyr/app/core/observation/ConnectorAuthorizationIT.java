package io.identivyr.app.core.observation;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.identivyr.app.core.CoreApplication;
import io.identivyr.app.core.persistence.PlatformTestDatabase;
import io.identivyr.app.core.security.LocalIssuer;
import io.identivyr.observation.CanonicalJson;
import io.identivyr.observation.ConnectorInstanceId;
import io.identivyr.observation.ConsistencyClass;
import io.identivyr.observation.Coverage;
import io.identivyr.observation.CoverageBoundary;
import io.identivyr.observation.CoverageBoundary.PartitionScope;
import io.identivyr.observation.CoverageStatus;
import io.identivyr.observation.Cursor;
import io.identivyr.observation.DiscoveryMode;
import io.identivyr.observation.Facts;
import io.identivyr.observation.ObjectObservation;
import io.identivyr.observation.ObjectType;
import io.identivyr.observation.ObservationBatch;
import io.identivyr.observation.ObservationId;
import io.identivyr.observation.ObservationWireFormat;
import io.identivyr.observation.ObservedType;
import io.identivyr.observation.Partition;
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
import io.identivyr.testsupport.TestServicePki;
import io.identivyr.testsupport.TestServicePki.Store;
import io.identivyr.testsupport.TestServicePki.Usage;
import java.io.IOException;
import java.io.InputStream;
import java.io.UncheckedIOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyStore;
import java.sql.Connection;
import java.sql.SQLException;
import java.sql.Statement;
import java.time.Duration;
import io.identivyr.app.core.projection.JdbcCurrentStateProjection;
import io.identivyr.app.core.projection.ProjectionDocuments;
import io.identivyr.testsupport.api.ShowsApi;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.Callable;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.stream.Stream;
import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.TrustManagerFactory;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestInstance;
import org.springframework.boot.builder.SpringApplicationBuilder;
import org.springframework.context.ConfigurableApplicationContext;

/**
 * The three M1.2 conditions, end to end through real cores on the mutual-TLS ingest listener and a
 * real platform database:
 *
 * <ul>
 *   <li><b>A, coverage boundaries</b>: negative observations only between runs of equal boundary
 *       (partitions, types, filters) and equal source identity, only within the partition and type of
 *       an eligible entry, never from fuzzy or failed entries, never from rows recorded before V3.
 *   <li><b>B, core-side authorization</b>: with a valid certificate, a run is refused for a partition,
 *       type, capability, connector type, mode, consistency claim or source identity the core's policy
 *       does not authorize.
 *   <li><b>C, revalidation</b>: the policy is static per process, so a policy change is a restart with
 *       another configuration. A second core started against the same database with the changed
 *       policy refuses every later delivery of a run opened under the old one (removal, rebinding,
 *       reassignment, narrowed scope or capabilities), before the duplicate test, and publishes
 *       nothing.
 * </ul>
 *
 * <p>Kubernetes-shaped types and partitions are used, delivered synthetically; the Kind lab exercises
 * the real connector. Requirement and test identifiers: docs/08-engineering/m1.2-traceability.md
 */
@TestInstance(TestInstance.Lifecycle.PER_CLASS)
@ShowsApi(also = {"PUT /service/v1/observation-runs/{run}/*403", "POST /api/v1/admin/observation-runs/* 4*"}, except = "* 429") // RequestLimitsIT
class ConnectorAuthorizationIT {

    static final String CORE = "spiffe://identivyr.lab/core";
    static final String READ_PLANE = "spiffe://identivyr.lab/read-plane/k8s";
    static final String OTHER_READ_PLANE = "spiffe://identivyr.lab/read-plane/other";
    static final String RUNS = ObservationIngestController.RUNS;
    static final Instant T0 = Instant.parse("2026-12-08T09:00:00Z");
    static final String CLUSTER_A = "6f1c9a2e-0b7d-4c3e-9a51-2d8e7f6a1b3c";
    static final String CLUSTER_B = "0d4e2c1a-7b9f-4e8d-a3c5-1f2e3d4c5b6a";

    static final ObjectType ROLE = new ObjectType("k8s.role");
    static final ObjectType CLUSTER_ROLE = new ObjectType("k8s.cluster-role");
    static final RelationshipType BINDS_ROLE = new RelationshipType("k8s.binds-role");
    static final Partition ALPHA = Partition.namespace("alpha");
    static final Partition BETA = Partition.namespace("beta");
    static final Partition GAMMA = Partition.namespace("gamma");
    static final Set<String> CLAIMS = Set.of("FULL_DISCOVERY", "PAGINATION", "POINT_IN_TIME_READ");

    /** Sources and their instances; every test uses its own sources. */
    static final List<String> SOURCES = List.of("k8s-equiv", "k8s-namespaces", "k8s-identity", "k8s-legacy", "k8s-authz",
            "k8s-pinned", "k8s-claims", "k8s-removed", "k8s-rebound", "k8s-reassigned", "k8s-narrowed", "k8s-uncapable", "k8s-dupes",
            "k8s-race", "k8s-joins", "k8s-cluster-a", "k8s-cluster-b", "generic-unpinned", "k8s-recreated",
            // M1.4a: run lifecycle
            "k8s-rejected", "k8s-reject-order", "k8s-reject-retry", "k8s-reject-race", "k8s-stale", "k8s-explicit",
            "k8s-explicit-race", "k8s-explicit-stepup", "k8s-explicit-ledger", "k8s-lifecycle-db",
            // M1.4a review (R01-R03)
            "generic-absent-pin", "generic-absent-bound", "k8s-decision-idp", "k8s-decision-row", "k8s-decision-ledger",
            "k8s-publish-guard",
            // M1.4b: current-state projection
            "k8s-projection");
    /** A connector type without Kubernetes rules: its policy need not pin a source identity. */
    static final String GENERIC = "generic-ci";

    static final LocalIssuer ISSUER = new LocalIssuer();
    /** Not the shared one: these cores publish, by their own policies, every received run they find (ADR-047). */
    static final PlatformTestDatabase DB = PlatformTestDatabase.dedicated();
    static final Path PKI_DIRECTORY;
    static final TestServicePki PKI;
    static final Store SERVER;
    static final Store CLIENT;
    static final Store OTHER_CLIENT;

    static {
        try {
            PKI_DIRECTORY = Files.createTempDirectory("identivyr-authz-pki");
            PKI = TestServicePki.create(PKI_DIRECTORY);
            SERVER = PKI.issue(CORE, Usage.SERVER);
            CLIENT = PKI.issue(READ_PLANE, Usage.CLIENT);
            OTHER_CLIENT = PKI.issue(OTHER_READ_PLANE, Usage.CLIENT);
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }

    final Map<Store, HttpClient> clients = new HashMap<>();
    final List<ConfigurableApplicationContext> cores = new ArrayList<>();
    /** The core with the baseline policy: every source authorized as {@link #policy(String)} says. */
    Core baseline;

    @BeforeAll
    void startBaseline() {
        baseline = core(SOURCES.stream().map(ConnectorAuthorizationIT::policy).toList(), List.of());
    }

    @AfterAll
    void stopCores() throws IOException {
        cores.forEach(ConfigurableApplicationContext::close);
        DB.close();
        ISSUER.close();
        try (Stream<Path> files = Files.walk(PKI_DIRECTORY)) {
            for (Path file : files.sorted(Comparator.reverseOrder()).toList()) {
                Files.deleteIfExists(file);
            }
        }
    }

    // --- Condition A: coverage boundaries ---------------------------------------------------------

    @Nested
    @DisplayName("Condition A: coverage boundaries")
    class Boundaries {

        @Test
        @DisplayName("Absence is concluded per eligible entry: same partition, point-in-time, never from a fuzzy entry")
        void negativesStayWithinEligibleEntries() throws Exception {
            String source = "k8s-equiv";
            Run first = run(source).observe(ALPHA, "a1", "a2").observe(BETA, "b1").observe(Partition.CLUSTER, "c1")
                    .bind(ALPHA, "a1", "c1");
            first.deliver(baseline, CLIENT, 200, "PUBLISHED");
            // Equal boundary, equal cluster. alpha: a2 gone. beta: b1 gone, but beta's roles were read fuzzily.
            // The binding a1 -> c1 is gone, but resolved bindings are always fuzzy.
            Run second = run(source).observe(ALPHA, "a1").observe(Partition.CLUSTER, "c1")
                    .consistency(BETA, ROLE, ConsistencyClass.FUZZY);
            second.deliver(baseline, CLIENT, 200, "PUBLISHED");

            assertThat(presence(source)).isEqualTo("a1:OBSERVED,a2:NOT_OBSERVED_IN_COMPLETE_RUN,b1:OBSERVED,c1:OBSERVED");
            assertThat(relationships(source)).isEqualTo("a1>c1:OBSERVED");
            assertThat(sql("SELECT string_agg(partition || '/' || observed_type || '=' || consistency, ',' ORDER BY partition, observed_type)"
                    + " FROM identivyr.observation_coverage WHERE run_id = '" + second.id + "'"))
                    .isEqualTo("cluster/k8s.binds-role=FUZZY,cluster/k8s.cluster-role=POINT_IN_TIME,"
                            + "namespace:alpha/k8s.binds-role=FUZZY,namespace:alpha/k8s.role=POINT_IN_TIME,"
                            + "namespace:beta/k8s.binds-role=FUZZY,namespace:beta/k8s.role=FUZZY");
            assertThat(sql("SELECT string_agg(native_id || '@' || partition, ',' ORDER BY native_id) FROM identivyr.source_object"
                    + " WHERE source_system = '" + source + "'")).isEqualTo("a1@namespace:alpha,a2@namespace:alpha,"
                            + "b1@namespace:beta,c1@cluster");
        }

        @Test
        @DisplayName("Another namespace set, or a missing covered namespace, concludes nothing")
        void namespaceSetsAreNeverEquivalent() throws Exception {
            String source = "k8s-namespaces";
            run(source).observe(ALPHA, "a1").observe(BETA, "b1").deliver(baseline, CLIENT, 200, "PUBLISHED");
            // A narrower boundary (beta dropped) that sees nothing in alpha: not equivalent.
            run(source).partitions(Partition.CLUSTER, ALPHA).deliver(baseline, CLIENT, 200, "PUBLISHED");
            assertThat(presence(source)).isEqualTo("a1:OBSERVED,b1:OBSERVED");
            // The original boundary, but alpha was not found (404): failed entry, partial run, no conclusion.
            run(source).observe(BETA, "b1").fail(ALPHA).deliver(baseline, CLIENT, 200, "PUBLISHED");
            assertThat(presence(source)).isEqualTo("a1:OBSERVED,b1:OBSERVED");
            assertThat(sql("SELECT outcome FROM identivyr.observation_run WHERE source_system = '" + source
                    + "' ORDER BY received_at DESC LIMIT 1")).isEqualTo("PARTIAL");
        }

        @Test
        @DisplayName("R02: a source stays bound to its cluster; re-pinning it to another cluster is refused, history kept")
        void aSourceStaysBoundToItsCluster() throws Exception {
            String source = "k8s-identity";
            run(source).observe(ALPHA, "a1").deliver(baseline, CLIENT, 200, "PUBLISHED");
            String versions = sql("SELECT count(*) FROM identivyr.source_object_version v JOIN identivyr.source_object o"
                    + " USING (object_id) WHERE o.source_system = '" + source + "'");
            // The policy is changed to pin the same logical source to another cluster.
            try (Core moved = core(replace(source, policy(source).withSourceIdentity(CLUSTER_B)), List.of())) {
                Run other = run(source).observe(ALPHA, "x1").identity(CLUSTER_B);
                assertResponse(attempt(moved, other), 403, "{\"error\":\"source-identity-changed\"}");
                // Refused at its start (the binding is checked there too): no run is created (M1.4a).
                assertThat(sql("SELECT count(*) FROM identivyr.observation_run WHERE run_id = '" + other.id + "'")).isEqualTo("0");
            }
            // Under the original pin, a run reporting the other cluster is refused as before.
            Run mismatched = run(source).observe(ALPHA, "x1").identity(CLUSTER_B);
            mismatched.deliver(baseline, CLIENT, 403, "source-identity-mismatch");
            assertThat(rejection(mismatched)).isEqualTo("REJECTED:SOURCE_IDENTITY_MISMATCH:" + CLUSTER_B + ":" + CLUSTER_A + ":none");
            assertThat(presence(source)).isEqualTo("a1:OBSERVED");
            assertThat(sql("SELECT count(*) FROM identivyr.source_object_version v JOIN identivyr.source_object o"
                    + " USING (object_id) WHERE o.source_system = '" + source + "'")).isEqualTo(versions);
            assertThat(sql("SELECT string_agg(DISTINCT source_identity, ',') FROM identivyr.observation_run"
                    + " WHERE source_system = '" + source + "' AND status = 'PUBLISHED'")).isEqualTo(CLUSTER_A);
        }

        @Test
        @DisplayName("R02: a Kubernetes policy without a cluster pin stops the core from starting")
        void kubernetesPoliciesMustPinTheCluster() {
            assertThatThrownBy(() -> core(List.of(policy("k8s-bad").withSourceIdentity(null)), List.of()))
                    .hasStackTraceContaining("source-identity is required");
        }

        @Test
        @DisplayName("R02: an unpinned connector type still cannot move its source to another identity")
        void unpinnedSourcesAreBoundByTheirHistory() throws Exception {
            String source = "generic-unpinned";
            run(source).connectorType(GENERIC).observe(ALPHA, "g1").deliver(baseline, CLIENT, 200, "PUBLISHED");
            Run changed = run(source).connectorType(GENERIC).observe(ALPHA, "g2").identity(CLUSTER_B);
            changed.deliver(baseline, CLIENT, 403, "source-identity-changed");
            assertThat(rejection(changed)).isEqualTo("REJECTED:SOURCE_IDENTITY_CHANGED:" + CLUSTER_B + ":" + CLUSTER_A + ":none");
            // No abandonment is needed any more: a rejected run is closed, so the source is free (M1.4a).
            Run absent = run(source).connectorType(GENERIC).observe(ALPHA, "g2").identity(null);
            absent.deliver(baseline, CLIENT, 403, "source-identity-changed");
            assertThat(rejection(absent)).isEqualTo("REJECTED:SOURCE_IDENTITY_ABSENT:none:" + CLUSTER_A + ":none");
            run(source).connectorType(GENERIC).observe(ALPHA, "g1").deliver(baseline, CLIENT, 200, "PUBLISHED");
            assertThat(presence(source)).isEqualTo("g1:OBSERVED");
        }

        @Test
        @DisplayName("R02: two independently configured clusters keep separate inventories")
        void independentClustersKeepSeparateInventories() throws Exception {
            run("k8s-cluster-a").observe(ALPHA, "same-name").deliver(baseline, CLIENT, 200, "PUBLISHED");
            run("k8s-cluster-b").identity(CLUSTER_B).observe(ALPHA, "same-name", "b-only").deliver(baseline, CLIENT, 200,
                    "PUBLISHED");
            run("k8s-cluster-a").deliver(baseline, CLIENT, 200, "PUBLISHED");
            assertThat(presence("k8s-cluster-a")).isEqualTo("same-name:NOT_OBSERVED_IN_COMPLETE_RUN");
            assertThat(presence("k8s-cluster-b")).isEqualTo("b-only:OBSERVED,same-name:OBSERVED");
            assertThat(sql("SELECT string_agg(source_system || '=' || source_identity, ',' ORDER BY source_system)"
                    + " FROM (SELECT DISTINCT source_system, source_identity FROM identivyr.observation_run"
                    + " WHERE source_system IN ('k8s-cluster-a', 'k8s-cluster-b')) r"))
                    .isEqualTo("k8s-cluster-a=" + CLUSTER_A + ",k8s-cluster-b=" + CLUSTER_B);
        }

        @Test
        @DisplayName("Rows recorded before V3 have no boundary or partition and are never marked")
        void historyBeforeTheBoundaryIsNotRewrittenOrConcluded() throws Exception {
            String source = "k8s-legacy";
            RunId legacy = RunId.random();
            // As M1.1 stored it: no boundary, no capabilities, no partition. Written as the owner would have.
            DB.superuser("INSERT INTO identivyr.observation_run (run_id, source_system, connector_instance, connector_type,"
                    + " connector_version, delivered_by, mode, scope, started_at, received_at, last_activity_at, start_digest,"
                    + " status, outcome, consistency, batch_count, object_count, relationship_count, finished_at, closed_at,"
                    + " completion_digest) VALUES ('" + legacy + "', '" + source + "', '" + instance(source) + "', 'kubernetes',"
                    + " '0.0.1', '" + READ_PLANE + "', 'FULL', '[{\"kind\":\"object\",\"type\":\"k8s.role\"}]', now(), now(),"
                    + " now(), sha256('x'), 'PUBLISHED', 'COMPLETE', 'POINT_IN_TIME', 0, 1, 0, now(), now(), sha256('y'))");
            String observation = java.util.UUID.randomUUID().toString();
            // Since V8 a closed run takes no batch: written as if before it, without the triggers.
            DB.superuser("SET session_replication_role = replica; INSERT INTO identivyr.observation_batch VALUES ('" + legacy + "', 0, sha256('b'), 1, 0, now());"
                    + " INSERT INTO identivyr.object_observation (observation_id, run_id, sequence, source_system, object_type,"
                    + " native_id, facts, facts_digest, locator, observed_at, uncertainties) VALUES ('" + observation + "', '"
                    + legacy + "', 0, '" + source + "', 'k8s.role', 'old', '{}', sha256('{}'), 'k8s:legacy', now(), '{}');"
                    + " INSERT INTO identivyr.source_object (source_system, object_type, native_id, first_run_id,"
                    + " first_observed_at, last_run_id, last_observed_at, presence, presence_run_id, current_version)"
                    + " VALUES ('" + source + "', 'k8s.role', 'old', '" + legacy + "', now(), '" + legacy + "', now(), 'OBSERVED', '"
                    + legacy + "', 1);"
                    + " INSERT INTO identivyr.source_object_version SELECT object_id, 1, '{}', sha256('{}'), '" + legacy + "', '"
                    + observation + "', now(), now() FROM identivyr.source_object WHERE source_system = '" + source + "'");
            run(source).deliver(baseline, CLIENT, 200, "PUBLISHED");
            assertThat(presence(source)).isEqualTo("old:OBSERVED");
            assertThat(sql("SELECT coalesce(boundary::text, 'none') || ' ' || coalesce(partition, 'none') FROM identivyr.observation_run r"
                    + " JOIN identivyr.source_object o ON o.last_run_id = r.run_id WHERE o.native_id = 'old' AND o.source_system = '"
                    + source + "'")).isEqualTo("none none");
        }
    }

    // --- Condition B: core-side authorization -----------------------------------------------------

    @Nested
    @DisplayName("Condition B: the core authorizes partitions, types, capabilities and claims, not the connector")
    class Authorization {

        @Test
        @DisplayName("A valid certificate does not authorize an ungranted partition, type, capability, connector type or mode")
        void startsOutsideThePolicyAreRefused() throws Exception {
            String source = "k8s-authz";
            assertStart(run(source).partitions(Partition.CLUSTER, ALPHA, BETA, GAMMA), 403, "boundary-not-authorized");
            assertStart(run(source).extraType(ALPHA, new ObjectType("k8s.secret")), 403, "boundary-not-authorized");
            assertStart(run(source).claims("FULL_DISCOVERY", "POINT_IN_TIME_READ", "CHANGE_BRACKETING"), 403,
                    "capability-not-authorized");
            assertStart(run(source).connectorType("hr-csv"), 403, "connector-type-not-authorized");
            assertStart(run(source).incremental(), 403, "mode-not-authorized");
            assertStart(run(source).sourceKey("k8s-equiv"), 403, "source-not-authorized");
            Run foreign = run("k8s-authz");
            assertThat(put(OTHER_CLIENT, baseline, RUNS + "/" + foreign.id, json(foreign.start())).statusCode()).isEqualTo(401);
            assertThat(sql("SELECT count(*) FROM identivyr.observation_run WHERE source_system = '" + source + "'")).isEqualTo("0");
        }

        @Test
        @DisplayName("Consistency claims need an authorized class and a claimed capability; nothing is published otherwise")
        void unbackedConsistencyClaimsAreRefused() throws Exception {
            String source = "k8s-claims";
            Run bracketed = run(source).observe(ALPHA, "a1").consistency(ALPHA, ROLE, ConsistencyClass.BRACKETED);
            bracketed.deliver(baseline, CLIENT, 403, "consistency-not-authorized");
            Run unclaimed = run(source).claims("FULL_DISCOVERY", "PAGINATION").observe(ALPHA, "a1");
            assertResponse(put(CLIENT, baseline, RUNS + "/" + bracketed.id + "/completion", json(bracketed.completion())), 403,
                    "{\"error\":\"consistency-not-authorized\"}");
            abandon(source);
            unclaimed.deliver(baseline, CLIENT, 403, "consistency-not-claimed");
            assertThat(presence(source)).isEmpty();
            assertThat(sql("SELECT string_agg(status, ',' ORDER BY received_at) FROM identivyr.observation_run"
                    + " WHERE source_system = '" + source + "'")).isEqualTo("ABANDONED,OPEN");
        }

        @Test
        @DisplayName("R01: a join of two reads cannot claim point-in-time consistency, so it cannot conclude absence")
        void joinsCannotClaimSnapshotConsistency() throws Exception {
            String source = "k8s-joins";
            run(source).observe(ALPHA, "a1").observe(Partition.CLUSTER, "c1").bind(ALPHA, "a1", "c1")
                    .deliver(baseline, CLIENT, 200, "PUBLISHED");
            // Within the instance's grants and authorized classes, but k8s.binds-role joins two lists.
            run(source).observe(ALPHA, "a1").observe(Partition.CLUSTER, "c1")
                    .consistency(ALPHA, BINDS_ROLE, ConsistencyClass.POINT_IN_TIME)
                    .deliver(baseline, CLIENT, 403, "consistency-exceeds-entry-limit");
            abandon(source);
            run(source).observe(ALPHA, "a1").observe(Partition.CLUSTER, "c1")
                    .consistency(Partition.CLUSTER, BINDS_ROLE, ConsistencyClass.POINT_IN_TIME)
                    .deliver(baseline, CLIENT, 403, "consistency-exceeds-entry-limit");
            abandon(source);
            assertThat(relationships(source)).isEqualTo("a1>c1:OBSERVED");
            // The same run, honestly fuzzy: published, and the join is not concluded absent.
            run(source).observe(ALPHA, "a1").observe(Partition.CLUSTER, "c1").deliver(baseline, CLIENT, 200, "PUBLISHED");
            assertThat(relationships(source)).isEqualTo("a1>c1:OBSERVED");
        }

        @Test
        @DisplayName("A pinned source identity must be reported exactly")
        void pinnedSourceIdentityIsEnforced() throws Exception {
            String source = "k8s-pinned";
            run(source).observe(ALPHA, "a1").identity(CLUSTER_B).deliver(baseline, CLIENT, 403, "source-identity-mismatch");
            run(source).observe(ALPHA, "a1").identity(null).deliver(baseline, CLIENT, 403, "source-identity-mismatch");
            run(source).observe(ALPHA, "a1").deliver(baseline, CLIENT, 200, "PUBLISHED");
            assertThat(presence(source)).isEqualTo("a1:OBSERVED");
        }

        @Test
        @DisplayName("M1.4a (closes the M1.3 R02 limitation): a failed run without a source identity is closed REJECTED "
                + "(SOURCE_IDENTITY_ABSENT), publishes nothing and frees its source; another read plane cannot close it")
        void failedRunWithoutIdentityIsRejected() throws Exception {
            String source = "k8s-pinned";
            abandon(source);
            String published = presence(source);
            // A source-side failure before the target was identified: every entry failed, no identity.
            Run failed = run(source).fail(Partition.CLUSTER).fail(ALPHA).fail(BETA).identity(null);
            // Another read plane, with no policy here, is not even authenticated as a connector: it cannot
            // complete (or end) the run. (A read plane with policies gets 404 unknown-run: reassignedInstance.)
            failed.openAndSend(baseline, CLIENT);
            assertThat(put(OTHER_CLIENT, baseline, RUNS + "/" + failed.id + "/completion", json(failed.completion())).statusCode())
                    .isEqualTo(401);
            assertThat(status(failed)).isEqualTo("OPEN");
            assertResponse(put(CLIENT, baseline, RUNS + "/" + failed.id + "/completion", json(failed.completion())), 403,
                    "{\"error\":\"source-identity-mismatch\"}");
            // The reported outcome is kept as a claim, apart from published runs; nothing is published.
            assertThat(rejection(failed)).isEqualTo("REJECTED:SOURCE_IDENTITY_ABSENT:none:" + CLUSTER_A + ":none");
            assertThat(sql("SELECT outcome FROM identivyr.observation_run WHERE run_id = '" + failed.id + "'")).isEqualTo("FAILED");
            assertThat(presence(source)).isEqualTo(published);
            // The source is not blocked: the next run starts at once.
            run(source).observe(ALPHA, "a1").deliver(baseline, CLIENT, 200, "PUBLISHED");
        }
    }

    // --- Condition C: revalidation ----------------------------------------------------------------

    @Nested
    @DisplayName("Condition C: every batch and completion is authorized again, before the duplicate test")
    class Revalidation {

        @Test
        @DisplayName("Removing the instance stops its open run; idempotent retries do not bypass it")
        void removedInstance() throws Exception {
            String source = "k8s-removed";
            Run run = run(source).observe(ALPHA, "a1").observe(BETA, "b1");
            run.batchSize = 1;
            run.open(baseline, CLIENT);
            run.batch(baseline, CLIENT, 0, 201);
            try (Core changed = core(policiesExcept(source), List.of())) {
                run.batch(changed, CLIENT, 0, 403); // a repeat of a stored batch: still refused
                run.batch(changed, CLIENT, 1, 403);
                assertResponse(put(CLIENT, changed, RUNS + "/" + run.id + "/completion", json(run.completion())), 403,
                        "{\"error\":\"authorization-revoked\"}");
                assertResponse(put(CLIENT, changed, RUNS + "/" + run.id, json(run.start())), 403,
                        "{\"error\":\"instance-not-authorized\"}");
            }
            assertThat(status(run)).isEqualTo("OPEN");
            assertThat(presence(source)).isEmpty();
            assertThat(sql("SELECT count(*) FROM identivyr.observation_batch WHERE run_id = '" + run.id + "'")).isEqualTo("1");
        }

        @Test
        @DisplayName("Rebinding the instance to another source stops its open run")
        void reboundInstance() throws Exception {
            String source = "k8s-rebound";
            Run run = run(source).observe(ALPHA, "a1");
            run.open(baseline, CLIENT);
            Policy rebound = policy(source).withSource("k8s-rebound-2");
            try (Core changed = core(replace(source, rebound), List.of())) {
                run.batch(changed, CLIENT, 0, 403);
                assertResponse(put(CLIENT, changed, RUNS + "/" + run.id + "/completion", json(run.completion())), 403,
                        "{\"error\":\"authorization-revoked\"}");
            }
            assertThat(status(run)).isEqualTo("OPEN");
            assertThat(presence(source)).isEmpty();
        }

        @Test
        @DisplayName("Reassigning the instance to another identity: the old peer is refused, the new one cannot continue")
        void reassignedInstance() throws Exception {
            String source = "k8s-reassigned";
            Run run = run(source).observe(ALPHA, "a1");
            run.open(baseline, CLIENT);
            run.batch(baseline, CLIENT, 0, 201);
            try (Core changed = core(policiesExcept(source), List.of(policy(source)))) {
                assertResponse(put(CLIENT, changed, RUNS + "/" + run.id + "/completion", json(run.completion())), 403,
                        "{\"error\":\"authorization-revoked\"}");
                // The run belongs to the peer that opened it; the new assignee cannot complete it.
                assertResponse(put(OTHER_CLIENT, changed, RUNS + "/" + run.id + "/completion", json(run.completion())), 404,
                        "{\"error\":\"unknown-run\"}");
            }
            assertThat(status(run)).isEqualTo("OPEN");
            assertThat(presence(source)).isEmpty();
        }

        @Test
        @DisplayName("Narrowing the granted namespaces stops a run whose boundary they no longer cover")
        void narrowedScope() throws Exception {
            String source = "k8s-narrowed";
            Run run = run(source).observe(ALPHA, "a1").observe(BETA, "b1");
            run.open(baseline, CLIENT);
            run.batch(baseline, CLIENT, 0, 201);
            try (Core changed = core(replace(source, policy(source).withNamespaces("alpha")), List.of())) {
                assertResponse(put(CLIENT, changed, RUNS + "/" + run.id + "/completion", json(run.completion())), 403,
                        "{\"error\":\"authorization-revoked\"}");
                // A new run inside the narrowed grant is still accepted.
                Run inside = run(source).partitions(Partition.CLUSTER, ALPHA);
                assertResponse(put(CLIENT, changed, RUNS + "/" + inside.id, json(inside.start())), 409,
                        "{\"error\":\"run-in-progress\"}");
            }
            assertThat(status(run)).isEqualTo("OPEN");
            assertThat(presence(source)).isEmpty();
        }

        @Test
        @DisplayName("Removing a capability stops a run that claimed it, and its consistency claims with it")
        void reducedCapabilities() throws Exception {
            String source = "k8s-uncapable";
            Run run = run(source).observe(ALPHA, "a1");
            run.open(baseline, CLIENT);
            run.batch(baseline, CLIENT, 0, 201);
            Policy reduced = policy(source).withCapabilities("FULL_DISCOVERY", "PAGINATION").withConsistency();
            try (Core changed = core(replace(source, reduced), List.of())) {
                assertResponse(put(CLIENT, changed, RUNS + "/" + run.id + "/completion", json(run.completion())), 403,
                        "{\"error\":\"authorization-revoked\"}");
            }
            assertThat(status(run)).isEqualTo("OPEN");
            // Back under the original policy, the same completion is accepted: nothing was half-published.
            assertResponse(settled(baseline, CLIENT, run), 200, "{\"status\":\"PUBLISHED\"}");
            assertThat(presence(source)).isEqualTo("a1:OBSERVED");
        }

        @Test
        @DisplayName("Duplicates of a published run's deliveries are refused once authorization is removed")
        void duplicatesAfterRevocation() throws Exception {
            String source = "k8s-dupes";
            Run run = run(source).observe(ALPHA, "a1");
            run.deliver(baseline, CLIENT, 200, "PUBLISHED");
            assertResponse(put(CLIENT, baseline, RUNS + "/" + run.id + "/completion", json(run.completion())), 200,
                    "{\"status\":\"PUBLISHED\"}");
            try (Core changed = core(policiesExcept(source), List.of())) {
                assertResponse(put(CLIENT, changed, RUNS + "/" + run.id + "/completion", json(run.completion())), 403,
                        "{\"error\":\"authorization-revoked\"}");
                run.batch(changed, CLIENT, 0, 403);
            }
        }

        @Test
        @DisplayName("Concurrent deliveries to an old and a changed core: only the authorized ones are stored")
        void concurrentDeliveriesAcrossAChange() throws Exception {
            String source = "k8s-race";
            Run run = run(source);
            for (int i = 0; i < 12; i++) {
                run.observe(i % 2 == 0 ? ALPHA : BETA, "r" + i);
            }
            run.batchSize = 1;
            run.open(baseline, CLIENT);
            try (Core changed = core(policiesExcept(source), List.of())) {
                List<Integer> sequences = new ArrayList<>();
                for (int i = 0; i < run.batches().size(); i++) {
                    sequences.add(i);
                }
                List<String> results = concurrently(sequences.size(), sequences, sequence -> {
                    Core target = sequence % 2 == 0 ? baseline : changed;
                    int code = put(CLIENT, target, RUNS + "/" + run.id + "/batches/" + sequence,
                            json(run.batches().get(sequence))).statusCode();
                    return (sequence % 2 == 0 ? "old" : "new") + ":" + code;
                });
                assertThat(results).filteredOn(r -> r.startsWith("old")).allMatch(r -> r.equals("old:201"));
                assertThat(results).filteredOn(r -> r.startsWith("new")).allMatch(r -> r.equals("new:403"));
            }
            assertThat(sql("SELECT string_agg(sequence::text, ',' ORDER BY sequence) FROM identivyr.observation_batch"
                    + " WHERE run_id = '" + run.id + "'")).isEqualTo("0,2,4,6,8,10");
            assertThat(presence(source)).isEmpty();
        }

        @Test
        @DisplayName("An invalid or overlapping policy stops the core from starting")
        void invalidPoliciesFailAtStartup() {
            Policy overlapping = policy("k8s-bad").withExtraGrant("namespace:alpha", "k8s.role");
            assertThatThrownBy(() -> core(List.of(overlapping), List.of())).hasStackTraceContaining("overlapping grants");
            Policy wildcard = policy("k8s-bad").withNamespaces("*");
            assertThatThrownBy(() -> core(List.of(wildcard), List.of())).hasStackTraceContaining("partition");
        }
    }

    // --- M1.4a: run lifecycle -----------------------------------------------------------------------

    static final String MISMATCH = "{\"error\":\"source-identity-mismatch\"}";
    static final String RUN_CLOSED = "{\"error\":\"run-closed\"}";
    static final String ADMIN = "8a0c2a1e-7d65-4d0b-9e57-3f6f1d6f2b10";
    static final String ABANDONMENT = "/api/v1/admin/observation-runs/{run}/abandonment";
    static final String STEP_UP_CHALLENGE = "Bearer realm=\"identivyr-admin-api\", error=\"insufficient_user_authentication\","
            + " acr_values=\"mfa\", max_age=\"300\"";

    @Nested
    @DisplayName("M1.4a: run lifecycle (REJECTED, STALE and EXPLICIT abandonment, terminal immutability)")
    class Lifecycle {

        @Test
        @DisplayName("An identity mismatch closes the run REJECTED before the 403: recorded, nothing published, source free, binding kept")
        void identityMismatchIsRecordedAsRejected() throws Exception {
            String source = "k8s-rejected";
            run(source).observe(ALPHA, "a1").deliver(baseline, CLIENT, 200, "PUBLISHED");
            String versions = versions(source);
            Run rejected = run(source).observe(ALPHA, "a1").observe(BETA, "b1").identity(CLUSTER_B);
            rejected.deliver(baseline, CLIENT, 403, "source-identity-mismatch");

            assertThat(rejection(rejected)).isEqualTo("REJECTED:SOURCE_IDENTITY_MISMATCH:" + CLUSTER_B + ":" + CLUSTER_A + ":none");
            // The reported outcome, counts and digest are kept as claims, apart from the published metadata.
            assertThat(sql("SELECT outcome || ':' || batch_count || ':' || object_count || ':' || (completion_digest IS NOT NULL)"
                    + " || ':' || (closed_by IS NULL) || ':' || (close_event_id IS NULL)"
                    + " FROM identivyr.observation_run WHERE run_id = '" + rejected.id + "'")).isEqualTo("COMPLETE:1:2:true:true:true");
            // Nothing is published as evidence: no coverage, no version, no object or relationship points at the run.
            assertThat(published(rejected)).isEqualTo("0:0:0:0");
            assertThat(presence(source)).isEqualTo("a1:OBSERVED");
            assertThat(versions(source)).isEqualTo(versions);
            // What it staged stays as unpublished history.
            assertThat(sql("SELECT count(*) FROM identivyr.object_observation WHERE run_id = '" + rejected.id + "'")).isEqualTo("2");
            // A rejection never binds the source or changes its identity; the source is free at once.
            assertThat(binding(source)).isEqualTo(CLUSTER_A);
            run(source).observe(ALPHA, "a1").observe(BETA, "b1").deliver(baseline, CLIENT, 200, "PUBLISHED");
            assertThat(presence(source)).isEqualTo("a1:OBSERVED,b1:OBSERVED");
            assertThat(binding(source)).isEqualTo(CLUSTER_A);
        }

        @Test
        @DisplayName("Delivery, structure, peer and authorization are checked before the identity: those refusals change nothing")
        void nonIdentityRefusalsDoNotChangeTheRun() throws Exception {
            String source = "k8s-reject-order";
            Run run = run(source).observe(ALPHA, "a1").observe(BETA, "b1").identity(CLUSTER_B);
            run.batchSize = 1;
            run.open(baseline, CLIENT);
            run.batch(baseline, CLIENT, 0, 201);
            String before = row(run);

            assertResponse(complete(baseline, run), 409, "{\"error\":\"batches-missing\"}");
            RunCompletion full = run.completion();
            RunCompletion narrower = new RunCompletion(full.run(), full.outcome(), full.consistency(), full.batchCount(),
                    full.objectCount(), full.relationshipCount(), full.coverage().subList(1, full.coverage().size()),
                    full.problems(), full.nextCursor(), full.sourceVersion(), full.sourceIdentity(), full.finishedAt());
            run.batch(baseline, CLIENT, 1, 201);
            before = row(run);
            assertResponse(put(CLIENT, baseline, RUNS + "/" + run.id + "/completion", json(narrower)), 422,
                    "{\"error\":\"coverage-not-scope\"}");
            assertThat(put(OTHER_CLIENT, baseline, RUNS + "/" + run.id + "/completion", json(full)).statusCode()).isEqualTo(401);
            try (Core revoked = core(policiesExcept(source), List.of())) {
                assertResponse(complete(revoked, run), 403, "{\"error\":\"authorization-revoked\"}");
            }
            try (Core narrowed = core(replace(source, policy(source).withNamespaces("alpha")), List.of())) {
                assertResponse(complete(narrowed, run), 403, "{\"error\":\"authorization-revoked\"}");
            }
            assertThat(row(run)).isEqualTo(before);
            assertThat(status(run)).isEqualTo("OPEN");
            // Once everything else holds, the identity alone closes it REJECTED.
            assertResponse(complete(baseline, run), 403, MISMATCH);
            assertThat(rejection(run)).startsWith("REJECTED:SOURCE_IDENTITY_MISMATCH:");
            assertThat(published(run)).isEqualTo("0:0:0:0");
        }

        @Test
        @DisplayName("A rejection is idempotent and terminal: same answer on retry and after a restart, conflicts and re-authorization never rewrite it")
        void rejectionIsIdempotentAndTerminal() throws Exception {
            String source = "k8s-reject-retry";
            Run run = run(source).observe(ALPHA, "a1").identity(CLUSTER_B);
            run.deliver(baseline, CLIENT, 403, "source-identity-mismatch");
            String recorded = row(run);
            String problems = sql("SELECT count(*) FROM identivyr.observation_problem WHERE run_id = '" + run.id + "'");

            assertResponse(complete(baseline, run), 403, MISMATCH);
            try (Core restarted = core(SOURCES.stream().map(ConnectorAuthorizationIT::policy).toList(), List.of())) {
                assertResponse(complete(restarted, run), 403, MISMATCH);
            }
            // A different completion, even one that would now be accepted, does not replace the evidence.
            run.identity = CLUSTER_A;
            assertResponse(complete(baseline, run), 409, RUN_CLOSED);
            run.identity = CLUSTER_B;
            // Authorization is checked first on every retry: once removed, the answer is that refusal.
            try (Core revoked = core(policiesExcept(source), List.of())) {
                assertResponse(complete(revoked, run), 403, "{\"error\":\"authorization-revoked\"}");
            }
            // A repeated batch is recognised (200) and changes nothing.
            assertThat(put(CLIENT, baseline, RUNS + "/" + run.id + "/batches/0", json(run.batches().getFirst())).statusCode())
                    .isEqualTo(200);
            assertThat(row(run)).isEqualTo(recorded);
            assertThat(sql("SELECT count(*) FROM identivyr.observation_problem WHERE run_id = '" + run.id + "'")).isEqualTo(problems);
            assertThat(published(run)).isEqualTo("0:0:0:0");
        }

        @Test
        @DisplayName("Concurrency: identical rejected completions make one transition; a batch racing a completion never half-closes a run")
        void concurrentRejections() throws Exception {
            String source = "k8s-reject-race";
            Run run = run(source).observe(ALPHA, "a1").identity(CLUSTER_B);
            run.openAndSend(baseline, CLIENT);
            List<String> answers = concurrently(6, List.of(1, 2, 3, 4, 5, 6), n -> {
                var response = complete(baseline, run);
                return response.statusCode() + ":" + response.body();
            });
            assertThat(answers).containsOnly("403:" + MISMATCH);
            assertThat(rejection(run)).startsWith("REJECTED:SOURCE_IDENTITY_MISMATCH:");

            // A completion racing the last batch: either it is refused (batches-missing) and the run stays
            // open, or it sees every batch; it is never closed with a batch missing.
            for (int round = 0; round < 4; round++) {
                Run raced = run(source).observe(ALPHA, "a" + round).observe(BETA, "b" + round).identity(CLUSTER_B);
                raced.batchSize = 1;
                raced.open(baseline, CLIENT);
                raced.batch(baseline, CLIENT, 0, 201);
                List<String> results = concurrently(2, List.of("batch", "complete"), action -> action.equals("batch")
                        ? "batch:" + put(CLIENT, baseline, RUNS + "/" + raced.id + "/batches/1", json(raced.batches().get(1))).statusCode()
                        : "complete:" + complete(baseline, raced).statusCode());
                assertThat(results).contains("batch:201");
                if (status(raced).equals("OPEN")) {
                    assertThat(results).contains("complete:409");
                    assertResponse(complete(baseline, raced), 403, MISMATCH);
                } else {
                    assertThat(results).contains("complete:403");
                }
                assertThat(rejection(raced)).startsWith("REJECTED:SOURCE_IDENTITY_MISMATCH:");
                assertThat(sql("SELECT count(*) FROM identivyr.observation_batch WHERE run_id = '" + raced.id + "'")).isEqualTo("2");
            }
            assertThat(presence(source)).isEmpty();
        }

        @Test
        @DisplayName("Automatic abandonment (STALE): a recent run blocks its source, a stale one is closed by the next start; nothing published, history kept")
        void staleRunsAreAbandonedAtTheNextStart() throws Exception {
            String source = "k8s-stale";
            Run stale = run(source).observe(ALPHA, "a1");
            stale.openAndSend(baseline, CLIENT);
            Run next = run(source).observe(ALPHA, "a1");
            assertResponse(put(CLIENT, baseline, RUNS + "/" + next.id, json(next.start())), 409, "{\"error\":\"run-in-progress\"}");
            assertThat(status(stale)).isEqualTo("OPEN");

            // Its last activity is moved back past the idle time these cores use (1 h): test shortcut as the owner.
            sql("UPDATE identivyr.observation_run SET last_activity_at = now() - interval '2 hours' WHERE run_id = '" + stale.id + "'");
            next.openAndSend(baseline, CLIENT);
            assertThat(rejection(stale)).isEqualTo("ABANDONED:STALE:none:none:none");
            assertResponse(complete(baseline, stale), 409, RUN_CLOSED);
            assertThat(published(stale)).isEqualTo("0:0:0:0");
            assertThat(sql("SELECT count(*) FROM identivyr.object_observation WHERE run_id = '" + stale.id + "'")).isEqualTo("1");
            assertResponse(settled(baseline, CLIENT, next), 200, "{\"status\":\"PUBLISHED\"}");
            assertThat(presence(source)).isEqualTo("a1:OBSERVED");
        }

        @Test
        @DisplayName("Explicit abandonment: ABANDONED (EXPLICIT) and its ledger event commit together; nothing published; terminal")
        void explicitAbandonment() throws Exception {
            String source = "k8s-explicit";
            run(source).observe(ALPHA, "a1").deliver(baseline, CLIENT, 200, "PUBLISHED");
            Run open = run(source).observe(ALPHA, "a1").observe(BETA, "b1");
            open.openAndSend(baseline, CLIENT);
            long head = ledgerHead();

            var response = abandonAsAdmin(baseline, open.id.toString(), ISSUER.adminToken(), Map.of());
            assertThat(response.statusCode()).as(response.body()).isEqualTo(200);
            assertThat(response.body()).contains("\"run\":\"" + open.id + "\"", "\"status\":\"ABANDONED\"",
                    "\"closeReason\":\"EXPLICIT\"", "\"ledgerSequence\":" + (head + 1));
            assertThat(sql("SELECT status || ':' || close_reason || ':' || closed_by FROM identivyr.observation_run"
                    + " WHERE run_id = '" + open.id + "'")).isEqualTo("ABANDONED:EXPLICIT:" + ADMIN);
            // The run references its ledger event: actor, run, outcome; payload with reason and times; chained.
            assertThat(sql("SELECT e.event_type || ':' || e.outcome || ':' || e.actor_id || ':' || e.target_type || ':' || e.target_id"
                    + " || ':' || coalesce(e.prev_hash = p.hash, e.sequence = 1) FROM identivyr.observation_run r"
                    + " JOIN identivyr.ledger_event e ON e.event_id = r.close_event_id"
                    + " LEFT JOIN identivyr.ledger_event p ON p.sequence = e.sequence - 1"
                    + " WHERE r.run_id = '" + open.id + "'"))
                    .isEqualTo("admin.observation_run.abandon:SUCCESS:" + ADMIN + ":observation_run:" + open.id + ":true");
            assertThat(sql("SELECT e.payload FROM identivyr.observation_run r JOIN identivyr.ledger_event e ON e.event_id = r.close_event_id"
                    + " WHERE r.run_id = '" + open.id + "'"))
                    .contains("\"closeReason\":\"EXPLICIT\"", "\"previousStatus\":\"OPEN\"", "\"source\":\"" + source + "\"",
                            "\"closedAt\":", "\"startedAt\":", "\"authenticatedAt\":")
                    .doesNotContain("Bearer", "eyJ");
            assertThat(ledgerHead()).isEqualTo(head + 1);
            // Nothing staged is published; the binding is unchanged; the run is terminal; the source is free.
            assertThat(published(open)).isEqualTo("0:0:0:0");
            assertThat(presence(source)).isEqualTo("a1:OBSERVED");
            assertThat(binding(source)).isEqualTo(CLUSTER_A);
            assertResponse(complete(baseline, open), 409, RUN_CLOSED);
            assertThat(abandonAsAdmin(baseline, open.id.toString(), ISSUER.adminToken(), Map.of()).statusCode()).isEqualTo(409);
            assertThat(sql("SELECT outcome || ':' || payload FROM identivyr.ledger_event WHERE sequence = " + ledgerHead()))
                    .isEqualTo("FAILURE:{\"result\":\"run-closed\",\"status\":\"ABANDONED\"}");
            assertThat(abandonAsAdmin(baseline, RunId.random().toString(), ISSUER.adminToken(), Map.of()).statusCode()).isEqualTo(404);
            assertThat(abandonAsAdmin(baseline, "not-a-run", ISSUER.adminToken(), Map.of()).statusCode()).isEqualTo(400);
            run(source).observe(ALPHA, "a1").observe(BETA, "b1").deliver(baseline, CLIENT, 200, "PUBLISHED");

            // Who accepts no JSON gets no answer, and the run is abandoned all the same.
            Run unread = run(source).observe(ALPHA, "a1");
            unread.openAndSend(baseline, CLIENT);
            var none = abandonAsAdmin(baseline, unread.id.toString(), ISSUER.adminToken(), Map.of("Accept", "application/xml"));
            assertThat(none.statusCode()).isEqualTo(406);
            assertThat(none.body()).isEmpty();
            assertThat(sql("SELECT status FROM identivyr.observation_run WHERE run_id = '" + unread.id + "'")).isEqualTo("ABANDONED");
        }

        @Test
        @DisplayName("Abandonment needs the role and a recent step-up; MFA claims, old sessions, client flags and the connector interface are not enough")
        void abandonmentNeedsRoleAndRecentStepUp() throws Exception {
            String source = "k8s-explicit-stepup";
            Run open = run(source).observe(ALPHA, "a1");
            open.openAndSend(baseline, CLIENT);
            String before = row(open);
            long head = ledgerHead();
            long now = Instant.now().getEpochSecond();
            String id = open.id.toString();
            int userinfo = ISSUER.userinfoRequests();

            assertThat(abandonAsAdmin(baseline, id, null, Map.of()).statusCode()).isEqualTo(401);
            var noRole = abandonAsAdmin(baseline, id, ISSUER.token(c -> c.claim("resource_access", Map.of())), Map.of());
            assertThat(noRole.statusCode()).isEqualTo(403);
            // acr=mfa on a fresh token, but the last interactive authentication was 10 minutes ago.
            String oldSession = ISSUER.token(c -> c.claim("auth_time", now - 600));
            for (var stale : List.of(
                    abandonAsAdmin(baseline, id, oldSession, Map.of()),
                    abandonAsAdmin(baseline, id, oldSession, Map.of("X-Step-Up", "true", "X-Auth-Time", Long.toString(now))),
                    abandonAsAdmin(baseline, id, "?auth_time=" + now + "&acr=mfa&max_age=0", oldSession, Map.of()),
                    abandonAsAdmin(baseline, id, ISSUER.token(c -> c.claim("auth_time", null)), Map.of()),
                    abandonAsAdmin(baseline, id, ISSUER.token(c -> c.claim("auth_time", "recent")), Map.of()),
                    abandonAsAdmin(baseline, id, ISSUER.token(c -> c.claim("auth_time", now + 600)), Map.of()))) {
                assertThat(stale.statusCode()).isEqualTo(401);
                assertThat(stale.headers().firstValue("WWW-Authenticate")).hasValue(STEP_UP_CHALLENGE);
            }
            // A token below the required level is not a valid admin token at all.
            var password = abandonAsAdmin(baseline, id, ISSUER.token(c -> c.claim("acr", "pwd")), Map.of());
            assertThat(password.statusCode()).isEqualTo(401);
            assertThat(password.headers().firstValue("WWW-Authenticate").orElse("")).contains("invalid_token");
            // The connector interface has no administrative operation.
            assertThat(ingestPost(baseline, "/api/v1/admin/observation-runs/" + id + "/abandonment").statusCode()).isEqualTo(403);
            assertThat(ingestPost(baseline, RUNS + "/" + id + "/abandonment").statusCode()).isIn(403, 404, 405);

            assertThat(row(open)).isEqualTo(before);
            // None of these reached the IdP: the token alone refuses them.
            assertThat(ISSUER.userinfoRequests()).isEqualTo(userinfo);
            // Refusals of authenticated callers are recorded (role: not permitted; step-up: required), nothing else.
            assertThat(sql("SELECT string_agg(outcome || ':' || target_id || ':' || payload, '|' ORDER BY sequence)"
                    + " FROM identivyr.ledger_event WHERE sequence > " + head + " AND event_type = 'admin.access.denied'"))
                    .isEqualTo("DENIED:" + ABANDONMENT + ":{\"method\":\"POST\"}"
                            + ("|DENIED:" + ABANDONMENT + ":{\"method\":\"POST\",\"reason\":\"step-up-required\"}").repeat(6));
            // A valid, recent token is not enough on its own: the IdP must still confirm the session and the role.
            long beforeSession = ledgerHead();
            ISSUER.endSession(ADMIN);
            try {
                var ended = abandonAsAdmin(baseline, id, ISSUER.adminToken(), Map.of());
                assertThat(ended.statusCode()).isEqualTo(401);
                assertThat(ended.headers().firstValue("WWW-Authenticate")).hasValue("Bearer realm=\"identivyr-admin-api\", error=\"invalid_token\"");
            } finally {
                ISSUER.restore(ADMIN);
            }
            ISSUER.removeRole(ADMIN);
            try {
                assertThat(abandonAsAdmin(baseline, id, ISSUER.adminToken(), Map.of()).statusCode()).isEqualTo(403);
            } finally {
                ISSUER.restore(ADMIN);
            }
            ISSUER.setUserinfoAvailable(false);
            try {
                assertThat(abandonAsAdmin(baseline, id, ISSUER.adminToken(), Map.of()).statusCode()).isEqualTo(503);
            } finally {
                ISSUER.setUserinfoAvailable(true);
            }
            assertThat(row(open)).isEqualTo(before);
            assertThat(sql("SELECT string_agg(coalesce(payload::json ->> 'reason', 'none'), ',' ORDER BY sequence)"
                    + " FROM identivyr.ledger_event WHERE sequence > " + beforeSession + " AND event_type = 'admin.access.denied'"))
                    .isEqualTo("session-not-active,none,session-unverifiable");
            // SR-006: whoever checks the ledger does not act, in the token or, since then, at the IdP.
            long beforeRoles = ledgerHead();
            for (String acting : List.of("platform-operator", "platform-admin")) {
                assertThat(abandonAsAdmin(baseline, id, ISSUER.tokenWithRoles(acting, "platform-auditor"), Map.of()).statusCode()).isEqualTo(403);
                ISSUER.changeRoles(ADMIN, acting, "platform-auditor");
                try {
                    assertThat(abandonAsAdmin(baseline, id, ISSUER.tokenWithRoles(acting), Map.of()).statusCode()).isEqualTo(403);
                } finally {
                    ISSUER.restore(ADMIN);
                }
            }
            assertThat(row(open)).isEqualTo(before);
            assertThat(sql("SELECT string_agg(coalesce(payload::json ->> 'reason', 'none'), ',' ORDER BY sequence)"
                    + " FROM identivyr.ledger_event WHERE sequence > " + beforeRoles + " AND event_type = 'admin.access.denied'"))
                    .isEqualTo("roles-not-separated,roles-not-separated,roles-not-separated,roles-not-separated");
            // A recent step-up (30 s ago) is enough, and so is the role that operates.
            var recent = abandonAsAdmin(baseline, id, ISSUER.token(c -> c.claim("auth_time", now - 30)
                    .claim("resource_access", Map.of(LocalIssuer.AUDIENCE, Map.of("roles", List.of("platform-operator"))))), Map.of());
            assertThat(recent.statusCode()).as(recent.body()).isEqualTo(200);
            assertThat(rejection(open)).isEqualTo("ABANDONED:EXPLICIT:none:none:none");
        }

        @Test
        @DisplayName("If the ledger event cannot be appended the abandonment is rolled back: 503, run OPEN, no event; a retry commits both")
        void ledgerFailureRollsBackTheAbandonment() throws Exception {
            String source = "k8s-explicit-ledger";
            Run open = run(source).observe(ALPHA, "a1");
            open.openAndSend(baseline, CLIENT);
            String before = row(open);
            long head = ledgerHead();
            sql("CREATE FUNCTION identivyr.test_fail_abandon_event() RETURNS trigger LANGUAGE plpgsql AS $f$ BEGIN"
                    + " IF NEW.event_type = 'admin.observation_run.abandon' THEN RAISE EXCEPTION 'injected ledger failure'; END IF;"
                    + " RETURN NEW; END $f$; CREATE TRIGGER test_fail_abandon_event BEFORE INSERT ON identivyr.ledger_event"
                    + " FOR EACH ROW EXECUTE FUNCTION identivyr.test_fail_abandon_event()");
            try {
                assertThat(abandonAsAdmin(baseline, open.id.toString(), ISSUER.adminToken(), Map.of()).statusCode()).isEqualTo(503);
            } finally {
                sql("DROP TRIGGER test_fail_abandon_event ON identivyr.ledger_event; DROP FUNCTION identivyr.test_fail_abandon_event()");
            }
            assertThat(row(open)).isEqualTo(before);
            assertThat(ledgerHead()).isEqualTo(head);
            assertThat(abandonAsAdmin(baseline, open.id.toString(), ISSUER.adminToken(), Map.of()).statusCode()).isEqualTo(200);
            assertThat(ledgerHead()).isEqualTo(head + 1);
            assertThat(sql("SELECT count(*) FROM identivyr.observation_run r JOIN identivyr.ledger_event e"
                    + " ON e.event_id = r.close_event_id WHERE r.run_id = '" + open.id + "'")).isEqualTo("1");
        }

        @Test
        @DisplayName("Completion racing explicit abandonment: exactly one wins; the run and the ledger agree")
        void completionVersusAbandonment() throws Exception {
            String source = "k8s-explicit-race";
            String token = ISSUER.adminToken();
            for (int round = 0; round < 4; round++) {
                Run run = run(source).observe(ALPHA, "r" + round);
                run.openAndSend(baseline, CLIENT);
                List<String> results = concurrently(2, List.of("complete", "abandon"), action -> action.equals("complete")
                        ? "complete:" + complete(baseline, run).statusCode()
                        : "abandon:" + abandonAsAdmin(baseline, run.id.toString(), token, Map.of()).statusCode());
                String successes = sql("SELECT count(*) FROM identivyr.ledger_event WHERE event_type = 'admin.observation_run.abandon'"
                        + " AND outcome = 'SUCCESS' AND target_id = '" + run.id + "'");
                if (!status(run).equals("ABANDONED")) {
                    assertThat(results).containsExactlyInAnyOrder("complete:202", "abandon:409");
                    assertResponse(settled(baseline, CLIENT, run), 200, "{\"status\":\"PUBLISHED\"}");
                    assertThat(successes).isEqualTo("0");
                } else {
                    assertThat(results).containsExactlyInAnyOrder("complete:409", "abandon:200");
                    assertThat(successes).isEqualTo("1");
                    assertThat(published(run)).isEqualTo("0:0:0:0");
                }
            }
        }

        @Test
        @DisplayName("Database guards: closed runs never change, every abandonment has a reason, only a published run publishes")
        void databaseGuards() throws Exception {
            String source = "k8s-lifecycle-db";
            run(source).observe(ALPHA, "a0").deliver(baseline, CLIENT, 200, "PUBLISHED");
            Run rejected = run(source).observe(ALPHA, "a0").identity(CLUSTER_B);
            rejected.deliver(baseline, CLIENT, 403, "source-identity-mismatch");
            Run open = run(source).observe(ALPHA, "a0");
            open.openAndSend(baseline, CLIENT);
            String rejectedRow = row(rejected);
            String where = " WHERE source_system = '" + source + "'";
            List<String> forbidden = List.of(
                    "UPDATE identivyr.observation_run SET status = 'PUBLISHED' WHERE run_id = '" + rejected.id + "'",
                    "UPDATE identivyr.observation_run SET claimed_source_identity = '" + CLUSTER_A + "' WHERE run_id = '" + rejected.id + "'",
                    "UPDATE identivyr.observation_run SET close_reason = 'SOURCE_IDENTITY_CHANGED' WHERE run_id = '" + rejected.id + "'",
                    "DELETE FROM identivyr.observation_run WHERE run_id = '" + rejected.id + "'",
                    "UPDATE identivyr.observation_run SET status = 'ABANDONED', closed_at = now() WHERE run_id = '" + open.id + "'",
                    "UPDATE identivyr.observation_run SET status = 'ABANDONED', close_reason = 'EXPLICIT', closed_at = now()"
                            + " WHERE run_id = '" + open.id + "'",
                    "UPDATE identivyr.observation_run SET status = 'ABANDONED', close_reason = 'EXPLICIT', closed_at = now(),"
                            + " closed_by = '" + ADMIN + "', close_event_id = gen_random_uuid() WHERE run_id = '" + open.id + "'",
                    "UPDATE identivyr.observation_run SET status = 'ABANDONED', close_reason = 'EXPLICIT', closed_at = now(),"
                            + " closed_by = '" + ADMIN + "', close_event_id = (SELECT event_id FROM identivyr.ledger_event ORDER BY sequence"
                            + " DESC LIMIT 1) WHERE run_id = '" + open.id + "'",
                    "UPDATE identivyr.observation_run SET status = 'REJECTED', close_reason = 'SOURCE_IDENTITY_MISMATCH', closed_at = now()"
                            + " WHERE run_id = '" + open.id + "'",
                    "UPDATE identivyr.source_object SET last_run_id = '" + rejected.id + "'" + where,
                    "UPDATE identivyr.source_object SET presence_run_id = '" + open.id + "'" + where);
            try (Connection app = DB.app(); Statement statement = app.createStatement()) {
                for (String update : forbidden) {
                    assertThatThrownBy(() -> statement.execute(update)).as(update).isInstanceOf(SQLException.class);
                }
            }
            assertThat(row(rejected)).isEqualTo(rejectedRow);
            assertThat(status(open)).isEqualTo("OPEN");
            assertThat(presence(source)).isEqualTo("a0:OBSERVED");
        }

        // --- M1.4a review --------------------------------------------------------------------------

        @Test
        @DisplayName("R01: a rejection for an absent identity keeps its code across policy changes and restarts")
        void absentIdentityRejectionKeepsItsCode() throws Exception {
            String CHANGED = "{\"error\":\"source-identity-changed\"}";
            String REVOKED = "{\"error\":\"authorization-revoked\"}";
            // Refused by the pin: the policy pinned an identity (the generic type need not), the run reported none.
            String pinnedSource = "generic-absent-pin";
            Run byPin = run(pinnedSource).connectorType(GENERIC).observe(ALPHA, "g1").identity(null);
            try (Core pinned = core(replace(pinnedSource, policy(pinnedSource).withSourceIdentity(CLUSTER_A)), List.of())) {
                byPin.deliver(pinned, CLIENT, 403, "source-identity-mismatch");
            }
            assertThat(rejection(byPin)).isEqualTo("REJECTED:SOURCE_IDENTITY_ABSENT:none:" + CLUSTER_A + ":none");
            assertThat(basis(byPin)).isEqualTo("POLICY_PIN");
            String recorded = row(byPin);
            // The pin removed (the baseline core, a restart with another configuration): the same answer.
            // Before the correction this was source-identity-changed, read from the policy of the retry.
            assertResponse(complete(baseline, byPin), 403, MISMATCH);
            try (Core repinned = core(replace(pinnedSource, policy(pinnedSource).withSourceIdentity(CLUSTER_B)), List.of())) {
                assertResponse(complete(repinned, byPin), 403, MISMATCH);
            }
            // Unauthorized stays unauthorized; a different completion never rewrites the run.
            try (Core revoked = core(policiesExcept(pinnedSource), List.of())) {
                assertResponse(complete(revoked, byPin), 403, REVOKED);
            }
            byPin.identity = CLUSTER_A;
            assertResponse(complete(baseline, byPin), 409, RUN_CLOSED);
            byPin.identity = null;
            assertThat(row(byPin)).isEqualTo(recorded);
            assertThat(binding(pinnedSource)).isNullOrEmpty();

            // Refused by the binding: unpinned, bound by a published run, the run reported none.
            String boundSource = "generic-absent-bound";
            run(boundSource).connectorType(GENERIC).observe(ALPHA, "g1").deliver(baseline, CLIENT, 200, "PUBLISHED");
            Run byBinding = run(boundSource).connectorType(GENERIC).observe(ALPHA, "g2").identity(null);
            byBinding.deliver(baseline, CLIENT, 403, "source-identity-changed");
            assertThat(basis(byBinding)).isEqualTo("SOURCE_BINDING");
            recorded = row(byBinding);
            // A pin added after the fact (restart): the recorded answer, not the pin's.
            try (Core pinned = core(replace(boundSource, policy(boundSource).withSourceIdentity(CLUSTER_A)), List.of())) {
                assertResponse(complete(pinned, byBinding), 403, CHANGED);
            }
            assertResponse(complete(baseline, byBinding), 403, CHANGED);
            assertThat(row(byBinding)).isEqualTo(recorded);
            assertThat(binding(boundSource)).isEqualTo(CLUSTER_A);
            assertThat(published(byPin) + "," + published(byBinding)).isEqualTo("0:0:0:0,0:0:0:0");
        }

        /** The ledger outcome and result of the latest abandonment event about the run. */
        static String lastAbandonmentEvent(Run run) {
            return sql("SELECT outcome || ':' || (payload::jsonb ->> 'result') FROM identivyr.ledger_event WHERE target_id = '" + run.id
                    + "' AND event_type = 'admin.observation_run.abandon' ORDER BY sequence DESC LIMIT 1");
        }

        static String successEvents(Run run) {
            return sql("SELECT count(*) FROM identivyr.ledger_event WHERE target_id = '" + run.id
                    + "' AND event_type = 'admin.observation_run.abandon' AND outcome = 'SUCCESS'");
        }

        java.util.concurrent.CompletableFuture<HttpResponse<String>> abandonLater(Core core, Run run) {
            String port = core.context().getEnvironment().getProperty("local.server.port");
            HttpRequest request = HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + port
                    + "/api/v1/admin/observation-runs/" + run.id + "/abandonment")).POST(HttpRequest.BodyPublishers.noBody())
                    .header("Authorization", "Bearer " + ISSUER.adminToken()).timeout(Duration.ofSeconds(20)).build();
            return ADMIN_HTTP.sendAsync(request, HttpResponse.BodyHandlers.ofString());
        }

        Core shortDecisionCore() {
            return core(SOURCES.stream().map(ConnectorAuthorizationIT::policy).toList(), List.of(),
                    Map.of("identivyr.security.admin-step-up.decision-lifetime", "2s"));
        }

        @Test
        @DisplayName("R02: the decision starts before the IdP is asked, no lock is held meanwhile, and a slow IdP leaves no time to mutate")
        void slowIdpExpiresTheDecisionWithoutHoldingLocks() throws Exception {
            String source = "k8s-decision-idp";
            Run open = run(source).observe(ALPHA, "a1");
            open.openAndSend(baseline, CLIENT);
            try (Core core = shortDecisionCore()) {
                int asked = ISSUER.userinfoRequests();
                ISSUER.setUserinfoDelay(Duration.ofMillis(2500));
                try {
                    var pending = abandonLater(core, open);
                    long until = System.nanoTime() + Duration.ofSeconds(10).toNanos();
                    while (ISSUER.userinfoRequests() == asked && System.nanoTime() < until) {
                        Thread.sleep(20);
                    }
                    assertThat(ISSUER.userinfoRequests()).isGreaterThan(asked);
                    // While the IdP is being asked, neither the run nor the ledger is locked.
                    try (Connection app = DB.app(); Statement probe = app.createStatement()) {
                        app.setAutoCommit(false);
                        probe.execute("SELECT 1 FROM identivyr.observation_run WHERE run_id = '" + open.id + "' FOR UPDATE NOWAIT");
                        try (var lock = probe.executeQuery("SELECT pg_try_advisory_xact_lock(" + 0x4944564C45444752L + ")")) {
                            lock.next();
                            assertThat(lock.getBoolean(1)).isTrue();
                        }
                        app.rollback();
                    }
                    assertThat(pending.get(20, java.util.concurrent.TimeUnit.SECONDS).statusCode()).isEqualTo(503);
                } finally {
                    ISSUER.setUserinfoDelay(Duration.ZERO);
                }
                assertThat(status(open)).isEqualTo("OPEN");
                assertThat(successEvents(open)).isEqualTo("0");
                assertThat(lastAbandonmentEvent(open)).isEqualTo("FAILURE:authorization-decision-expired");
                // Without the delay, the same administrator succeeds within the same lifetime.
                assertThat(abandonLater(core, open).get(20, java.util.concurrent.TimeUnit.SECONDS).statusCode()).isEqualTo(200);
            }
        }

        @Test
        @DisplayName("R02: a lock wait longer than the decision's remaining lifetime rolls the abandonment back")
        void runLockWaitBeyondTheDecisionFailsSafely() throws Exception {
            String source = "k8s-decision-row";
            Run open = run(source).observe(ALPHA, "a1");
            open.openAndSend(baseline, CLIENT);
            try (Core core = shortDecisionCore(); Connection holder = DB.app(); Statement hold = holder.createStatement()) {
                holder.setAutoCommit(false);
                hold.execute("SELECT 1 FROM identivyr.observation_run WHERE run_id = '" + open.id + "' FOR UPDATE");
                long started = System.nanoTime();
                var response = abandonLater(core, open).get(20, java.util.concurrent.TimeUnit.SECONDS);
                long waited = Duration.ofNanos(System.nanoTime() - started).toMillis();
                holder.rollback();
                assertThat(response.statusCode()).isEqualTo(503);
                // Bounded by the lifetime (2 s), not by the role's lock_timeout (5 s) or the client.
                assertThat(waited).isLessThan(4500);
                assertThat(status(open)).isEqualTo("OPEN");
                assertThat(successEvents(open)).isEqualTo("0");
                assertThat(lastAbandonmentEvent(open)).isEqualTo("FAILURE:authorization-decision-expired");
            }
        }

        @Test
        @DisplayName("R02: a wait for the ledger beyond the decision's lifetime rolls back both the run and its event")
        void ledgerLockWaitBeyondTheDecisionFailsSafely() throws Exception {
            String source = "k8s-decision-ledger";
            Run open = run(source).observe(ALPHA, "a1");
            open.openAndSend(baseline, CLIENT);
            long head = ledgerHead();
            try (Core core = shortDecisionCore(); Connection holder = DB.app(); Statement hold = holder.createStatement()) {
                holder.setAutoCommit(false);
                hold.execute("SELECT pg_advisory_xact_lock(" + 0x4944564C45444752L + ")");
                var pending = abandonLater(core, open);
                // Past the 2 s lifetime the abandonment has given up; then the ledger is released (the
                // best-effort refusal record may then be appended).
                Thread.sleep(4000);
                holder.rollback();
                assertThat(pending.get(20, java.util.concurrent.TimeUnit.SECONDS).statusCode()).isEqualTo(503);
            }
            assertThat(status(open)).isEqualTo("OPEN");
            assertThat(sql("SELECT (close_event_id IS NULL) FROM identivyr.observation_run WHERE run_id = '" + open.id + "'"))
                    .isEqualTo("t");
            assertThat(successEvents(open)).isEqualTo("0");
            assertThat(ledgerHead()).isLessThanOrEqualTo(head + 1);
        }

        @Test
        @DisplayName("R03: every run reference of published knowledge and coverage is checked at commit, on insert and update")
        void publicationGuardsCoverEveryRunReference() throws Exception {
            String source = "k8s-publish-guard";
            Run published = run(source).observe(ALPHA, "a1").observe(Partition.CLUSTER, "uid-1").bind(ALPHA, "a1", "uid-1");
            published.deliver(baseline, CLIENT, 200, "PUBLISHED");
            Run rejected = run(source).observe(ALPHA, "a1").identity(CLUSTER_B);
            rejected.deliver(baseline, CLIENT, 403, "source-identity-mismatch");
            Run open = run(source).observe(ALPHA, "a1");
            open.openAndSend(baseline, CLIENT);
            String p = published.id.toString();
            String r = rejected.id.toString();
            String o = open.id.toString();
            String where = " WHERE source_system = '" + source + "'";
            // With its version 1 (from the published run), so that only the run references can be refused.
            java.util.function.BiFunction<String[], String, String> object = (runs, unused) ->
                    "WITH copy AS (INSERT INTO identivyr.source_object (source_system, object_type, native_id, first_run_id,"
                    + " first_observed_at, last_run_id, last_observed_at, presence, presence_run_id, current_version, partition)"
                    + " SELECT source_system, object_type, native_id || '-copy', '" + runs[0] + "', first_observed_at, '" + runs[1]
                    + "', last_observed_at, presence, '" + runs[2] + "', 1, partition FROM identivyr.source_object"
                    + where + " AND native_id = 'a1' RETURNING object_id)"
                    + " INSERT INTO identivyr.source_object_version (object_id, version, facts, facts_digest, run_id, observation_id,"
                    + " observed_at, recorded_at) SELECT copy.object_id, 1, v.facts, v.facts_digest, v.run_id, v.observation_id,"
                    + " v.observed_at, v.recorded_at FROM copy, identivyr.source_object_version v WHERE v.run_id = '" + p
                    + "' LIMIT 1";
            java.util.function.BiFunction<String[], String, String> relationship = (runs, unused) ->
                    "INSERT INTO identivyr.source_relationship (source_system, relationship_type, from_type, from_native_id,"
                    + " to_type, to_native_id, first_run_id, first_observed_at, last_run_id, last_observed_at, presence,"
                    + " presence_run_id, partition) SELECT source_system, relationship_type, from_type, from_native_id, to_type,"
                    + " to_native_id || '-copy', '" + runs[0] + "', first_observed_at, '" + runs[1] + "', last_observed_at,"
                    + " presence, '" + runs[2] + "', partition FROM identivyr.source_relationship" + where + " LIMIT 1";
            String coverage = "INSERT INTO identivyr.observation_coverage (run_id, kind, observed_type, status, observed,"
                    + " rejected, partition, consistency) SELECT '%s', kind, observed_type, status, observed, rejected,"
                    + " partition, consistency FROM identivyr.observation_coverage WHERE run_id = '" + p + "'";
            List<String> forbidden = List.of(
                    object.apply(new String[] {r, p, p}, null),
                    object.apply(new String[] {p, r, p}, null),
                    object.apply(new String[] {p, p, o}, null),
                    relationship.apply(new String[] {r, p, p}, null),
                    relationship.apply(new String[] {p, o, p}, null),
                    relationship.apply(new String[] {p, p, r}, null),
                    "INSERT INTO identivyr.source_object_version (object_id, version, facts, facts_digest, run_id, observation_id,"
                            + " observed_at, recorded_at) SELECT object_id, version + 100, facts, facts_digest, '" + r + "',"
                            + " observation_id, observed_at, recorded_at FROM identivyr.source_object_version WHERE run_id = '" + p
                            + "' LIMIT 1",
                    coverage.formatted(r),
                    coverage.formatted(o),
                    "UPDATE identivyr.source_relationship SET last_run_id = '" + r + "'" + where,
                    "UPDATE identivyr.source_relationship SET presence_run_id = '" + o + "'" + where,
                    "UPDATE identivyr.source_object SET presence_run_id = '" + r + "'" + where);
            try (Connection app = DB.app(); Statement statement = app.createStatement()) {
                for (String sql : forbidden) {
                    assertThatThrownBy(() -> statement.execute(sql)).as(sql).isInstanceOf(SQLException.class)
                            .hasMessageContaining("only a published run publishes");
                }
                // first_run_id never changes after the insert: not the runtime's to update, and V2's guard refuses
                // it to everyone, so checking it on insert covers it.
                assertThatThrownBy(() -> statement.execute("UPDATE identivyr.source_object SET first_run_id = '" + r + "'" + where))
                        .isInstanceOf(SQLException.class).hasMessageContaining("permission denied");
            }
            assertThatThrownBy(() -> DB.superuser("UPDATE identivyr.source_object SET first_run_id = '" + r + "'" + where))
                    .hasMessageContaining("identity of a source object cannot change");
            assertThatThrownBy(() -> DB.superuser("UPDATE identivyr.source_relationship SET first_run_id = '" + r + "'" + where))
                    .hasMessageContaining("cannot change");
            assertThat(published(rejected) + "," + published(open)).isEqualTo("0:0:0:0,0:0:0:0");
            assertThat(presence(source)).isEqualTo("a1:OBSERVED,uid-1:OBSERVED");
        }
    }

    // --- R03: historical versus currently usable relationships -------------------------------------

    @Nested
    @DisplayName("R03: relationship applicability is derived, never assumed from presence")
    class Applicability {

        @Test
        @DisplayName("A cluster role deleted and recreated under its name: old link endpoint not observed, new link resolved, then unknown")
        void recreatedEndpointsAndUnknownApplicability() throws Exception {
            String source = "k8s-recreated";
            run(source).observe(ALPHA, "a1").observe(Partition.CLUSTER, "uid-1").bind(ALPHA, "a1", "uid-1")
                    .deliver(baseline, CLIENT, 200, "PUBLISHED");
            // Same name, new UID: the binding now resolves to uid-2.
            run(source).observe(ALPHA, "a1").observe(Partition.CLUSTER, "uid-2").bind(ALPHA, "a1", "uid-2")
                    .deliver(baseline, CLIENT, 200, "PUBLISHED");
            assertThat(presence(source)).isEqualTo("a1:OBSERVED,uid-1:NOT_OBSERVED_IN_COMPLETE_RUN,uid-2:OBSERVED");
            // Presence alone: both links still OBSERVED (a fuzzy join is never retired by absence).
            assertThat(relationships(source)).isEqualTo("a1>uid-1:OBSERVED,a1>uid-2:OBSERVED");
            assertThat(applicability(source)).isEqualTo("a1>uid-1:ENDPOINT_NOT_OBSERVED:false,"
                    + "a1>uid-2:OBSERVED_IN_LATEST_COVERING_RUN:true");
            // The bindings of alpha cannot be read this time: what they resolve to now is unknown.
            run(source).observe(Partition.CLUSTER, "uid-2").fail(ALPHA).deliver(baseline, CLIENT, 200, "PUBLISHED");
            assertThat(applicability(source)).isEqualTo("a1>uid-1:ENDPOINT_NOT_OBSERVED:false,"
                    + "a1>uid-2:APPLICABILITY_UNKNOWN:false");
            // Nothing was deleted: every positive observation of both links is kept.
            assertThat(sql("SELECT string_agg(to_native_id || '=' || n, ',' ORDER BY to_native_id) FROM (SELECT to_native_id,"
                    + " count(*) n FROM identivyr.relationship_observation WHERE source_system = '" + source + "'"
                    + " GROUP BY to_native_id) r")).isEqualTo("uid-1=1,uid-2=1");
            assertThat(relationships(source)).isEqualTo("a1>uid-1:OBSERVED,a1>uid-2:OBSERVED");
        }
    }

    static String applicability(String source) {
        return sql("SELECT string_agg(from_native_id || '>' || to_native_id || ':' || applicability || ':' || newly_resolved,"
                + " ',' ORDER BY to_native_id) FROM identivyr.source_relationship_applicability WHERE source_system = '"
                + source + "'");
    }

    // --- Policies ---------------------------------------------------------------------------------

    /** The core's policy for one instance, as configuration properties. */
    record Policy(String source, String instance, String connectorType, List<String> modes, List<String> namespaces,
            List<String[]> extraGrants, List<String> consistency, List<String> capabilities, String sourceIdentity) {

        Policy withSource(String newSource) {
            return new Policy(newSource, instance, connectorType, modes, namespaces, extraGrants, consistency, capabilities,
                    sourceIdentity);
        }

        Policy withNamespaces(String... names) {
            return new Policy(source, instance, connectorType, modes, List.of(names), extraGrants, consistency, capabilities,
                    sourceIdentity);
        }

        Policy withCapabilities(String... names) {
            return new Policy(source, instance, connectorType, modes, namespaces, extraGrants, consistency, List.of(names),
                    sourceIdentity);
        }

        Policy withConsistency(String... classes) {
            return new Policy(source, instance, connectorType, modes, namespaces, extraGrants, List.of(classes), capabilities,
                    sourceIdentity);
        }

        Policy withSourceIdentity(String identity) {
            return new Policy(source, instance, connectorType, modes, namespaces, extraGrants, consistency, capabilities,
                    identity);
        }

        Policy withExtraGrant(String partition, String objectType) {
            List<String[]> grants = new ArrayList<>(extraGrants);
            grants.add(new String[] {partition, objectType});
            return new Policy(source, instance, connectorType, modes, namespaces, grants, consistency, capabilities,
                    sourceIdentity);
        }

        Map<String, String> properties(String prefix) {
            Map<String, String> m = new LinkedHashMap<>();
            m.put(prefix + "id", instance);
            m.put(prefix + "source", source);
            m.put(prefix + "connector-type", connectorType);
            m.put(prefix + "modes", String.join(",", modes));
            m.put(prefix + "grants[0].partitions", "cluster");
            m.put(prefix + "grants[0].object-types", CLUSTER_ROLE.value());
            m.put(prefix + "grants[0].relationship-types", BINDS_ROLE.value());
            m.put(prefix + "grants[1].partitions", String.join(",", namespaces.stream().map(n -> "namespace:" + n).toList()));
            m.put(prefix + "grants[1].object-types", ROLE.value());
            m.put(prefix + "grants[1].relationship-types", BINDS_ROLE.value());
            for (int i = 0; i < extraGrants.size(); i++) {
                m.put(prefix + "grants[" + (i + 2) + "].partitions", extraGrants.get(i)[0]);
                m.put(prefix + "grants[" + (i + 2) + "].object-types", extraGrants.get(i)[1]);
            }
            if (!consistency.isEmpty()) {
                m.put(prefix + "consistency", String.join(",", consistency));
            }
            m.put(prefix + "capabilities", String.join(",", capabilities));
            if (sourceIdentity != null) {
                m.put(prefix + "source-identity", sourceIdentity);
            }
            return m;
        }
    }

    static Policy policy(String source) {
        // Every Kubernetes instance pins its cluster (R02); the generic one does not have to.
        boolean generic = source.startsWith("generic-");
        return new Policy(source, instance(source), generic ? GENERIC : "kubernetes", List.of("FULL"), List.of("alpha", "beta"),
                List.of(), List.of("POINT_IN_TIME"), List.of("FULL_DISCOVERY", "PAGINATION", "POINT_IN_TIME_READ"),
                generic ? null : source.equals("k8s-cluster-b") ? CLUSTER_B : CLUSTER_A);
    }

    static List<Policy> policiesExcept(String source) {
        return SOURCES.stream().filter(s -> !s.equals(source)).map(ConnectorAuthorizationIT::policy).toList();
    }

    static List<Policy> replace(String source, Policy replacement) {
        return SOURCES.stream().map(s -> s.equals(source) ? replacement : policy(s)).toList();
    }

    static String instance(String source) {
        return "ci-" + source;
    }

    // --- Runs -------------------------------------------------------------------------------------

    Run run(String source) {
        return new Run(source);
    }

    /** A Kubernetes-shaped run: roles per namespace, cluster roles, bindings; its start, batches and completion. */
    final class Run {
        final RunId id = RunId.random();
        String source;
        String connectorType = "kubernetes";
        DiscoveryMode mode = DiscoveryMode.FULL;
        Set<String> claims = CLAIMS;
        List<Partition> partitions = List.of(Partition.CLUSTER, ALPHA, BETA);
        final Map<Partition, List<ObservedType>> extraTypes = new HashMap<>();
        final Map<Partition, List<String>> objects = new LinkedHashMap<>();
        final List<String[]> bindings = new ArrayList<>();
        final Map<String, ConsistencyClass> consistency = new HashMap<>();
        final Set<Partition> failed = new java.util.HashSet<>();
        String identity = CLUSTER_A;
        int batchSize = 1000;

        /** Fixed at creation: {@link #sourceKey} changes the source the run claims, not the instance delivering it. */
        final String instanceId;

        Run(String source) {
            this.source = source;
            this.instanceId = instance(source);
        }

        Run observe(Partition partition, String... names) {
            objects.computeIfAbsent(partition, p -> new ArrayList<>()).addAll(List.of(names));
            return this;
        }

        Run bind(Partition partition, String from, String to) {
            bindings.add(new String[] {partition.value(), from, to});
            return this;
        }

        Run consistency(Partition partition, ObservedType type, ConsistencyClass value) {
            consistency.put(partition.value() + " " + type.value(), value);
            return this;
        }

        Run partitions(Partition... names) {
            partitions = List.of(names);
            return this;
        }

        Run extraType(Partition partition, ObservedType type) {
            extraTypes.computeIfAbsent(partition, p -> new ArrayList<>()).add(type);
            return this;
        }

        Run claims(String... names) {
            claims = Set.of(names);
            return this;
        }

        Run connectorType(String type) {
            connectorType = type;
            return this;
        }

        Run incremental() {
            mode = DiscoveryMode.INCREMENTAL;
            return this;
        }

        Run sourceKey(String key) {
            source = key;
            return this;
        }

        Run identity(String value) {
            identity = value;
            return this;
        }

        Run fail(Partition partition) {
            failed.add(partition);
            return this;
        }

        ObjectType objectType(Partition partition) {
            return partition.equals(Partition.CLUSTER) ? CLUSTER_ROLE : ROLE;
        }

        CoverageBoundary boundary() {
            List<PartitionScope> scopes = new ArrayList<>();
            for (Partition p : partitions) {
                List<ObservedType> types = new ArrayList<>(List.of(objectType(p), BINDS_ROLE));
                types.addAll(extraTypes.getOrDefault(p, List.of()));
                scopes.add(new PartitionScope(p, types));
            }
            return new CoverageBoundary(new SourceSystemKey(source), scopes, List.of());
        }

        RunStart start() {
            return new RunStart(id, new SourceSystemKey(source), new ConnectorInstanceId(instanceId), connectorType,
                    "0.1.0", mode, mode == DiscoveryMode.INCREMENTAL ? Optional.of(new Cursor("rv=1")) : Optional.empty(),
                    boundary(), claims, T0);
        }

        SourceObjectRef ref(Partition partition, String name) {
            return SourceObjectRef.of(source, objectType(partition).value(), name);
        }

        List<ObservationBatch> batches() {
            List<Object> items = new ArrayList<>();
            objects.forEach((p, names) -> names.forEach(n -> items.add(new ObjectObservation(ObservationId.random(), ref(p, n),
                    Facts.of(Map.of("name", n)), new SourceLocator("k8s:" + p + "/" + n), T0, Set.of(), p))));
            for (String[] b : bindings) {
                Partition p = new Partition(b[0]);
                items.add(new RelationshipObservation(ObservationId.random(), BINDS_ROLE, ref(p, b[1]), ref(Partition.CLUSTER, b[2]),
                        new SourceLocator("k8s:" + p + "/" + b[1]), T0, Set.of(Uncertainty.CONCURRENT_CHANGE_POSSIBLE), p));
            }
            List<ObservationBatch> result = new ArrayList<>();
            for (int i = 0; i < items.size(); i += batchSize) {
                List<ObjectObservation> os = new ArrayList<>();
                List<RelationshipObservation> rs = new ArrayList<>();
                for (Object item : items.subList(i, Math.min(items.size(), i + batchSize))) {
                    if (item instanceof ObjectObservation o) {
                        os.add(o);
                    } else {
                        rs.add((RelationshipObservation) item);
                    }
                }
                result.add(new ObservationBatch(id, result.size(), os, rs));
            }
            return cached == null ? (cached = result) : cached;
        }

        private List<ObservationBatch> cached;

        RunCompletion completion() {
            List<ObservationBatch> batches = batches();
            List<Coverage> coverage = new ArrayList<>();
            for (CoverageBoundary.Entry e : boundary().entries()) {
                long observed = batches.stream().mapToLong(b -> b.objects().stream()
                        .filter(o -> o.partition().equals(e.partition()) && o.object().type().equals(e.type())).count()
                        + b.relationships().stream().filter(r -> r.partition().equals(e.partition()) && r.type().equals(e.type()))
                                .count()).sum();
                if (failed.contains(e.partition())) {
                    coverage.add(new Coverage(e.partition(), e.type(), CoverageStatus.FAILED, ConsistencyClass.FUZZY, 0, 0));
                    continue;
                }
                ConsistencyClass c = consistency.getOrDefault(e.partition().value() + " " + e.type().value(),
                        e.type() instanceof RelationshipType ? ConsistencyClass.FUZZY : ConsistencyClass.POINT_IN_TIME);
                coverage.add(new Coverage(e.partition(), e.type(), CoverageStatus.COMPLETE, c, observed, 0));
            }
            long objectCount = batches.stream().mapToLong(b -> b.objects().size()).sum();
            long relationshipCount = batches.stream().mapToLong(b -> b.relationships().size()).sum();
            return new RunCompletion(id, RunOutcome.of(coverage), RunCompletion.consistencyOf(coverage), batches.size(), objectCount,
                    relationshipCount, coverage, List.of(), Optional.empty(), Optional.empty(), Optional.ofNullable(identity),
                    T0.plusSeconds(30));
        }

        void open(Core core, Store peer) throws Exception {
            assertResponse(put(peer, core, RUNS + "/" + id, json(start())), 201, "{\"status\":\"created\"}");
        }

        void batch(Core core, Store peer, int sequence, int status) throws Exception {
            var response = put(peer, core, RUNS + "/" + id + "/batches/" + sequence, json(batches().get(sequence)));
            assertThat(response.statusCode()).as(response.body()).isEqualTo(status);
            if (status == 403) {
                assertThat(response.body()).isEqualTo("{\"error\":\"authorization-revoked\"}");
            }
        }

        /** Opens the run and delivers every batch, without completing it. */
        void openAndSend(Core core, Store peer) throws Exception {
            open(core, peer);
            for (ObservationBatch batch : batches()) {
                assertResponse(put(peer, core, RUNS + "/" + id + "/batches/" + batch.sequence(), json(batch)), 201,
                        "{\"status\":\"created\"}");
            }
        }

        /** Delivers the whole run; the completion must answer {@code status} with this status or error code. */
        void deliver(Core core, Store peer, int status, String code) throws Exception {
            openAndSend(core, peer);
            var response = settled(core, peer, this);
            assertResponse(response, status, status < 300 ? "{\"status\":\"" + code + "\"}" : "{\"error\":\"" + code + "\"}");
        }
    }

    /** Delivers a run until the first refusal; returns that response, or the completion's. */
    HttpResponse<String> attempt(Core core, Run run) throws Exception {
        HttpResponse<String> response = put(CLIENT, core, RUNS + "/" + run.id, json(run.start()));
        if (response.statusCode() != 201) {
            return response;
        }
        for (ObservationBatch batch : run.batches()) {
            response = put(CLIENT, core, RUNS + "/" + run.id + "/batches/" + batch.sequence(), json(batch));
            if (response.statusCode() != 201) {
                return response;
            }
        }
        return put(CLIENT, core, RUNS + "/" + run.id + "/completion", json(run.completion()));
    }

    void assertStart(Run run, int status, String code) throws Exception {
        assertResponse(put(CLIENT, baseline, RUNS + "/" + run.id, json(run.start())), status, "{\"error\":\"" + code + "\"}");
    }

    /** Ends an open run of the source as the core would after the abandonment delay (test shortcut, as the owner). */
    static void abandon(String source) {
        DB.superuser("UPDATE identivyr.observation_run SET status = 'ABANDONED', close_reason = 'STALE', closed_at = now()"
                + " WHERE source_system = '" + source + "' AND status = 'OPEN'");
    }

    // --- M1.4b: the current-state projection ------------------------------------------------------

    @Nested
    @DisplayName("M1.4b: refused requests never reach the projection")
    class ProjectionInvariance {

        @Test
        @DisplayName("Unauthenticated and unauthorized requests change no source state, coverage, object or relationship")
        void refusedRequestsLeaveTheProjectionUnchanged() throws Exception {
            String source = "k8s-projection";
            run(source).observe(ALPHA, "a1").observe(BETA, "b1").bind(ALPHA, "a1", "admin")
                    .deliver(baseline, CLIENT, 200, "PUBLISHED");
            JdbcCurrentStateProjection projection = baseline.context().getBean(JdbcCurrentStateProjection.class);
            Instant at = Instant.now();
            String before = projectionOf(projection, source, at);
            String runs = sql("SELECT count(*) FROM identivyr.observation_run WHERE source_system = '" + source + "'");

            Run foreign = run(source);
            assertThat(put(OTHER_CLIENT, baseline, RUNS + "/" + foreign.id, json(foreign.start())).statusCode()).isEqualTo(401);
            assertStart(run(source).partitions(Partition.CLUSTER, ALPHA, BETA, GAMMA), 403, "boundary-not-authorized");
            assertStart(run(source).extraType(ALPHA, new ObjectType("k8s.secret")), 403, "boundary-not-authorized");
            assertStart(run(source).connectorType("hr-csv"), 403, "connector-type-not-authorized");
            assertStart(run(source).incremental(), 403, "mode-not-authorized");
            assertStart(run(source).claims("FULL_DISCOVERY", "POINT_IN_TIME_READ", "CHANGE_BRACKETING"), 403,
                    "capability-not-authorized");
            Run unknown = run(source).observe(ALPHA, "x1");
            assertThat(put(CLIENT, baseline, RUNS + "/" + unknown.id + "/batches/0", json(unknown.batches().get(0)))
                    .statusCode()).isBetween(400, 499);
            assertThat(put(CLIENT, baseline, RUNS + "/" + unknown.id + "/completion", json(unknown.completion()))
                    .statusCode()).isBetween(400, 499);
            assertThat(put(OTHER_CLIENT, baseline, RUNS + "/" + unknown.id + "/completion", json(unknown.completion()))
                    .statusCode()).isEqualTo(401);
            assertThat(abandonAsAdmin(baseline, RunId.random().toString(), null, Map.of()).statusCode()).isEqualTo(401);
            assertThat(abandonAsAdmin(baseline, RunId.random().toString(),
                    ISSUER.token(c -> c.claim("resource_access", Map.of())), Map.of()).statusCode()).isEqualTo(403);

            assertThat(sql("SELECT count(*) FROM identivyr.observation_run WHERE source_system = '" + source + "'"))
                    .isEqualTo(runs);
            assertThat(projectionOf(projection, source, at)).isEqualTo(before);
        }

        /** The whole projection of a source at a fixed time, as the documents the API and the report give. */
        String projectionOf(JdbcCurrentStateProjection projection, String source, Instant at) {
            return projection.read(at, session -> {
                Map<String, Object> doc = new LinkedHashMap<>();
                doc.put("epoch", session.context().epochs().get(source));
                doc.put("source", ProjectionDocuments.source(session.source(source).orElseThrow()));
                doc.put("coverage", session.coverage(source).stream().map(ProjectionDocuments::entry).toList());
                doc.put("objects", session.objects(source, Optional.empty(), 500).stream()
                        .map(ProjectionDocuments::object).toList());
                doc.put("relationships", session.relationships(source, Optional.empty(), 500).stream()
                        .map(ProjectionDocuments::relationship).toList());
                return doc.toString();
            });
        }
    }

    // --- Cores ------------------------------------------------------------------------------------

    record Core(ConfigurableApplicationContext context, int port) implements AutoCloseable {
        @Override
        public void close() {
            context.close();
        }
    }

    /** Starts a core against the shared database with the given policies for the two read planes. */
    Core core(List<Policy> readPlane, List<Policy> other) {
        return core(readPlane, other, Map.of());
    }

    /** A core with extra settings, for example a short administrative decision lifetime. */
    Core core(List<Policy> readPlane, List<Policy> other, Map<String, String> extra) {
        Map<String, Object> p = new LinkedHashMap<>();
        p.put("spring.datasource.url", DB.jdbcUrl());
        p.put("spring.datasource.password", DB.appPassword());
        p.put("spring.datasource.hikari.data-source-properties.sslrootcert", PlatformTestDatabase.CERTIFICATE.file().toString());
        p.put("identivyr.security.admin-oidc.issuer-uri", ISSUER.issuer());
        p.put("identivyr.security.admin-oidc.jwk-set-uri", ISSUER.jwkSetUri());
        p.put("server.port", "0");
        // Several cores share the runtime role's connection limit with the other test contexts.
        p.put("spring.datasource.hikari.maximum-pool-size", "2");
        p.put("spring.datasource.hikari.minimum-idle", "0");
        String i = "identivyr.observation-ingest.";
        p.put(i + "enabled", "true");
        p.put(i + "port", "0");
        p.put(i + "keystore", SERVER.path().toString());
        p.put(i + "keystore-password", SERVER.passwordText());
        p.put(i + "truststore", PKI.truststore().path().toString());
        p.put(i + "truststore-password", PKI.truststore().passwordText());
        p.put(i + "abandon-open-runs-after", "1h");
        // Several cores with different policies share this database, which a deployment must not have (ADR-047):
        // each publishes what it received, woken by its own receipts, and does not look for the others' runs.
        p.put("identivyr.observation-publication.poll-interval", "1m");
        int client = 0;
        for (var entry : List.of(Map.entry(READ_PLANE, readPlane), Map.entry(OTHER_READ_PLANE, other))) {
            if (entry.getValue().isEmpty()) {
                continue;
            }
            p.put(i + "clients[" + client + "].identity", entry.getKey());
            for (int n = 0; n < entry.getValue().size(); n++) {
                p.putAll(entry.getValue().get(n).properties(i + "clients[" + client + "].connector-instances[" + n + "]."));
            }
            client++;
        }
        p.put("identivyr.viewed-objects.keys-file", PlatformTestDatabase.VIEWED_OBJECT_KEYS.toString());
        p.putAll(extra);
        // As command-line arguments: they override application.yml (builder properties would only be defaults).
        String[] args = p.entrySet().stream().map(e -> "--" + e.getKey() + "=" + e.getValue()).toArray(String[]::new);
        ConfigurableApplicationContext context = new SpringApplicationBuilder(CoreApplication.class).run(args);
        cores.add(context);
        return new Core(context, context.getBean(ObservationIngestListener.class).localPort());
    }

    // --- HTTP and SQL -----------------------------------------------------------------------------

    static String json(RunStart start) {
        return CanonicalJson.write(ObservationWireFormat.encode(start));
    }

    static String json(ObservationBatch batch) {
        return CanonicalJson.write(ObservationWireFormat.encode(batch));
    }

    static String json(RunCompletion completion) {
        return CanonicalJson.write(ObservationWireFormat.encode(completion));
    }

    static String presence(String source) {
        return sql("SELECT string_agg(native_id || ':' || presence, ',' ORDER BY native_id) FROM identivyr.source_object"
                + " WHERE source_system = '" + source + "'");
    }

    static String relationships(String source) {
        return sql("SELECT string_agg(from_native_id || '>' || to_native_id || ':' || presence, ',' ORDER BY from_native_id, to_native_id)"
                + " FROM identivyr.source_relationship WHERE source_system = '" + source + "'");
    }

    /** status:close_reason:claimed:expected:source_identity of a run, {@code none} for NULL. */
    static String rejection(Run run) {
        return sql("SELECT status || ':' || coalesce(close_reason, 'none') || ':' || coalesce(claimed_source_identity, 'none')"
                + " || ':' || coalesce(expected_source_identity, 'none') || ':' || coalesce(source_identity, 'none')"
                + " FROM identivyr.observation_run WHERE run_id = '" + run.id + "'");
    }

    /** Which expectation refused a REJECTED run (V6 rejection_basis). */
    static String basis(Run run) {
        return sql("SELECT coalesce(rejection_basis, 'none') FROM identivyr.observation_run WHERE run_id = '" + run.id + "'");
    }

    /** The run's row, for comparisons before and after a refused request. */
    static String row(Run run) {
        return sql("SELECT row_to_json(r)::text FROM identivyr.observation_run r WHERE run_id = '" + run.id + "'");
    }

    /** coverage:versions:objects:relationships that name the run as published evidence. */
    static String published(Run run) {
        String id = "'" + run.id + "'";
        return sql("SELECT (SELECT count(*) FROM identivyr.observation_coverage WHERE run_id = " + id + ") || ':' ||"
                + " (SELECT count(*) FROM identivyr.source_object_version WHERE run_id = " + id + ") || ':' ||"
                + " (SELECT count(*) FROM identivyr.source_object WHERE first_run_id = " + id + " OR last_run_id = " + id
                + " OR presence_run_id = " + id + ") || ':' ||"
                + " (SELECT count(*) FROM identivyr.source_relationship WHERE first_run_id = " + id + " OR last_run_id = " + id
                + " OR presence_run_id = " + id + ")");
    }

    static String versions(String source) {
        return sql("SELECT count(*) FROM identivyr.source_object_version v JOIN identivyr.source_object o"
                + " USING (object_id) WHERE o.source_system = '" + source + "'");
    }

    /** The identity the source is bound to: that of its latest published run. */
    static String binding(String source) {
        return sql("SELECT source_identity FROM identivyr.observation_run WHERE source_system = '" + source + "'"
                + " AND status = 'PUBLISHED' AND source_identity IS NOT NULL ORDER BY closed_at DESC LIMIT 1");
    }

    static long ledgerHead() {
        return Long.parseLong(sql("SELECT last_sequence FROM identivyr.ledger_head"));
    }

    /** Sends the completion, and again while the answer is "received", as the read plane does. */
    HttpResponse<String> settled(Core core, Store peer, Run run) throws IOException, InterruptedException {
        for (int i = 0; i < 400; i++) {
            HttpResponse<String> response = put(peer, core, RUNS + "/" + run.id + "/completion", json(run.completion()));
            if (response.statusCode() != 202) {
                return response;
            }
            Thread.sleep(50);
        }
        throw new AssertionError("run " + run.id + " stays received");
    }

    HttpResponse<String> complete(Core core, Run run) throws IOException, InterruptedException {
        return put(CLIENT, core, RUNS + "/" + run.id + "/completion", json(run.completion()));
    }

    /** POST to the admin API (plain HTTP on the core's server port, as the other admin API tests). */
    static HttpResponse<String> abandonAsAdmin(Core core, String run, String token, Map<String, String> headers)
            throws IOException, InterruptedException {
        return abandonAsAdmin(core, run, "", token, headers);
    }

    static HttpResponse<String> abandonAsAdmin(Core core, String run, String query, String token, Map<String, String> headers)
            throws IOException, InterruptedException {
        String port = core.context().getEnvironment().getProperty("local.server.port");
        HttpRequest.Builder request = HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + port
                + "/api/v1/admin/observation-runs/" + run + "/abandonment" + query)).POST(HttpRequest.BodyPublishers.noBody())
                .timeout(Duration.ofSeconds(15));
        if (token != null) {
            request.header("Authorization", "Bearer " + token);
        }
        headers.forEach(request::header);
        return ADMIN_HTTP.send(request.build(), HttpResponse.BodyHandlers.ofString());
    }

    static final HttpClient ADMIN_HTTP = HttpClient.newBuilder().version(HttpClient.Version.HTTP_1_1)
            .connectTimeout(Duration.ofSeconds(5)).build();

    /** POST on the connector (ingest) port, with the read plane's certificate. */
    HttpResponse<String> ingestPost(Core core, String path) throws IOException, InterruptedException {
        HttpRequest request = HttpRequest.newBuilder(URI.create("https://127.0.0.1:" + core.port() + path))
                .header("Authorization", "Bearer " + ISSUER.adminToken())
                .POST(HttpRequest.BodyPublishers.noBody()).timeout(Duration.ofSeconds(15)).build();
        return client(CLIENT).send(request, HttpResponse.BodyHandlers.ofString());
    }

    static String status(Run run) {
        return sql("SELECT status FROM identivyr.observation_run WHERE run_id = '" + run.id + "'");
    }

    static String sql(String query) {
        return DB.superuser(query);
    }

    static void assertResponse(HttpResponse<String> response, int status, String body) {
        assertThat(response.statusCode()).as(response.body()).isEqualTo(status);
        assertThat(response.body()).isEqualTo(body);
    }

    HttpResponse<String> put(Store certificate, Core core, String path, String body) throws IOException, InterruptedException {
        HttpRequest request = HttpRequest.newBuilder(URI.create("https://127.0.0.1:" + core.port() + path))
                .header("Content-Type", "application/json").PUT(HttpRequest.BodyPublishers.ofString(body))
                .timeout(Duration.ofSeconds(15)).build();
        return client(certificate).send(request, HttpResponse.BodyHandlers.ofString());
    }

    synchronized HttpClient client(Store certificate) {
        return clients.computeIfAbsent(certificate, key -> {
            try {
                KeyStore trust = KeyStore.getInstance("PKCS12");
                try (InputStream in = Files.newInputStream(PKI.truststore().path())) {
                    trust.load(in, PKI.truststore().password());
                }
                TrustManagerFactory tmf = TrustManagerFactory.getInstance("PKIX");
                tmf.init(trust);
                KeyStore keys = KeyStore.getInstance("PKCS12");
                try (InputStream in = Files.newInputStream(certificate.path())) {
                    keys.load(in, certificate.password());
                }
                KeyManagerFactory kmf = KeyManagerFactory.getInstance("PKIX");
                kmf.init(keys, certificate.password());
                SSLContext context = SSLContext.getInstance("TLSv1.3");
                context.init(kmf.getKeyManagers(), tmf.getTrustManagers(), null);
                SSLParameters parameters = new SSLParameters();
                parameters.setProtocols(new String[] {"TLSv1.3"});
                return HttpClient.newBuilder().sslContext(context).sslParameters(parameters)
                        .version(HttpClient.Version.HTTP_1_1).connectTimeout(Duration.ofSeconds(5)).build();
            } catch (Exception e) {
                throw new IllegalStateException(e);
            }
        });
    }

    interface Task<T, R> {
        R call(T input) throws Exception;
    }

    static <T, R> List<R> concurrently(int threads, List<T> inputs, Task<T, R> task) throws Exception {
        ExecutorService pool = Executors.newFixedThreadPool(threads);
        try {
            CountDownLatch ready = new CountDownLatch(inputs.size());
            CountDownLatch go = new CountDownLatch(1);
            List<Future<R>> futures = new ArrayList<>();
            for (T input : inputs) {
                Callable<R> call = () -> {
                    ready.countDown();
                    go.await();
                    return task.call(input);
                };
                futures.add(pool.submit(call));
            }
            ready.await();
            go.countDown();
            List<R> results = new ArrayList<>();
            for (Future<R> future : futures) {
                results.add(future.get());
            }
            return results;
        } finally {
            pool.shutdownNow();
        }
    }
}
