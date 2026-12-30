package io.identivyr.app.core.projection;

import io.identivyr.app.core.observation.ConnectorAuthorization;
import io.identivyr.app.core.observation.JdbcObservationStore.Attempt;
import io.identivyr.app.core.observation.JdbcObservationStore.Attempted;
import io.identivyr.app.core.observation.JdbcObservationStore;
import io.identivyr.app.core.observation.ObservationIngestProperties.Client;
import io.identivyr.app.core.observation.ObservationIngestProperties.Grant;
import io.identivyr.app.core.observation.ObservationIngestProperties.Instance;
import io.identivyr.app.core.observation.ObservationIngestProperties;
import io.identivyr.app.core.persistence.PlatformTestDatabase;
import io.identivyr.observation.CanonicalJson;
import io.identivyr.observation.ConnectorInstanceId;
import io.identivyr.observation.ConsistencyClass;
import io.identivyr.observation.Coverage;
import io.identivyr.observation.CoverageBoundary.PartitionScope;
import io.identivyr.observation.CoverageBoundary;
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
import io.identivyr.observation.projection.CurrentStateProjection.ProjectionSession;
import io.identivyr.observation.projection.Projection.CoverageEntryState;
import io.identivyr.observation.projection.Projection.ObjectState;
import io.identivyr.observation.projection.Projection.RelationshipState;
import io.identivyr.observation.projection.Projection.SourceState;
import java.io.PrintWriter;
import java.security.SecureRandom;
import java.sql.Connection;
import java.sql.SQLException;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.TreeSet;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.Function;
import java.util.logging.Logger;
import javax.sql.DataSource;

/**
 * Drives the real observation store to build histories for the projection's integration tests: runs are
 * started, delivered and completed through {@link JdbcObservationStore} on a controlled clock, exactly
 * as the ingest service does once a request is authorized. Rows the current code can no longer write
 * (pre-V3 and pre-V6 history) are produced by the database superuser.
 */
final class ProjectionLab {

    static final String PEER = "spiffe://identivyr.lab/read-plane/projection-it";
    static final Instant T0 = Instant.parse("2026-11-02T08:00:00Z");
    private static final AtomicInteger SOURCES = new AtomicInteger();
    private static final SecureRandom RANDOM = new SecureRandom();

    final PlatformTestDatabase db;
    final DataSource dataSource;
    final JdbcObservationStore store;
    private final Map<String, Instance> instances = new LinkedHashMap<>();
    /** How many observations each delivered batch holds. */
    int batchItems = 1000;
    Instant now = T0;

    ProjectionLab(PlatformTestDatabase db) {
        this(db, new AppDataSource(db));
    }

    /** With the store writing through {@code storeDataSource} (the projection always reads as the runtime role). */
    ProjectionLab(PlatformTestDatabase db, DataSource storeDataSource) {
        this(db, new JdbcObservationStore(storeDataSource));
    }

    /** With another store (a publication slice other than the default, R-1). */
    ProjectionLab(PlatformTestDatabase db, JdbcObservationStore store) {
        this.db = db;
        this.dataSource = new AppDataSource(db);
        this.store = store;
    }

    /** A source key unique in the shared test database. */
    static String key(String prefix) {
        return prefix + "-" + SOURCES.incrementAndGet() + "-" + Long.toString(RANDOM.nextLong() & 0xffffffL, 36);
    }

    // --- Configuration ---------------------------------------------------------------------------

    ProjectionLab configure(String source, String instance, String type, String identity, Grant... grants) {
        boolean kubernetes = type.equals("kubernetes");
        instances.put(source, new Instance(instance, source, type, List.of("FULL", "INCREMENTAL"), List.of(grants),
                kubernetes ? List.of("POINT_IN_TIME") : List.of(), List.copyOf(capabilities(type, DiscoveryMode.INCREMENTAL)), identity));
        return this;
    }

    /** What the lab's connectors declare, and what the policy allows them to: a completion is authorized again before it is published. */
    private static Set<String> capabilities(String type, DiscoveryMode mode) {
        Set<String> out = new TreeSet<>(Set.of("FULL_DISCOVERY"));
        if (mode == DiscoveryMode.INCREMENTAL) {
            out.add("INCREMENTAL_DISCOVERY");
        }
        if (type.equals("kubernetes")) {
            out.add("POINT_IN_TIME_READ");
        }
        return out;
    }

    ProjectionLab unconfigure(String source) {
        instances.remove(source);
        return this;
    }

    static Grant grant(String partition, List<String> objectTypes, List<String> relationshipTypes) {
        return new Grant(List.of(partition), objectTypes, relationshipTypes);
    }

    ConnectorAuthorization authorization() {
        Client client = new Client(PEER, List.copyOf(instances.values()));
        return new ConnectorAuthorization(new ObservationIngestProperties(false, null, false, null, null, null, null, null,
                List.of(client), null, Duration.ofMinutes(15)));
    }

    /** The projection's properties in this lab (by default the defaults); see {@link #history(int)}. */
    ProjectionProperties properties = new ProjectionProperties(null, null, null);

    /** Lists at most {@code maxRuns} recent runs per source: a deliberately small presentation bound (R02). */
    ProjectionLab history(int maxRuns) {
        properties = new ProjectionProperties(null, null, maxRuns);
        return this;
    }

    JdbcCurrentStateProjection projection() {
        return projection(properties);
    }

    JdbcCurrentStateProjection projection(ProjectionProperties properties) {
        return new JdbcCurrentStateProjection(dataSource, authorization(), properties, Duration.ofMinutes(15),
                Clock.fixed(now, ZoneOffset.UTC));
    }

    <T> T read(Function<ProjectionSession, T> reader) {
        return projection().read(now, reader::apply);
    }

    SourceState source(String source) {
        return read(s -> s.source(source).orElseThrow());
    }

    List<CoverageEntryState> coverage(String source) {
        return read(s -> s.coverage(source));
    }

    CoverageEntryState entry(String source, String partition, String type) {
        return coverage(source).stream()
                .filter(e -> java.util.Objects.equals(e.entry().partition(), partition) && e.entry().type().equals(type))
                .findFirst().orElseThrow(() -> new AssertionError("no entry " + partition + " " + type));
    }

    List<ObjectState> objects(String source) {
        return read(s -> s.objects(source, Optional.empty(), 1000));
    }

    ObjectState object(String source, String type, String nativeId) {
        return objects(source).stream().filter(o -> o.type().equals(type) && o.nativeId().equals(nativeId)).findFirst()
                .orElseThrow(() -> new AssertionError("no object " + type + " " + nativeId));
    }

    List<RelationshipState> relationships(String source) {
        return read(s -> s.relationships(source, Optional.empty(), 1000));
    }

    RelationshipState relationship(String source, String type, String fromId, String toId) {
        return relationships(source).stream()
                .filter(r -> r.type().equals(type) && r.from().nativeId().equals(fromId) && r.to().nativeId().equals(toId))
                .findFirst().orElseThrow(() -> new AssertionError("no relationship " + type + " " + fromId + " " + toId));
    }

    void advance(Duration d) {
        now = now.plus(d);
    }

    // --- Runs ------------------------------------------------------------------------------------

    Run run(String source) {
        return run(source, RunId.random());
    }

    /** With an identifier of the test's choice: where the run stands among the others in an index. */
    Run run(String source, RunId id) {
        Instance i = instances.get(source);
        if (i == null) {
            throw new IllegalStateException("configure " + source + " first");
        }
        return new Run(source, i, id);
    }

    private static ObservedType observedType(String type, boolean relationship) {
        return relationship ? new RelationshipType(type) : new ObjectType(type);
    }

    record Closed(String status, boolean duplicate, Optional<JdbcObservationStore.Publication> publication) {
    }

    final class Run {

        final RunId id;
        final String source;
        String instance;
        String type;
        String version = "0.1.0";
        DiscoveryMode mode = DiscoveryMode.FULL;
        String identity;
        Optional<String> pinned;
        final Map<String, List<ObservedType>> boundary = new LinkedHashMap<>();
        final List<ObjectObservation> objects = new ArrayList<>();
        final List<RelationshipObservation> relationships = new ArrayList<>();
        final Map<String, CoverageStatus> statuses = new LinkedHashMap<>();
        final Map<String, ConsistencyClass> consistency = new LinkedHashMap<>();

        Run(String source, Instance config, RunId id) {
            this.id = id;
            this.source = source;
            this.instance = config.id();
            this.type = config.connectorType();
            this.identity = config.sourceIdentity();
            this.pinned = Optional.ofNullable(config.sourceIdentity());
            for (Grant g : config.grants()) {
                for (String p : g.partitions()) {
                    List<ObservedType> types = boundary.computeIfAbsent(p, k -> new ArrayList<>());
                    g.objectTypes().forEach(t -> types.add(new ObjectType(t)));
                    g.relationshipTypes().forEach(t -> types.add(new RelationshipType(t)));
                }
            }
        }

        /** Replaces the requested boundary with exactly these entries ({@code partition type} pairs; relationships end in {@code >}). */
        Run boundary(String... entries) {
            boundary.clear();
            for (String e : entries) {
                String[] parts = e.split(" ");
                boolean rel = parts[1].endsWith(">");
                String t = rel ? parts[1].substring(0, parts[1].length() - 1) : parts[1];
                boundary.computeIfAbsent(parts[0], k -> new ArrayList<>()).add(observedType(t, rel));
            }
            return this;
        }

        Run instance(String value) {
            instance = value;
            return this;
        }

        Run connectorType(String value) {
            type = value;
            return this;
        }

        /** The version the connector gives for itself. */
        Run connectorVersion(String value) {
            version = value;
            return this;
        }

        Run incremental() {
            mode = DiscoveryMode.INCREMENTAL;
            return this;
        }

        Run reports(String value) {
            identity = value;
            return this;
        }

        Run pinned(String value) {
            pinned = Optional.ofNullable(value);
            return this;
        }

        Run object(String partition, String objectType, String nativeId, String... facts) {
            return object(partition, objectType, nativeId, Set.of(), facts);
        }

        Run object(String partition, String objectType, String nativeId, Set<Uncertainty> uncertainties, String... facts) {
            Map<String, String> f = new LinkedHashMap<>();
            f.put("name", nativeId);
            for (int i = 0; i + 1 < facts.length; i += 2) {
                f.put(facts[i], facts[i + 1]);
            }
            objects.add(new ObjectObservation(ObservationId.random(), SourceObjectRef.of(source, objectType, nativeId),
                    Facts.of(f), new SourceLocator("it:" + nativeId), now, uncertainties, new Partition(partition)));
            return this;
        }

        /** An object with exactly these facts (no {@code name} added): a published state replayed as observed. */
        Run observed(String partition, String objectType, String nativeId, Map<String, String> facts) {
            objects.add(new ObjectObservation(ObservationId.random(), SourceObjectRef.of(source, objectType, nativeId),
                    Facts.of(facts), new SourceLocator("it:" + nativeId), now, Set.of(), new Partition(partition)));
            return this;
        }

        Run relationship(String partition, String relType, String fromType, String fromId, String toType, String toId,
                Uncertainty... uncertainties) {
            relationships.add(new RelationshipObservation(ObservationId.random(), new RelationshipType(relType),
                    SourceObjectRef.of(source, fromType, fromId), SourceObjectRef.of(source, toType, toId),
                    new SourceLocator("it:" + fromId + ">" + toId), now, Set.of(uncertainties), new Partition(partition)));
            return this;
        }

        Run status(String partition, String observedType, CoverageStatus status) {
            statuses.put(partition + " " + observedType, status);
            return this;
        }

        Run consistency(String partition, String observedType, ConsistencyClass value) {
            consistency.put(partition + " " + observedType, value);
            return this;
        }

        CoverageBoundary coverageBoundary() {
            List<PartitionScope> scopes = new ArrayList<>();
            boundary.forEach((p, types) -> scopes.add(new PartitionScope(new Partition(p), types)));
            return new CoverageBoundary(new SourceSystemKey(source), scopes, List.of());
        }

        RunStart start() {
            return new RunStart(id, new SourceSystemKey(source), new ConnectorInstanceId(instance), type, version, mode,
                    mode == DiscoveryMode.INCREMENTAL ? Optional.of(new Cursor("c=1")) : Optional.empty(), coverageBoundary(),
                    capabilities(type, mode), now.plus(clockError));
        }

        /** How far the read plane's clock is from the core's. */
        Run clockError(Duration value) {
            clockError = value;
            return this;
        }

        List<Coverage> coverage(boolean failAll) {
            List<Coverage> out = new ArrayList<>();
            for (CoverageBoundary.Entry e : coverageBoundary().entries()) {
                String k = e.partition().value() + " " + e.type().value();
                CoverageStatus status = failAll ? CoverageStatus.FAILED : statuses.getOrDefault(k, CoverageStatus.COMPLETE);
                long observed = status == CoverageStatus.FAILED || status == CoverageStatus.UNSUPPORTED ? 0
                        : objects.stream().filter(o -> o.partition().equals(e.partition()) && o.object().type().equals(e.type()))
                                .count()
                                + relationships.stream().filter(r -> r.partition().equals(e.partition())
                                        && r.type().equals(e.type())).count();
                ConsistencyClass c = status == CoverageStatus.FAILED || status == CoverageStatus.UNSUPPORTED
                        ? ConsistencyClass.FUZZY
                        : consistency.getOrDefault(k, ConsistencyClass.POINT_IN_TIME);
                out.add(new Coverage(e.partition(), e.type(), status, c, observed, status == CoverageStatus.PARTIAL ? 1 : 0));
            }
            return out;
        }

        /** Opens the run; it stays open. */
        private Duration clockError = Duration.ZERO;

        Run open() {
            store.start(start(), PEER, digest(), now, Duration.ofMinutes(15), pinned);
            return this;
        }

        /** Opens, delivers and completes the run; returns the status it closed with. */
        String publish() {
            return deliver(false, Duration.ZERO);
        }

        /** Opens the run now, and delivers and completes it {@code delay} later (the lab clock advances). */
        String publishAfter(Duration delay) {
            return deliver(false, delay);
        }

        /** Opens the run and completes it as failed (every entry failed, nothing delivered). */
        String fail() {
            return deliver(true, Duration.ZERO);
        }

        private RunCompletion completion;

        private String deliver(boolean failAll, Duration delay) {
            open();
            advance(delay);
            deliverBatches(failAll);
            try {
                return complete().status();
            } catch (RuntimeException e) {
                throw new IllegalStateException("the completion of run " + id + " failed: " + e.getMessage(), e);
            }
        }

        /** Opens the run and delivers its batches, without completing it. */
        Run delivered() {
            open();
            deliverBatches(false);
            return this;
        }

        /** Sends the completion of a delivered run, as often as wanted; nothing is published by it. */
        JdbcObservationStore.Completed receive() {
            return receive(store);
        }

        JdbcObservationStore.Completed receive(JdbcObservationStore receiver) {
            return receiver.complete(completion, PEER, sha256(document()), document(), now, run -> pinned);
        }

        RunCompletion completion() {
            return completion;
        }

        private String document() {
            return CanonicalJson.write(ObservationWireFormat.encode(completion));
        }

        /**
         * Sends the completion and, if it is received, makes one attempt to publish it, as the core's publisher
         * does; calling it again repeats the same completion. An attempt that fails throws and leaves the run
         * {@code COMPLETING}, due again at once. No other received run may be due.
         */
        Closed complete() {
            return complete(store);
        }

        /** The same through another store: a run that continues in another database. */
        Closed complete(JdbcObservationStore target) {
            JdbcObservationStore.Completed received = receive(target);
            if (!received.pending()) {
                return new Closed(received.status(), received.duplicate(), Optional.empty());
            }
            Attempt attempt = target.beginAttempt(now, Duration.ZERO, 100).orElseThrow();
            if (!attempt.run().equals(id)) {
                throw new IllegalStateException("another received run was due: " + attempt.run());
            }
            return switch (target.publish(attempt, Clock.fixed(now, ZoneOffset.UTC), (peer, run, c) -> pinned)) {
                case Attempted.Published p -> new Closed("PUBLISHED", false, Optional.of(p.publication()));
                case Attempted.Rejected r -> new Closed("REJECTED", false, Optional.empty());
                case Attempted.Superseded s -> new Closed("COMPLETING", true, Optional.empty());
            };
        }

        private void deliverBatches(boolean failAll) {
            List<ObservationBatch> batches = new ArrayList<>();
            if (!failAll) {
                List<Object> items = new ArrayList<>();
                items.addAll(objects);
                items.addAll(relationships);
                for (int i = 0; i < items.size(); i += batchItems) {
                    List<ObjectObservation> os = new ArrayList<>();
                    List<RelationshipObservation> rs = new ArrayList<>();
                    for (Object item : items.subList(i, Math.min(items.size(), i + batchItems))) {
                        if (item instanceof ObjectObservation o) {
                            os.add(o);
                        } else {
                            rs.add((RelationshipObservation) item);
                        }
                    }
                    batches.add(new ObservationBatch(id, batches.size(), os, rs));
                }
            }
            for (ObservationBatch b : batches) {
                store.batch(b, PEER, digest(), now, run -> { });
            }
            List<Coverage> coverage = coverage(failAll);
            long oc = batches.stream().mapToLong(b -> b.objects().size()).sum();
            long rc = batches.stream().mapToLong(b -> b.relationships().size()).sum();
            completion = new RunCompletion(id, RunOutcome.of(coverage), RunCompletion.consistencyOf(coverage),
                    batches.size(), oc, rc, coverage, List.of(), Optional.empty(), Optional.empty(),
                    Optional.ofNullable(identity), now.plusSeconds(1));
        }
    }

    // --- History the current code no longer writes ---------------------------------------------------

    /** Turns a closed run into one recorded before migration V3: no boundary, no partitions, no identity. */
    void makePreV3(RunId run) {
        String id = run.value().toString();
        db.superuser("SET session_replication_role = replica; SET search_path = identivyr; "
                + "UPDATE observation_run SET boundary = NULL, boundary_digest = NULL, capabilities = NULL, "
                + "source_identity = NULL WHERE run_id = '" + id + "'; "
                + "UPDATE observation_coverage SET partition = NULL, consistency = NULL WHERE run_id = '" + id + "'; "
                + "UPDATE object_observation SET partition = NULL WHERE run_id = '" + id + "'; "
                + "UPDATE relationship_observation SET partition = NULL WHERE run_id = '" + id + "'; "
                + "UPDATE source_object SET partition = NULL WHERE last_run_id = '" + id + "'; "
                + "UPDATE source_relationship SET partition = NULL WHERE last_run_id = '" + id + "';");
    }

    /** Closes an open run as abandoned without a recorded reason, as before migration V6. */
    void abandonPreV6(RunId run) {
        db.superuser("SET session_replication_role = replica; SET search_path = identivyr; UPDATE observation_run SET status = 'ABANDONED', "
                + "closed_at = '" + now + "' WHERE run_id = '" + run.value() + "' AND status = 'OPEN';");
    }

    /** Closes an open run as explicitly abandoned by an administrator (the reason and actor fields of V6). */
    void abandonExplicitly(RunId run) {
        db.superuser("SET session_replication_role = replica; SET search_path = identivyr; UPDATE observation_run SET status = 'ABANDONED', "
                + "close_reason = 'EXPLICIT', closed_by = 'admin-it', close_event_id = gen_random_uuid(), closed_at = '"
                + now + "' WHERE run_id = '" + run.value() + "' AND status = 'OPEN';");
    }

    static byte[] sha256(String text) {
        try {
            return java.security.MessageDigest.getInstance("SHA-256").digest(text.getBytes(java.nio.charset.StandardCharsets.UTF_8));
        } catch (java.security.NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    static byte[] digest() {
        byte[] d = new byte[32];
        RANDOM.nextBytes(d);
        return d;
    }

    /** A data source that opens a new runtime-role connection per call. */
    static class AppDataSource implements DataSource {

        private final PlatformTestDatabase database;

        AppDataSource(PlatformTestDatabase database) {
            this.database = database;
        }

        @Override
        public Connection getConnection() throws SQLException {
            return database.app();
        }

        @Override
        public Connection getConnection(String username, String password) {
            throw new UnsupportedOperationException();
        }

        @Override
        public PrintWriter getLogWriter() {
            return null;
        }

        @Override
        public void setLogWriter(PrintWriter out) {
        }

        @Override
        public void setLoginTimeout(int seconds) {
        }

        @Override
        public int getLoginTimeout() {
            return 0;
        }

        @Override
        public Logger getParentLogger() {
            return Logger.getGlobal();
        }

        @Override
        public <T> T unwrap(Class<T> iface) throws SQLException {
            throw new SQLException("not a wrapper");
        }

        @Override
        public boolean isWrapperFor(Class<?> iface) {
            return false;
        }
    }
}
