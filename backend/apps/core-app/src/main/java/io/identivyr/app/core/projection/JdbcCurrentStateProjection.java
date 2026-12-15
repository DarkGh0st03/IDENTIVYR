package io.identivyr.app.core.projection;

import io.identivyr.app.core.observation.ConnectorAuthorization;
import io.identivyr.app.core.observation.ConnectorAuthorization.Policy;
import io.identivyr.app.core.observation.ConnectorTypeRules;
import io.identivyr.observation.CoverageBoundary;
import io.identivyr.observation.InvalidObservationException;
import io.identivyr.observation.ObjectType;
import io.identivyr.observation.ObservationWireFormat;
import io.identivyr.observation.ObservedType;
import io.identivyr.observation.Partition;
import io.identivyr.observation.projection.CurrentStateProjection;
import io.identivyr.observation.projection.Projection.CoverageEntryState;
import io.identivyr.observation.projection.Projection.EvaluationContext;
import io.identivyr.observation.projection.Projection.ObjectState;
import io.identivyr.observation.projection.Projection.RelationshipState;
import io.identivyr.observation.projection.Projection.SourceState;
import io.identivyr.observation.projection.ProjectionEvidence;
import io.identivyr.observation.projection.ProjectionEvidence.Coverage;
import io.identivyr.observation.projection.ProjectionEvidence.EntryHistory;
import io.identivyr.observation.projection.ProjectionEvidence.EntryKey;
import io.identivyr.observation.projection.ProjectionEvidence.IdentityEvidence;
import io.identivyr.observation.projection.ProjectionEvidence.ItemRuns;
import io.identivyr.observation.projection.ProjectionEvidence.Kind;
import io.identivyr.observation.projection.ProjectionEvidence.ObjectRecord;
import io.identivyr.observation.projection.ProjectionEvidence.RelationshipRecord;
import io.identivyr.observation.projection.ProjectionEvidence.Run;
import io.identivyr.observation.projection.ProjectionEvidence.Source;
import io.identivyr.observation.projection.ProjectionEvidence.SourceConfiguration;
import io.identivyr.observation.projection.ProjectionRules;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.sql.Array;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.OffsetDateTime;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.UUID;
import javax.sql.DataSource;
import tools.jackson.core.JacksonException;
import tools.jackson.databind.json.JsonMapper;

/**
 * The current-state projection over the platform database (M1.4b, ADR-042): evaluated at query time,
 * in the application, from the append-only observation log and the published inventory. Nothing is
 * materialized, cached across sessions or written.
 *
 * <p>Each session is one PostgreSQL transaction {@code REPEATABLE READ, READ ONLY}: every query of the
 * session sees one snapshot, so a publication (which closes its run and writes the inventory in one
 * transaction) is either wholly visible or not at all; staged batches are never read (only published
 * tables and closed runs are); and the database itself refuses any write.
 *
 * <p>The configuration of every source comes from the ingest policies ({@link ConnectorAuthorization}),
 * the single source configuration authority; only the parts that carry no secret are used (no client
 * identity, certificate or key material).
 */
public final class JdbcCurrentStateProjection implements CurrentStateProjection {

    private static final JsonMapper JSON = JsonMapper.builder().build();

    private static final String RUN_COLUMNS = "r.run_id, r.status, r.outcome, r.consistency, r.mode, r.connector_instance, "
            + "r.connector_type, r.boundary::text, r.source_identity, r.close_reason, r.rejection_basis, "
            + "r.claimed_source_identity, r.expected_source_identity, r.received_at, r.last_activity_at, r.closed_at, "
            + "r.started_at, r.finished_at";

    /**
     * Newest first, as ProjectionEvidence.Run.NEWEST_FIRST: receipt, then an open run, then the later close;
     * on an exact tie an unsuccessful run first (the weaker conclusion), then the greater run id.
     */
    private static final String NEWEST_FIRST = "r.received_at DESC, r.closed_at DESC NULLS FIRST, "
            + "(r.status = 'PUBLISHED') ASC, r.run_id DESC";

    /**
     * An item's own evidence (M1.4b review, R01): the run that last observed it (receipt, close, and its
     * coverage of the item's entry) and the run that recorded its presence (for a negative observation).
     */
    private static final String ITEM_RUNS = "lr.connector_instance, lr.connector_type, lr.received_at, lr.closed_at, "
            + "lc.status, lc.consistency, pr.received_at, pr.closed_at ";

    private static final String OBJECT_SELECT = "SELECT o.object_id, o.object_type, o.native_id, o.partition, o.presence, "
            + "o.presence_run_id, o.first_run_id, o.last_run_id, o.first_observed_at, o.last_observed_at, o.current_version, "
            + "v.run_id, v.observation_id, v.recorded_at, v.facts::text, lo.observation_id, lo.uncertainties, " + ITEM_RUNS
            + "FROM source_object o "
            + "JOIN source_object_version v ON v.object_id = o.object_id AND v.version = o.current_version "
            + "LEFT JOIN object_observation lo ON lo.run_id = o.last_run_id AND lo.source_system = o.source_system "
            + "AND lo.object_type = o.object_type AND lo.native_id = o.native_id "
            + "LEFT JOIN observation_run lr ON lr.run_id = o.last_run_id "
            + "LEFT JOIN observation_coverage lc ON lc.run_id = o.last_run_id AND lc.kind = 'object' "
            + "AND lc.observed_type = o.object_type AND lc.partition = o.partition "
            + "LEFT JOIN observation_run pr ON pr.run_id = o.presence_run_id ";

    private static final String RELATIONSHIP_SELECT = "SELECT s.relationship_id, s.relationship_type, s.from_type, "
            + "s.from_native_id, s.to_type, s.to_native_id, s.partition, s.presence, s.presence_run_id, s.first_run_id, "
            + "s.last_run_id, s.first_observed_at, s.last_observed_at, lo.observation_id, lo.uncertainties, " + ITEM_RUNS
            + "FROM source_relationship s "
            + "LEFT JOIN relationship_observation lo ON lo.run_id = s.last_run_id AND lo.source_system = s.source_system "
            + "AND lo.relationship_type = s.relationship_type AND lo.from_type = s.from_type "
            + "AND lo.from_native_id = s.from_native_id AND lo.to_type = s.to_type AND lo.to_native_id = s.to_native_id "
            + "LEFT JOIN observation_run lr ON lr.run_id = s.last_run_id "
            + "LEFT JOIN observation_coverage lc ON lc.run_id = s.last_run_id AND lc.kind = 'relationship' "
            + "AND lc.observed_type = s.relationship_type AND lc.partition = s.partition "
            + "LEFT JOIN observation_run pr ON pr.run_id = s.presence_run_id ";

    private final DataSource dataSource;
    private final ConnectorAuthorization authorization;
    private final ProjectionProperties properties;
    private final Duration openRunIdleLimit;
    private final Clock clock;

    public JdbcCurrentStateProjection(DataSource dataSource, ConnectorAuthorization authorization,
            ProjectionProperties properties, Duration openRunIdleLimit, Clock clock) {
        this.dataSource = dataSource;
        this.authorization = authorization;
        this.properties = properties;
        this.openRunIdleLimit = openRunIdleLimit;
        this.clock = clock;
    }

    /** The projection could not be read (the database refused or timed out); nothing is concluded. */
    public static final class ProjectionUnavailableException extends RuntimeException {

        ProjectionUnavailableException(SQLException cause) {
            super("the current-state projection could not be read", cause);
        }
    }

    public ProjectionProperties properties() {
        return properties;
    }

    @Override
    public <T> T read(Reader<T> reader) {
        return read(clock.instant(), reader);
    }

    /**
     * Re-evaluates the <b>latest</b> stored evidence with a fixed evaluation time {@code at}: for a
     * continuation of an earlier read (a page cursor) and for tests. Freshness and stalled runs are relative
     * to {@code at}; the evidence is the database as it is now, in one new snapshot. This is not a
     * reconstruction of the database as of {@code at}: runs closed after {@code at} are included (and a
     * cursor detects them through the source's epoch). See ADR-042 §11.
     */
    public <T> T read(Instant at, Reader<T> reader) {
        try (Connection c = dataSource.getConnection()) {
            boolean autoCommit = c.getAutoCommit();
            c.setAutoCommit(false);
            try {
                try (Statement s = c.createStatement()) {
                    s.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY");
                }
                Session session = new Session(c, at);
                try {
                    return reader.read(session);
                } finally {
                    session.closed = true;
                }
            } finally {
                c.rollback();
                c.setAutoCommit(autoCommit);
            }
        } catch (SQLException e) {
            throw new ProjectionUnavailableException(e);
        } catch (UncheckedSql e) {
            throw new ProjectionUnavailableException(e.getCause());
        }
    }

    private static final class UncheckedSql extends RuntimeException {

        UncheckedSql(SQLException cause) {
            super(cause);
        }

        @Override
        public synchronized SQLException getCause() {
            return (SQLException) super.getCause();
        }
    }

    /** What one session knows about a source. */
    private record Loaded(Source evidence, SourceState state, Map<EntryKey, CoverageEntryState> coverage) {
    }

    private final class Session implements ProjectionSession {

        private final Connection c;
        private final Instant at;
        private final Map<String, Policy> policies = new TreeMap<>();
        private final Map<String, Loaded> loaded = new HashMap<>();
        private EvaluationContext context;
        private volatile boolean closed;

        Session(Connection c, Instant at) {
            this.c = c;
            this.at = at;
            for (Policy p : authorization.policies()) {
                policies.put(p.source().value(), p);
            }
        }

        private void open() {
            if (closed) {
                throw new IllegalStateException("the projection session is closed");
            }
        }

        @Override
        public EvaluationContext context() {
            open();
            if (context == null) {
                Map<String, String> configDigests = new TreeMap<>();
                StringBuilder all = new StringBuilder();
                for (String source : sourceKeys()) {
                    String d = configurationDigest(source);
                    configDigests.put(source, d);
                    all.append(source).append('=').append(d).append(';');
                }
                Map<String, String> epochs = new TreeMap<>();
                Map<String, String> closedRuns = closedRunSummaries();
                for (Map.Entry<String, String> e : configDigests.entrySet()) {
                    epochs.put(e.getKey(), digest(e.getValue() + "|" + closedRuns.getOrDefault(e.getKey(), "0|-")));
                }
                context = new EvaluationContext(at, digest(all.toString()), epochs);
            }
            return context;
        }

        @Override
        public List<SourceState> sources() {
            open();
            List<SourceState> result = new ArrayList<>();
            for (String source : sourceKeys()) {
                result.add(load(source).state());
            }
            return result;
        }

        @Override
        public Optional<SourceState> source(String source) {
            open();
            return known(source) ? Optional.of(load(source).state()) : Optional.empty();
        }

        @Override
        public List<CoverageEntryState> coverage(String source) {
            open();
            return known(source) ? List.copyOf(load(source).coverage().values()) : List.of();
        }

        @Override
        public List<ObjectState> objects(String source, Optional<ObjectKey> after, int limit) {
            open();
            if (!known(source)) {
                return List.of();
            }
            Loaded l = load(source);
            int n = Math.min(Math.max(limit, 0), properties.maxPageSize());
            List<ObjectRecord> records = query(OBJECT_SELECT + "WHERE o.source_system = ? "
                    + (after.isPresent() ? "AND (o.object_type, o.native_id) > (?, ?) " : "")
                    + "ORDER BY o.object_type, o.native_id LIMIT ?", s -> {
                        int i = 1;
                        set(s, i++, source);
                        if (after.isPresent()) {
                            set(s, i++, after.get().type());
                            set(s, i++, after.get().nativeId());
                        }
                        set(s, i, n);
                    }, JdbcCurrentStateProjection::objectRecord);
            return records.stream().map(o -> ProjectionRules.object(l.evidence(), l.state(), l.coverage(), o, at)).toList();
        }

        @Override
        public List<RelationshipState> relationships(String source, Optional<RelationshipKey> after, int limit) {
            open();
            if (!known(source)) {
                return List.of();
            }
            Loaded l = load(source);
            int n = Math.min(Math.max(limit, 0), properties.maxPageSize());
            List<RelationshipRow> rows = query(RELATIONSHIP_SELECT + "WHERE s.source_system = ? "
                    + (after.isPresent()
                            ? "AND (s.relationship_type, s.from_type, s.from_native_id, s.to_type, s.to_native_id) "
                                    + "> (?, ?, ?, ?, ?) "
                            : "")
                    + "ORDER BY s.relationship_type, s.from_type, s.from_native_id, s.to_type, s.to_native_id LIMIT ?",
                    s -> {
                        int i = 1;
                        set(s, i++, source);
                        if (after.isPresent()) {
                            RelationshipKey k = after.get();
                            set(s, i++, k.type());
                            set(s, i++, k.fromType());
                            set(s, i++, k.fromNativeId());
                            set(s, i++, k.toType());
                            set(s, i++, k.toNativeId());
                        }
                        set(s, i, n);
                    }, JdbcCurrentStateProjection::relationshipRow);
            Map<ObjectKey, ObjectRecord> endpoints = endpoints(source, rows);
            List<RelationshipState> result = new ArrayList<>();
            for (RelationshipRow r : rows) {
                RelationshipRecord record = r.with(Optional.ofNullable(endpoints.get(new ObjectKey(r.fromType, r.fromNativeId))),
                        Optional.ofNullable(endpoints.get(new ObjectKey(r.toType, r.toNativeId))));
                result.add(ProjectionRules.relationship(l.evidence(), l.state(), l.coverage(), record, at));
            }
            return result;
        }

        /** The published objects a page of relationships names, in one query. */
        private Map<ObjectKey, ObjectRecord> endpoints(String source, List<RelationshipRow> rows) {
            Set<ObjectKey> keys = new TreeSet<>(java.util.Comparator.comparing(ObjectKey::type)
                    .thenComparing(ObjectKey::nativeId));
            for (RelationshipRow r : rows) {
                keys.add(new ObjectKey(r.fromType, r.fromNativeId));
                keys.add(new ObjectKey(r.toType, r.toNativeId));
            }
            if (keys.isEmpty()) {
                return Map.of();
            }
            String[] types = keys.stream().map(ObjectKey::type).toArray(String[]::new);
            String[] ids = keys.stream().map(ObjectKey::nativeId).toArray(String[]::new);
            List<ObjectRecord> found = query(OBJECT_SELECT + "WHERE o.source_system = ? AND (o.object_type, o.native_id) IN "
                    + "(SELECT * FROM unnest(?::text[], ?::text[]))", s -> {
                        set(s, 1, source);
                        array(s, 2, types);
                        array(s, 3, ids);
                    }, JdbcCurrentStateProjection::objectRecord);
            Map<ObjectKey, ObjectRecord> result = new HashMap<>();
            for (ObjectRecord o : found) {
                result.put(new ObjectKey(o.type(), o.nativeId()), o);
            }
            return result;
        }

        // --- Sources ---------------------------------------------------------------------------------

        private List<String> sourceKeys() {
            TreeSet<String> keys = new TreeSet<>(policies.keySet());
            keys.addAll(query("SELECT DISTINCT source_system FROM observation_run", s -> { }, r -> r.getString(1)));
            return List.copyOf(keys);
        }

        private boolean known(String source) {
            if (policies.containsKey(source)) {
                return true;
            }
            return !query("SELECT 1 FROM observation_run WHERE source_system = ? LIMIT 1", s -> set(s, 1, source),
                    r -> r.getInt(1)).isEmpty();
        }

        /** Per source with runs: the number of closed runs and the latest close, which change with every closure. */
        private Map<String, String> closedRunSummaries() {
            Map<String, String> result = new HashMap<>();
            query("SELECT source_system, count(*), max(closed_at) FROM observation_run WHERE status <> 'OPEN' "
                    + "GROUP BY source_system", s -> { }, r -> {
                        result.put(r.getString(1), r.getLong(2) + "|" + instant(r, 3));
                        return null;
                    });
            return result;
        }

        private Loaded load(String source) {
            Loaded l = loaded.get(source);
            if (l == null) {
                Source evidence = evidence(source);
                SourceState state = ProjectionRules.source(evidence, at, context().epochs().get(source));
                l = new Loaded(evidence, state, ProjectionRules.coverage(evidence, at));
                loaded.put(source, l);
            }
            return l;
        }

        /**
         * The evidence of one source. The recent runs are a bounded presentation; every conclusion rests on
         * evidence selected from the whole history by narrow queries (M1.4b review, R02), so neither the
         * bound nor an open run that shifts the recent runs changes any conclusion.
         */
        private Source evidence(String source) {
            Map<UUID, Run> runs = new HashMap<>();
            int max = properties.maxRunsPerSource();
            List<Run> recent = query("SELECT " + RUN_COLUMNS + " FROM observation_run r WHERE r.source_system = ? "
                    + "ORDER BY " + NEWEST_FIRST + " LIMIT ?", s -> {
                        set(s, 1, source);
                        set(s, 2, max + 1);
                    }, r -> run(r, 1, runs));
            boolean truncated = recent.size() > max;
            if (truncated) {
                recent = recent.subList(0, max);
            }
            Optional<Run> open = latestRun(source, "r.status = 'OPEN'", runs);
            Optional<Run> latestClosed = latestRun(source, "r.status <> 'OPEN'", runs);
            Optional<Run> latestPublished = latestRun(source, "r.status = 'PUBLISHED'", runs);
            Optional<Run> latestComplete = latestRun(source, "r.status = 'PUBLISHED' AND r.outcome = 'COMPLETE'", runs);
            Optional<Run> binding = latestRun(source, "r.status = 'PUBLISHED' AND r.source_identity IS NOT NULL", runs);
            // The latest accepted completion that reported the bound identity (or any, before a binding exists).
            // A FAILED run counts as identity evidence only (D5): its identity was checked by the store before it
            // was accepted, but it refreshes no object, relationship or coverage.
            Optional<Run> confirmation = latestRun(source, "r.status IN ('PUBLISHED', 'FAILED') AND r.source_identity IS NOT NULL"
                    + (binding.isPresent() ? " AND r.source_identity = ?" : ""), runs,
                    binding.map(b -> new Object[] {b.sourceIdentity()}).orElse(new Object[0]));

            // "Since" a run: received at or after it (a tie counts as later: the weaker conclusion), and not it.
            String sinceConfirmation = confirmation.isPresent() ? " AND r.received_at >= ? AND r.run_id <> ?" : "";
            Object[] confirmationArgs = confirmation.map(c -> new Object[] {utc(c.receivedAt()), c.runId()}).orElse(new Object[0]);
            Optional<Run> conflict = latestRun(source, "r.status = 'REJECTED' AND r.close_reason IN "
                    + "('SOURCE_IDENTITY_MISMATCH', 'SOURCE_IDENTITY_CHANGED')" + sinceConfirmation, runs, confirmationArgs);
            long closedSinceConfirmation = count(source, "r.status <> 'OPEN'" + sinceConfirmation, confirmationArgs);
            boolean rejections = count(source, "r.status = 'REJECTED'") > 0;
            long unsuccessful = count(source, "r.status NOT IN ('OPEN', 'PUBLISHED')"
                    + (latestPublished.isPresent() ? " AND r.received_at >= ? AND r.run_id <> ?" : ""),
                    latestPublished.map(p -> new Object[] {utc(p.receivedAt()), p.runId()}).orElse(new Object[0]));
            boolean ambiguous = !query("SELECT 1 FROM observation_run r WHERE r.source_system = ? AND r.status <> 'OPEN' "
                    + "GROUP BY r.received_at, r.closed_at HAVING count(*) > 1 LIMIT 1", s -> set(s, 1, source),
                    r -> r.getInt(1)).isEmpty();

            Map<EntryKey, Coverage> covering = entries(source, "r.status IN ('PUBLISHED', 'FAILED')", runs);
            Map<EntryKey, Coverage> positive = entries(source, "r.status = 'PUBLISHED' AND c.status IN ('COMPLETE', 'PARTIAL')",
                    runs);
            Map<EntryKey, Coverage> candidate = entries(source, "r.status = 'PUBLISHED' AND c.status = 'COMPLETE' "
                    + "AND r.outcome = 'COMPLETE' AND r.mode = 'FULL' AND c.consistency IS NOT NULL "
                    + "AND c.consistency <> 'FUZZY'", runs);
            Map<EntryKey, Run> requested = requestedWithoutCoverage(source, runs);
            Map<EntryKey, Set<UUID>> tied = tiedAtLatest(source, covering);
            Set<EntryKey> keys = new TreeSet<>(covering.keySet());
            Optional.ofNullable(policies.get(source)).map(this::configuration).ifPresent(c -> keys.addAll(c.granted()));
            Map<EntryKey, EntryHistory> entries = new TreeMap<>();
            for (EntryKey key : keys) {
                entries.put(key, new EntryHistory(key, Optional.ofNullable(covering.get(key)),
                        Optional.ofNullable(positive.get(key)), Optional.ofNullable(candidate.get(key)),
                        Optional.ofNullable(requested.get(key)), tied.getOrDefault(key, Set.of())));
            }

            Optional<SourceConfiguration> configuration = Optional.ofNullable(policies.get(source)).map(this::configuration);
            Run latest = recent.isEmpty() ? null : recent.getFirst();
            String type = latest == null ? "unknown" : latest.connectorType();
            SourceConfiguration defaults = new SourceConfiguration(source,
                    latest == null ? "unknown" : latest.connectorInstance(), type, Set.of(), Optional.empty(),
                    ConnectorTypeRules.of(type).sourceIdentityRequired(), properties.threshold(source, type),
                    ConnectorTypeRules.of(type).consistencyScope(), ConnectorTypeRules.of(type).limitations(),
                    openRunIdleLimit);
            return new Source(source, configuration, recent, truncated, open, latestClosed, latestPublished, latestComplete,
                    confirmation, binding, new IdentityEvidence(conflict, closedSinceConfirmation, rejections), unsuccessful,
                    ambiguous, entries, defaults);
        }

        private SourceConfiguration configuration(Policy p) {
            Set<EntryKey> granted = new TreeSet<>();
            for (Map.Entry<Partition, Set<ObservedType>> g : p.grants().entrySet()) {
                for (ObservedType t : g.getValue()) {
                    granted.add(entryKey(g.getKey(), t));
                }
            }
            ConnectorTypeRules.Rules rules = ConnectorTypeRules.of(p.connectorType());
            return new SourceConfiguration(p.source().value(), p.instance().value(), p.connectorType(), granted,
                    p.sourceIdentity(), rules.sourceIdentityRequired(), properties.threshold(p.source().value(),
                            p.connectorType()), rules.consistencyScope(), rules.limitations(), openRunIdleLimit);
        }

        /** A digest of the configuration that the projection of this source depends on. */
        private String configurationDigest(String source) {
            Policy p = policies.get(source);
            StringBuilder b = new StringBuilder("v1|").append(source).append('|');
            if (p == null) {
                b.append("unconfigured|").append(properties.freshness().defaultThreshold())
                        .append('|').append(new TreeMap<>(properties.freshness().connectorTypes()))
                        .append('|').append(properties.freshness().sources().get(source));
            } else {
                SourceConfiguration config = configuration(p);
                b.append(config.connectorInstance()).append('|').append(config.connectorType()).append('|');
                config.granted().stream().sorted().forEach(k -> b.append(k.partition()).append('/').append(k.kind())
                        .append('/').append(k.type()).append(','));
                b.append('|').append(config.pinnedIdentity().orElse("-")).append('|').append(config.freshnessThreshold());
            }
            b.append('|').append(openRunIdleLimit).append('|').append(properties.maxRunsPerSource());
            return digest(b.toString());
        }

        /** The latest run (in the order of attempts) matching a fixed condition; {@code args} bind its parameters. */
        private Optional<Run> latestRun(String source, String condition, Map<UUID, Run> runs, Object... args) {
            List<Run> found = query("SELECT " + RUN_COLUMNS + " FROM observation_run r WHERE r.source_system = ? AND "
                    + condition + " ORDER BY " + NEWEST_FIRST + " LIMIT 1", s -> bindAll(s, source, args),
                    r -> run(r, 1, runs));
            return found.stream().findFirst();
        }

        /** The number of runs of the source matching a fixed condition. */
        private long count(String source, String condition, Object... args) {
            return query("SELECT count(*) FROM observation_run r WHERE r.source_system = ? AND " + condition,
                    s -> bindAll(s, source, args), r -> r.getLong(1)).getFirst();
        }

        /**
         * Per entry, the latest rejected or abandoned run whose boundary requested it (such runs report no
         * coverage). From the whole history, by one query over those runs only (R02). The stored boundary is
         * decoded again as for every run, and an entry counts only if the decoded boundary requests it.
         */
        private Map<EntryKey, Run> requestedWithoutCoverage(String source, Map<UUID, Run> runs) {
            Map<EntryKey, Run> result = new HashMap<>();
            query("SELECT DISTINCT ON (p.value->>'partition', t.value->>'kind', t.value->>'type') p.value->>'partition', "
                    + "t.value->>'kind', t.value->>'type', " + RUN_COLUMNS + " FROM observation_run r "
                    + "CROSS JOIN LATERAL jsonb_array_elements(r.boundary->'partitions') p "
                    + "CROSS JOIN LATERAL jsonb_array_elements(p.value->'types') t "
                    + "WHERE r.source_system = ? AND r.status IN ('REJECTED', 'ABANDONED') AND r.boundary IS NOT NULL "
                    + "AND jsonb_typeof(r.boundary->'partitions') = 'array' AND jsonb_typeof(p.value->'types') = 'array' "
                    + "ORDER BY p.value->>'partition', t.value->>'kind', t.value->>'type', " + NEWEST_FIRST,
                    s -> set(s, 1, source), r -> {
                        String kind = r.getString(2);
                        if (r.getString(1) == null || r.getString(3) == null
                                || !("object".equals(kind) || "relationship".equals(kind))) {
                            return null;
                        }
                        EntryKey key = new EntryKey(r.getString(1), kind.equals("object") ? Kind.OBJECT : Kind.RELATIONSHIP,
                                r.getString(3));
                        Run run = run(r, 4, runs);
                        if (run.hasBoundary() && run.requested().contains(key)) {
                            result.put(key, run);
                        }
                        return null;
                    });
            return result;
        }

        private static void bindAll(PreparedStatement s, String source, Object... args) throws SQLException {
            set(s, 1, source);
            for (int i = 0; i < args.length; i++) {
                set(s, i + 2, args[i]);
            }
        }

        /**
         * Per entry, the published or failed runs that covered it with the same receipt and close time as its
         * latest covering run, when there are at least two: their order is ambiguous (M1.4b review, R02), and
         * none of them may be taken as the later one. One query over the source's coverage.
         */
        private Map<EntryKey, Set<UUID>> tiedAtLatest(String source, Map<EntryKey, Coverage> covering) {
            Map<EntryKey, Set<UUID>> result = new HashMap<>();
            query("SELECT c.partition, c.kind, c.observed_type, r.run_id, r.received_at, r.closed_at "
                    + "FROM observation_coverage c JOIN observation_run r ON r.run_id = c.run_id "
                    + "WHERE r.source_system = ? AND r.status IN ('PUBLISHED', 'FAILED') "
                    + "AND (c.partition, c.kind, c.observed_type, r.received_at, r.closed_at) IN ("
                    + "SELECT c2.partition, c2.kind, c2.observed_type, r2.received_at, r2.closed_at "
                    + "FROM observation_coverage c2 JOIN observation_run r2 ON r2.run_id = c2.run_id "
                    + "WHERE r2.source_system = ? AND r2.status IN ('PUBLISHED', 'FAILED') "
                    + "GROUP BY 1, 2, 3, 4, 5 HAVING count(*) > 1)",
                    s -> {
                        set(s, 1, source);
                        set(s, 2, source);
                    }, r -> {
                        EntryKey key = new EntryKey(r.getString(1), r.getString(2).equals("object") ? Kind.OBJECT
                                : Kind.RELATIONSHIP, r.getString(3));
                        Coverage latest = covering.get(key);
                        if (latest != null && latest.run().receivedAt().equals(instant(r, 5))
                                && latest.run().closedAt().equals(instant(r, 6))) {
                            result.computeIfAbsent(key, k -> new TreeSet<>()).add(r.getObject(4, UUID.class));
                        }
                        return null;
                    });
            result.values().removeIf(runIds -> runIds.size() < 2);
            return result;
        }

        /** Per entry, the coverage of the latest run that matches {@code condition}. */
        private Map<EntryKey, Coverage> entries(String source, String condition, Map<UUID, Run> runs) {
            Map<EntryKey, Coverage> result = new LinkedHashMap<>();
            query("SELECT DISTINCT ON (c.partition, c.kind, c.observed_type) c.partition, c.kind, c.observed_type, c.status, "
                    + "c.consistency, " + RUN_COLUMNS + " FROM observation_coverage c "
                    + "JOIN observation_run r ON r.run_id = c.run_id WHERE r.source_system = ? AND " + condition
                    + " ORDER BY c.partition, c.kind, c.observed_type, " + NEWEST_FIRST,
                    s -> set(s, 1, source), r -> {
                        EntryKey key = new EntryKey(r.getString(1), r.getString(2).equals("object") ? Kind.OBJECT
                                : Kind.RELATIONSHIP, r.getString(3));
                        result.put(key, new Coverage(run(r, 6, runs), r.getString(4), r.getString(5)));
                        return null;
                    });
            return result;
        }

        // --- JDBC helpers ----------------------------------------------------------------------------

        private <T> List<T> query(String sql, Binder binder, Mapper<T> mapper) {
            try (PreparedStatement s = c.prepareStatement(sql)) {
                binder.bind(s);
                try (ResultSet r = s.executeQuery()) {
                    List<T> out = new ArrayList<>();
                    while (r.next()) {
                        T value = mapper.map(r);
                        if (value != null) {
                            out.add(value);
                        }
                    }
                    return out;
                }
            } catch (SQLException e) {
                throw new UncheckedSql(e);
            }
        }

        private void array(PreparedStatement s, int index, String[] values) throws SQLException {
            Array a = c.createArrayOf("text", values);
            s.setArray(index, a);
        }
    }

    @FunctionalInterface
    private interface Binder {
        void bind(PreparedStatement s) throws SQLException;
    }

    @FunctionalInterface
    private interface Mapper<T> {
        T map(ResultSet r) throws SQLException;
    }

    private static void set(PreparedStatement s, int index, Object value) throws SQLException {
        s.setObject(index, value);
    }

    // --- Row mapping -----------------------------------------------------------------------------------

    private static Run run(ResultSet r, int i, Map<UUID, Run> cache) throws SQLException {
        UUID id = r.getObject(i, UUID.class);
        Run cached = cache.get(id);
        if (cached != null) {
            return cached;
        }
        String boundaryText = r.getString(i + 7);
        Set<EntryKey> requested = new TreeSet<>();
        boolean hasBoundary = false;
        if (boundaryText != null) {
            try {
                CoverageBoundary boundary = ObservationWireFormat.decodeBoundary(JSON.readValue(boundaryText, Object.class));
                for (CoverageBoundary.Entry e : boundary.entries()) {
                    requested.add(entryKey(e.partition(), e.type()));
                }
                hasBoundary = true;
            } catch (InvalidObservationException | JacksonException e) {
                hasBoundary = false; // an unreadable boundary requests nothing: no entry is credited to it
            }
        }
        Run run = new Run(id, r.getString(i + 1), r.getString(i + 2), r.getString(i + 3), r.getString(i + 4),
                r.getString(i + 5), r.getString(i + 6), hasBoundary, requested, r.getString(i + 8), r.getString(i + 9),
                r.getString(i + 10), r.getString(i + 11), r.getString(i + 12), instant(r, i + 13), instant(r, i + 14),
                instant(r, i + 15), instant(r, i + 16), instant(r, i + 17));
        cache.put(id, run);
        return run;
    }

    private static EntryKey entryKey(Partition partition, ObservedType type) {
        return new EntryKey(partition.value(), type instanceof ObjectType ? Kind.OBJECT : Kind.RELATIONSHIP, type.value());
    }

    private static ObjectRecord objectRecord(ResultSet r) throws SQLException {
        return new ObjectRecord(r.getLong(1), r.getString(2), r.getString(3), r.getString(4), r.getString(5),
                r.getObject(6, UUID.class), r.getObject(7, UUID.class), r.getObject(8, UUID.class), instant(r, 9),
                instant(r, 10), r.getInt(11), r.getObject(12, UUID.class), r.getObject(13, UUID.class), instant(r, 14),
                facts(r.getString(15)), r.getObject(16, UUID.class), strings(r.getArray(17)), r.getString(18),
                r.getString(19), itemRuns(r, 20));
    }

    /** The ITEM_RUNS columns from {@code i} (after connector instance and type). */
    private static ItemRuns itemRuns(ResultSet r, int i) throws SQLException {
        return new ItemRuns(instant(r, i), instant(r, i + 1), r.getString(i + 2), r.getString(i + 3), instant(r, i + 4),
                instant(r, i + 5));
    }

    private static OffsetDateTime utc(Instant t) {
        return t.atOffset(java.time.ZoneOffset.UTC);
    }

    /** A relationship row before its endpoints are attached. */
    private record RelationshipRow(long id, String type, String fromType, String fromNativeId, String toType, String toNativeId,
            String partition, String presence, UUID presenceRunId, UUID firstRunId, UUID lastRunId, Instant firstObservedAt,
            Instant lastObservedAt, UUID lastObservationId, Set<String> uncertainties, String instance, String connectorType,
            ItemRuns runs) {

        RelationshipRecord with(Optional<ObjectRecord> from, Optional<ObjectRecord> to) {
            return new RelationshipRecord(id, type, fromType, fromNativeId, toType, toNativeId, partition, presence,
                    presenceRunId, firstRunId, lastRunId, firstObservedAt, lastObservedAt, lastObservationId, uncertainties,
                    instance, connectorType, runs, from, to);
        }
    }

    private static RelationshipRow relationshipRow(ResultSet r) throws SQLException {
        return new RelationshipRow(r.getLong(1), r.getString(2), r.getString(3), r.getString(4), r.getString(5),
                r.getString(6), r.getString(7), r.getString(8), r.getObject(9, UUID.class), r.getObject(10, UUID.class),
                r.getObject(11, UUID.class), instant(r, 12), instant(r, 13), r.getObject(14, UUID.class),
                strings(r.getArray(15)), r.getString(16), r.getString(17), itemRuns(r, 18));
    }

    private static Instant instant(ResultSet r, int index) throws SQLException {
        OffsetDateTime t = r.getObject(index, OffsetDateTime.class);
        return t == null ? null : t.toInstant();
    }

    private static Set<String> strings(Array array) throws SQLException {
        if (array == null) {
            return Set.of();
        }
        Object[] values = (Object[]) array.getArray();
        Set<String> out = new TreeSet<>();
        for (Object v : values) {
            out.add(String.valueOf(v));
        }
        return out;
    }

    private static Map<String, String> facts(String text) {
        if (text == null) {
            return Map.of();
        }
        try {
            Map<?, ?> map = JSON.readValue(text, Map.class);
            Map<String, String> out = new TreeMap<>();
            map.forEach((k, v) -> out.put(String.valueOf(k), v == null ? null : String.valueOf(v)));
            out.values().removeIf(java.util.Objects::isNull);
            return out;
        } catch (JacksonException e) {
            return Map.of();
        }
    }

    static String digest(String text) {
        try {
            MessageDigest sha = MessageDigest.getInstance("SHA-256");
            return HexFormat.of().formatHex(sha.digest(text.getBytes(StandardCharsets.UTF_8)), 0, 16);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }
}
