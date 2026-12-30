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
import io.identivyr.observation.projection.Projection.EndpointState;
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
import java.util.Collection;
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
import java.util.function.Function;
import java.util.stream.Stream;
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
            + "r.started_at, r.finished_at, r.connector_version";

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
            + "lc.status, lc.consistency, pr.received_at, pr.closed_at, lr.connector_version ";

    /*
     * The shape of these queries does not depend on the planner's statistics (ADR-042, amendment of 2026-12-23). A source that
     * was published a moment ago is not in them yet: PostgreSQL then expects one row of it, and a plain join may read the whole
     * source once for every row of the page. So the page is chosen first, and each of its rows looks up its own observation and
     * coverage: at most one, by a unique constraint, which is what LIMIT 1 states without changing the result.
     */
    private static final String OBJECT_COLUMNS = "SELECT o.object_id, o.object_type, o.native_id, o.partition, o.presence, "
            + "o.presence_run_id, o.first_run_id, o.last_run_id, o.first_observed_at, o.last_observed_at, o.current_version, "
            + "v.run_id, v.observation_id, v.recorded_at, v.facts::text, lo.observation_id, lo.uncertainties, " + ITEM_RUNS;

    /** After the objects {@code o} of a page. */
    private static final String OBJECT_JOINS = "JOIN source_object_version v ON v.object_id = o.object_id AND v.version = o.current_version "
            + "LEFT JOIN LATERAL (SELECT x.observation_id, x.uncertainties FROM object_observation x WHERE x.run_id = o.last_run_id "
            + "AND x.source_system = o.source_system AND x.object_type = o.object_type AND x.native_id = o.native_id LIMIT 1) lo ON true "
            + "LEFT JOIN observation_run lr ON lr.run_id = o.last_run_id "
            + "LEFT JOIN LATERAL (SELECT x.status, x.consistency FROM observation_coverage x WHERE x.run_id = o.last_run_id "
            + "AND x.kind = 'object' AND x.observed_type = o.object_type AND x.partition = o.partition LIMIT 1) lc ON true "
            + "LEFT JOIN observation_run pr ON pr.run_id = o.presence_run_id ";

    private static final String RELATIONSHIP_COLUMNS = "SELECT s.relationship_id, s.relationship_type, s.from_type, "
            + "s.from_native_id, s.to_type, s.to_native_id, s.partition, s.presence, s.presence_run_id, s.first_run_id, "
            + "s.last_run_id, s.first_observed_at, s.last_observed_at, lo.observation_id, lo.uncertainties, " + ITEM_RUNS;

    /** After the relationships {@code s} of a page. */
    private static final String RELATIONSHIP_JOINS = "LEFT JOIN LATERAL (SELECT x.observation_id, x.uncertainties "
            + "FROM relationship_observation x WHERE x.run_id = s.last_run_id AND x.source_system = s.source_system "
            + "AND x.relationship_type = s.relationship_type AND x.from_type = s.from_type AND x.from_native_id = s.from_native_id "
            + "AND x.to_type = s.to_type AND x.to_native_id = s.to_native_id LIMIT 1) lo ON true "
            + "LEFT JOIN observation_run lr ON lr.run_id = s.last_run_id "
            + "LEFT JOIN LATERAL (SELECT x.status, x.consistency FROM observation_coverage x WHERE x.run_id = s.last_run_id "
            + "AND x.kind = 'relationship' AND x.observed_type = s.relationship_type AND x.partition = s.partition LIMIT 1) lc ON true "
            + "LEFT JOIN observation_run pr ON pr.run_id = s.presence_run_id ";

    /**
     * The relationships that name an object, by which end it is: the source, then the object. An object can be
     * looked up as {@code to} only by reading the relationships of the source: measured, and cheaper than one more index
     * that every publication would write.
     */
    private static final Map<NeighbourSession.Direction, String> NAMED = Map.of(
            NeighbourSession.Direction.OUT, "source_system = ? AND from_type = ? AND from_native_id = ? ",
            NeighbourSession.Direction.IN, "source_system = ? AND to_type = ? AND to_native_id = ? ");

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
        return inSession(at, reader::read);
    }

    /** As {@link #read(Instant, Reader)}, with a session that can also start from one object (UIR-005). */
    public <T> T readNeighbours(Instant at, Function<NeighbourSession, T> reader) {
        return inSession(at, reader::apply);
    }

    private <T> T inSession(Instant at, Function<Session, T> reader) {
        try (Connection c = dataSource.getConnection()) {
            boolean autoCommit = c.getAutoCommit();
            c.setAutoCommit(false);
            try {
                try (Statement s = c.createStatement()) {
                    s.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY");
                }
                Session session = new Session(c, at);
                try {
                    return reader.apply(session);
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
    private record Loaded(SourceState state, Map<EntryKey, CoverageEntryState> coverage, ProjectionRules.Evaluation rules) {
    }

    /**
     * One copy of each value that comes back in row after row: a type, a partition, a run, a time. The rows of a large source
     * hold few different ones, and each would be a copy of its own. Equal values only, so nothing that is read changes.
     */
    private static final class Shared {

        /** What does not repeat, such as a name, is not worth keeping: from here on only known values are shared. */
        private static final int MOST = 20_000;

        private final Map<Object, Object> values = new HashMap<>();

        @SuppressWarnings("unchecked")
        <T> T one(T value) {
            Object known = value == null ? null : values.size() < MOST ? values.putIfAbsent(value, value) : values.get(value);
            return known == null ? value : (T) known;
        }
    }

    private final class Session implements NeighbourSession {

        private final Connection c;
        private final Instant at;
        private final Map<String, Policy> policies = new TreeMap<>();
        private final Map<String, Loaded> loaded = new HashMap<>();
        private EvaluationContext context;
        /**
         * The objects of {@code endsOf} that this session has read, as ends of a relationship. The relationships that follow name
         * the same objects, many times each, and in one snapshot an object is always the same. Of one source at a time, and gone
         * with the session.
         */
        private final Map<ObjectKey, EndpointState> ends = new HashMap<>();
        private String endsOf;
        /** Of the runs, the types and the partitions. The facts have their own, so that many names leave room for these. */
        private final Shared shared = new Shared();
        private final Shared sharedFacts = new Shared();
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
            List<ObjectRecord> records = query(OBJECT_COLUMNS + "FROM (SELECT * FROM source_object WHERE source_system = ? "
                    + (after.isPresent() ? "AND (object_type, native_id) > (?, ?) " : "")
                    + "ORDER BY object_type, native_id LIMIT ?) o " + OBJECT_JOINS + "ORDER BY o.object_type, o.native_id", s -> {
                        int i = 1;
                        set(s, i++, source);
                        if (after.isPresent()) {
                            set(s, i++, after.get().type());
                            set(s, i++, after.get().nativeId());
                        }
                        set(s, i, n);
                    }, this::objectRecord);
            List<ObjectState> states = records.stream().map(l.rules()::object).toList();
            remember(source, states);
            return states;
        }

        @Override
        public List<RelationshipState> relationships(String source, Optional<RelationshipKey> after, int limit) {
            open();
            if (!known(source)) {
                return List.of();
            }
            Loaded l = load(source);
            int n = Math.min(Math.max(limit, 0), properties.maxPageSize());
            List<RelationshipRecord> rows = query(RELATIONSHIP_COLUMNS + "FROM (SELECT * FROM source_relationship WHERE source_system = ? "
                    + (after.isPresent()
                            ? "AND (relationship_type, from_type, from_native_id, to_type, to_native_id) "
                                    + "> (?, ?, ?, ?, ?) "
                            : "")
                    + "ORDER BY relationship_type, from_type, from_native_id, to_type, to_native_id LIMIT ?) s " + RELATIONSHIP_JOINS
                    + "ORDER BY s.relationship_type, s.from_type, s.from_native_id, s.to_type, s.to_native_id",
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
                    }, this::relationshipRecord);
            return states(source, l, rows);
        }

        /** The relationships of these rows, each with its ends as they are in the source. */
        private List<RelationshipState> states(String source, Loaded l, List<RelationshipRecord> rows) {
            readEnds(source, l, rows);
            return rows.stream().map(r -> l.rules().relationship(r, Optional.ofNullable(ends.get(new ObjectKey(r.fromType(), r.fromNativeId()))),
                    Optional.ofNullable(ends.get(new ObjectKey(r.toType(), r.toNativeId()))))).toList();
        }

        // --- From one object (UIR-005) -------------------------------------------------------------

        @Override
        public Optional<ObjectState> object(String source, ObjectKey key) {
            open();
            if (!known(source)) {
                return Optional.empty();
            }
            Loaded l = load(source);
            return query(OBJECT_COLUMNS + "FROM (SELECT * FROM source_object WHERE source_system = ? AND object_type = ? "
                    + "AND native_id = ?) o " + OBJECT_JOINS, s -> {
                        set(s, 1, source);
                        set(s, 2, key.type());
                        set(s, 3, key.nativeId());
                    }, this::objectRecord).stream().findFirst().map(l.rules()::object);
        }

        @Override
        public List<Count> neighbourCounts(String source, ObjectKey object) {
            open();
            List<Count> result = new ArrayList<>();
            for (Direction d : Direction.values()) {
                result.addAll(query("SELECT relationship_type, count(*), count(*) FILTER (WHERE presence <> 'OBSERVED') "
                        + "FROM source_relationship WHERE " + NAMED.get(d) + "GROUP BY relationship_type ORDER BY relationship_type",
                        s -> named(s, source, object), r -> new Count(d, r.getString(1), r.getLong(2), r.getLong(3))));
            }
            return result;
        }

        @Override
        public List<Neighbour> neighbours(String source, ObjectKey object, Filter filter, Optional<NeighbourKey> after, int limit) {
            open();
            if (!known(source)) {
                return List.of();
            }
            Loaded l = load(source);
            int n = Math.min(Math.max(limit, 0), properties.maxPageSize());
            List<Neighbour> result = new ArrayList<>();
            for (Direction d : Direction.values()) {
                boolean passed = after.isPresent() && after.get().direction().compareTo(d) > 0;
                if (passed || !filter.direction().map(d::equals).orElse(true) || result.size() == n) {
                    continue;
                }
                Optional<NeighbourKey> from = after.filter(k -> k.direction() == d);
                states(source, l, neighbourRows(source, object, d, filter.relationshipType(), from, n - result.size()))
                        .forEach(r -> result.add(new Neighbour(d, r)));
            }
            return result;
        }

        private List<RelationshipRecord> neighbourRows(String source, ObjectKey object, Direction d, Optional<String> type,
                Optional<NeighbourKey> after, int limit) {
            String other = d == Direction.IN ? "from" : "to";
            String order = "relationship_type, " + other + "_type, " + other + "_native_id";
            return query(RELATIONSHIP_COLUMNS + "FROM (SELECT * FROM source_relationship WHERE " + NAMED.get(d)
                    + (type.isPresent() ? "AND relationship_type = ? " : "")
                    + (after.isPresent() ? "AND (" + order + ") > (?, ?, ?) " : "")
                    + "ORDER BY " + order + " LIMIT ?) s " + RELATIONSHIP_JOINS
                    + "ORDER BY s.relationship_type, s." + other + "_type, s." + other + "_native_id", s -> {
                        int i = named(s, source, object);
                        if (type.isPresent()) {
                            set(s, i++, type.get());
                        }
                        if (after.isPresent()) {
                            set(s, i++, after.get().relationshipType());
                            set(s, i++, after.get().otherType());
                            set(s, i++, after.get().otherNativeId());
                        }
                        set(s, i, limit);
                    }, this::relationshipRecord);
        }

        /** Binds the parameters of {@link #NAMED}; the index of the next one. */
        private static int named(PreparedStatement s, String source, ObjectKey object) throws SQLException {
            set(s, 1, source);
            set(s, 2, object.type());
            set(s, 3, object.nativeId());
            return 4;
        }

        private void remember(String source, List<ObjectState> read) {
            if (!source.equals(endsOf)) {
                ends.clear();
                endsOf = source;
            }
            read.forEach(o -> ends.put(new ObjectKey(o.type(), o.nativeId()), ProjectionRules.Evaluation.end(o)));
        }

        /** The published objects a page of relationships names: those not read yet, in one query. */
        private void readEnds(String source, Loaded l, List<RelationshipRecord> rows) {
            remember(source, List.of());
            Set<ObjectKey> keys = new TreeSet<>(java.util.Comparator.comparing(ObjectKey::type)
                    .thenComparing(ObjectKey::nativeId));
            for (RelationshipRecord r : rows) {
                Stream.of(new ObjectKey(r.fromType(), r.fromNativeId()), new ObjectKey(r.toType(), r.toNativeId()))
                        .filter(k -> !ends.containsKey(k)).forEach(keys::add);
            }
            if (keys.isEmpty()) {
                return;
            }
            String[] types = keys.stream().map(ObjectKey::type).toArray(String[]::new);
            String[] ids = keys.stream().map(ObjectKey::nativeId).toArray(String[]::new);
            remember(source, query(OBJECT_COLUMNS + "FROM unnest(?::text[], ?::text[]) k(object_type, native_id) "
                    + "CROSS JOIN LATERAL (SELECT * FROM source_object WHERE source_system = ? AND object_type = k.object_type "
                    + "AND native_id = k.native_id LIMIT 1) o " + OBJECT_JOINS, s -> {
                        array(s, 1, types);
                        array(s, 2, ids);
                        set(s, 3, source);
                    }, this::objectRecord).stream().map(l.rules()::object).toList());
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
            query("SELECT source_system, count(*), max(closed_at) FROM observation_run WHERE status NOT IN ('OPEN', 'COMPLETING') "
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
                Map<EntryKey, CoverageEntryState> coverage = ProjectionRules.coverage(evidence, at);
                l = new Loaded(state, coverage, new ProjectionRules.Evaluation(evidence, state, coverage, at));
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
            List<Run> recent = newest(source, "true", max + 1, runs);
            boolean truncated = recent.size() > max;
            if (truncated) {
                recent = recent.subList(0, max);
            }
            Optional<Run> open = latestRun(source, "r.status IN ('OPEN', 'COMPLETING')", runs);
            Optional<Run> latestClosed = latestRun(source, "r.status NOT IN ('OPEN', 'COMPLETING')", runs);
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
            long closedSinceConfirmation = count(source, "r.status NOT IN ('OPEN', 'COMPLETING')" + sinceConfirmation, confirmationArgs);
            // Only a refusal of the identity is evidence about it; a run is refused for other reasons too (V8).
            boolean identityRejections = count(source, "r.status = 'REJECTED' AND r.close_reason IN "
                    + "('SOURCE_IDENTITY_MISMATCH', 'SOURCE_IDENTITY_CHANGED', 'SOURCE_IDENTITY_ABSENT')") > 0;
            long unsuccessful = count(source, "r.status NOT IN ('OPEN', 'COMPLETING', 'PUBLISHED')"
                    + (latestPublished.isPresent() ? " AND r.received_at >= ? AND r.run_id <> ?" : ""),
                    latestPublished.map(p -> new Object[] {utc(p.receivedAt()), p.runId()}).orElse(new Object[0]));
            boolean ambiguous = !query("SELECT 1 FROM observation_run r WHERE r.source_system = ? AND r.status NOT IN ('OPEN', 'COMPLETING') "
                    + "GROUP BY r.received_at, r.closed_at HAVING count(*) > 1 LIMIT 1", s -> set(s, 1, source),
                    r -> r.getInt(1)).isEmpty();

            List<Map<EntryKey, Coverage>> latestCoverage = latestCoverage(source, runs);
            Map<EntryKey, Coverage> covering = latestCoverage.get(0);
            Map<EntryKey, Coverage> positive = latestCoverage.get(1);
            Map<EntryKey, Coverage> candidate = latestCoverage.get(2);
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
                    confirmation, binding, new IdentityEvidence(conflict, closedSinceConfirmation, identityRejections), unsuccessful,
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
            return newest(source, condition, 1, runs, args).stream().findFirst();
        }

        /**
         * The newest runs matching a fixed condition. A source keeps every run it ever had, and the boundary of a run is long: so
         * the runs are chosen first, by what the order needs, and only those are read.
         */
        private List<Run> newest(String source, String condition, int limit, Map<UUID, Run> runs, Object... args) {
            List<UUID> ids = query("SELECT r.run_id FROM observation_run r WHERE r.source_system = ? AND " + condition
                    + " ORDER BY " + NEWEST_FIRST + " LIMIT " + limit, s -> bindAll(s, source, args), r -> r.getObject(1, UUID.class));
            read(ids, runs);
            return ids.stream().map(runs::get).toList();
        }

        /** Reads the runs that {@code runs} does not have yet, each once. */
        private void read(Collection<UUID> wanted, Map<UUID, Run> runs) {
            UUID[] missing = wanted.stream().filter(id -> !runs.containsKey(id)).distinct().toArray(UUID[]::new);
            if (missing.length > 0) {
                query("SELECT " + RUN_COLUMNS + " FROM observation_run r WHERE r.run_id = ANY (?)",
                        s -> s.setArray(1, c.createArrayOf("uuid", missing)), r -> run(r, 1, runs));
            }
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
            record Latest(String partition, String kind, String type, UUID run) {
            }
            List<Latest> latest = query("WITH runs AS MATERIALIZED (SELECT r.run_id, r.boundary, "
                    + "row_number() OVER (ORDER BY " + NEWEST_FIRST + ") AS n FROM observation_run r "
                    + "WHERE r.source_system = ? AND r.status IN ('REJECTED', 'ABANDONED') AND r.boundary IS NOT NULL "
                    + "AND jsonb_typeof(r.boundary->'partitions') = 'array') "
                    + "SELECT l.partition, l.kind, l.type, r.run_id FROM (SELECT p.value->>'partition' AS partition, "
                    + "t.value->>'kind' AS kind, t.value->>'type' AS type, min(r.n) AS n FROM runs r "
                    + "CROSS JOIN LATERAL jsonb_array_elements(r.boundary->'partitions') p "
                    + "CROSS JOIN LATERAL jsonb_array_elements(p.value->'types') t "
                    + "WHERE jsonb_typeof(p.value->'types') = 'array' GROUP BY 1, 2, 3) l JOIN runs r ON r.n = l.n",
                    s -> set(s, 1, source), r -> new Latest(r.getString(1), r.getString(2), r.getString(3), r.getObject(4, UUID.class)));
            read(latest.stream().map(Latest::run).toList(), runs);
            Map<EntryKey, Run> result = new HashMap<>();
            for (Latest l : latest) {
                if (l.partition() == null || l.type() == null || !("object".equals(l.kind()) || "relationship".equals(l.kind()))) {
                    continue;
                }
                EntryKey key = new EntryKey(l.partition(), l.kind().equals("object") ? Kind.OBJECT : Kind.RELATIONSHIP, l.type());
                Run run = runs.get(l.run());
                if (run.hasBoundary() && run.requested().contains(key)) {
                    result.put(key, run);
                }
            }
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
            // Two runs of one instant are rare: they are looked for first, and only their coverage is read.
            query("WITH tied AS MATERIALIZED (SELECT * FROM (SELECT r.run_id, r.received_at, r.closed_at, "
                    + "count(*) OVER (PARTITION BY r.received_at, r.closed_at) AS runs FROM observation_run r "
                    + "WHERE r.source_system = ? AND r.status IN ('PUBLISHED', 'FAILED') AND r.closed_at IS NOT NULL) t WHERE t.runs > 1) "
                    + "SELECT * FROM (SELECT c.partition, c.kind, c.observed_type, t.run_id, t.received_at, t.closed_at, "
                    + "count(*) OVER (PARTITION BY c.partition, c.kind, c.observed_type, t.received_at, t.closed_at) AS runs "
                    + "FROM tied t JOIN observation_coverage c ON c.run_id = t.run_id WHERE c.partition IS NOT NULL) e WHERE e.runs > 1",
                    s -> set(s, 1, source), r -> {
                        EntryKey key = entryKey(r, 1);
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

        /**
         * Per entry, its coverage by the latest run that covered it, by the latest that observed something of it, and by the latest
         * that can say what is absent. The query looks at the coverage of every run of the source once, without sorting it. The
         * runs that are the latest of some entry are read afterwards.
         */
        private List<Map<EntryKey, Coverage>> latestCoverage(String source, Map<UUID, Run> runs) {
            record Latest(int which, EntryKey key, UUID run, String status, String consistency) {
            }
            List<Latest> latest = query("WITH runs AS MATERIALIZED (SELECT r.run_id, r.status, r.outcome, r.mode, "
                    + "row_number() OVER (ORDER BY " + NEWEST_FIRST + ") AS n FROM observation_run r "
                    + "WHERE r.source_system = ? AND r.status IN ('PUBLISHED', 'FAILED')), "
                    + "latest AS MATERIALIZED (SELECT c.partition, c.kind, c.observed_type, min(r.n) AS covering, "
                    + "min(r.n) FILTER (WHERE r.status = 'PUBLISHED' AND c.status IN ('COMPLETE', 'PARTIAL')) AS positive, "
                    + "min(r.n) FILTER (WHERE r.status = 'PUBLISHED' AND c.status = 'COMPLETE' AND r.outcome = 'COMPLETE' "
                    + "AND r.mode = 'FULL' AND c.consistency <> 'FUZZY') AS candidate "
                    + "FROM runs r JOIN observation_coverage c ON c.run_id = r.run_id GROUP BY c.partition, c.kind, c.observed_type) "
                    + "SELECT w.which, l.partition, l.kind, l.observed_type, r.run_id, x.status, x.consistency FROM latest l "
                    + "CROSS JOIN LATERAL (VALUES (0, l.covering), (1, l.positive), (2, l.candidate)) w(which, n) "
                    // Coverage of before V3 has no partition. Each half finds one row at most, by the unique key.
                    + "JOIN runs r ON r.n = w.n CROSS JOIN LATERAL (SELECT c.status, c.consistency FROM observation_coverage c "
                    + "WHERE c.run_id = r.run_id AND c.partition = l.partition AND c.observed_type = l.observed_type "
                    + "UNION ALL SELECT c.status, c.consistency FROM observation_coverage c "
                    + "WHERE l.partition IS NULL AND c.run_id = r.run_id AND c.partition IS NULL AND c.observed_type = l.observed_type) x",
                    s -> set(s, 1, source), r -> new Latest(r.getInt(1), entryKey(r, 2), r.getObject(5, UUID.class), r.getString(6), r.getString(7)));
            read(latest.stream().map(Latest::run).toList(), runs);
            List<Map<EntryKey, Coverage>> result = List.of(new HashMap<>(), new HashMap<>(), new HashMap<>());
            latest.forEach(l -> result.get(l.which()).put(l.key(), new Coverage(runs.get(l.run()), l.status(), l.consistency())));
            return result;
        }

        // --- The rows of objects and relationships -----------------------------------------------------

        private ObjectRecord objectRecord(ResultSet r) throws SQLException {
            return new ObjectRecord(r.getLong(1), text(r, 2), r.getString(3), text(r, 4), text(r, 5), uuid(r, 6), uuid(r, 7), uuid(r, 8),
                    claim(r, 9), claim(r, 10), r.getInt(11), uuid(r, 12), r.getObject(13, UUID.class), time(r, 14), facts(r.getString(15)),
                    r.getObject(16, UUID.class), strings(r.getArray(17)), text(r, 18), text(r, 19), itemRuns(r, 20));
        }

        private RelationshipRecord relationshipRecord(ResultSet r) throws SQLException {
            return new RelationshipRecord(r.getLong(1), text(r, 2), text(r, 3), r.getString(4), text(r, 5), r.getString(6), text(r, 7), text(r, 8),
                    uuid(r, 9), uuid(r, 10), uuid(r, 11), claim(r, 12), claim(r, 13), r.getObject(14, UUID.class), strings(r.getArray(15)),
                    text(r, 16), text(r, 17), itemRuns(r, 18));
        }

        /** The ITEM_RUNS columns from {@code i} (after connector instance and type). */
        private ItemRuns itemRuns(ResultSet r, int i) throws SQLException {
            return shared.one(new ItemRuns(time(r, i), time(r, i + 1), text(r, i + 2), text(r, i + 3), time(r, i + 4), time(r, i + 5), text(r, i + 6)));
        }

        private String text(ResultSet r, int index) throws SQLException {
            return shared.one(r.getString(index));
        }

        /** The id of a run, which many rows have in common. That of an observation is its own. */
        private UUID uuid(ResultSet r, int index) throws SQLException {
            return shared.one(r.getObject(index, UUID.class));
        }

        private Instant time(ResultSet r, int index) throws SQLException {
            return shared.one(instant(r, index));
        }

        /** When a connector says it observed the item: often the same for many, but it need not be. */
        private Instant claim(ResultSet r, int index) throws SQLException {
            return sharedFacts.one(instant(r, index));
        }

        private Set<String> strings(Array array) throws SQLException {
            if (array == null) {
                return Set.of();
            }
            Set<String> out = new TreeSet<>();
            for (Object v : (Object[]) array.getArray()) {
                out.add(String.valueOf(v));
            }
            return shared.one(Set.copyOf(out));
        }

        private Map<String, String> facts(String text) {
            if (text == null) {
                return Map.of();
            }
            try {
                Map<String, String> out = new TreeMap<>();
                JSON.readValue(text, Map.class).forEach((k, v) -> {
                    if (v != null) {
                        out.put(sharedFacts.one(String.valueOf(k)), sharedFacts.one(String.valueOf(v)));
                    }
                });
                return out;
            } catch (JacksonException e) {
                return Map.of();
            }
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
                instant(r, i + 15), instant(r, i + 16), instant(r, i + 17), r.getString(i + 18));
        cache.put(id, run);
        return run;
    }

    private static EntryKey entryKey(Partition partition, ObservedType type) {
        return new EntryKey(partition.value(), type instanceof ObjectType ? Kind.OBJECT : Kind.RELATIONSHIP, type.value());
    }

    /** The key whose partition, kind and type are the columns from {@code i}. */
    private static EntryKey entryKey(ResultSet r, int i) throws SQLException {
        return new EntryKey(r.getString(i), r.getString(i + 1).equals("object") ? Kind.OBJECT : Kind.RELATIONSHIP, r.getString(i + 2));
    }

    private static OffsetDateTime utc(Instant t) {
        return t.atOffset(java.time.ZoneOffset.UTC);
    }

    private static Instant instant(ResultSet r, int index) throws SQLException {
        OffsetDateTime t = r.getObject(index, OffsetDateTime.class);
        return t == null ? null : t.toInstant();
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
