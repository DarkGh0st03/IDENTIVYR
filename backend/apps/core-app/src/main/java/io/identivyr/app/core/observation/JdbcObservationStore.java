package io.identivyr.app.core.observation;

import io.identivyr.observation.CanonicalJson;
import io.identivyr.observation.ConnectorInstanceId;
import io.identivyr.observation.CoverageBoundary;
import io.identivyr.observation.Coverage;
import io.identivyr.observation.Cursor;
import io.identivyr.observation.DiscoveryMode;
import io.identivyr.observation.NegativeObservationPolicy;
import io.identivyr.observation.NegativeObservationPolicy.Eligibility;
import io.identivyr.observation.ObjectObservation;
import io.identivyr.observation.ObjectType;
import io.identivyr.observation.ObservationBatch;
import io.identivyr.observation.ObservationWireFormat;
import io.identivyr.observation.ObservedType;
import io.identivyr.observation.Problem;
import io.identivyr.observation.RelationshipObservation;
import io.identivyr.observation.RunCompletion;
import io.identivyr.observation.RunId;
import io.identivyr.observation.RunOutcome;
import io.identivyr.observation.RunStart;
import io.identivyr.observation.SourceLocator;
import io.identivyr.observation.SourceSystemKey;
import io.identivyr.observation.Uncertainty;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.util.Arrays;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.TreeSet;
import java.util.UUID;
import javax.sql.DataSource;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import tools.jackson.core.JacksonException;
import tools.jackson.databind.json.JsonMapper;

/**
 * Persistence of the observation log and of published knowledge (ADR-037, migrations V2 and V3), in
 * the platform database, as the runtime role.
 *
 * <p>Every operation is one transaction. Run operations lock the run's row ({@code FOR UPDATE}), so
 * concurrent deliveries of the same run are serialized; starting a run takes a per-source advisory
 * lock, so at most one run per source system is open (also enforced by a unique index). A failure at
 * any point rolls the whole operation back: a batch is stored completely or not at all, and a run is
 * published completely or not at all.
 *
 * <p>Every later delivery of a run first locks the run, then has the caller re-authorize it against
 * the stored run ({@link ConnectorAuthorization}), and only then looks for a duplicate: a repeated
 * delivery never bypasses current authorization.
 *
 * <p>Run lifecycle (V6, ADR-040 §7, ADR-041): {@code OPEN} becomes {@code PUBLISHED} or {@code FAILED}
 * when a completion is accepted, {@code REJECTED} when an otherwise valid completion reports a source
 * identity the core does not accept, and {@code ABANDONED} when it is stale ({@code STALE}, at the next
 * start) or an administrator abandons it ({@code EXPLICIT}, recorded in the evidence ledger in the same
 * transaction). A closed run never changes. Refusals for any other reason (authorization, structure,
 * delivery) change nothing.
 *
 * <p>Queries are keyed by run and bounded by the run's size limits; there are no unbounded scans.
 */
public final class JdbcObservationStore {

    /** Result of an idempotent delivery step. */
    public enum Stored { CREATED, DUPLICATE }

    /**
     * What a completion did. A repeated completion changes nothing, so it has no publication. A
     * {@code REJECTED} run carries the refusal code its completion is answered with ({@code 403}), after
     * the transaction that recorded it has committed.
     */
    public record Closed(String status, boolean duplicate, Optional<Publication> publication, Optional<String> rejection) {

        Closed(String status, boolean duplicate, Optional<Publication> publication) {
            this(status, duplicate, publication, Optional.empty());
        }
    }

    /** Why a run was closed {@code REJECTED} (V6). Each maps to the refusal code its completion receives. */
    public enum RejectionReason {
        /** The reported identity is not the one the policy pins. */
        SOURCE_IDENTITY_MISMATCH,
        /** The reported identity is not the one the source system is bound to by its published runs. */
        SOURCE_IDENTITY_CHANGED,
        /** No identity was reported where one is required (typically a run that failed before identifying its target). */
        SOURCE_IDENTITY_ABSENT
    }

    /**
     * Which expectation refused a {@code REJECTED} run (V6, {@code rejection_basis}), and so the code its
     * completion was answered with. Recorded with the rejection, so that a repeated completion is answered
     * from the record and never from the policy in force at the time of the retry (M1.4a review, R01).
     */
    public enum RejectionBasis {
        /** The policy pinned an identity: answered {@code source-identity-mismatch}. */
        POLICY_PIN("source-identity-mismatch"),
        /** The source was bound by its published runs: answered {@code source-identity-changed}. */
        SOURCE_BINDING("source-identity-changed");

        private final String code;

        RejectionBasis(String code) {
            this.code = code;
        }

        /** The refusal code of this basis (the codes in use before V6). */
        public String code() {
            return code;
        }
    }

    /** Re-authorizes a completion against the stored run, then returns the identity the policy pins, if any. */
    @FunctionalInterface
    public interface CompletionAuthorizer {
        Optional<String> authorize(ConnectorAuthorization.RunFacts run);
    }

    /** An open run as an administrator abandons it: what the evidence record names. */
    public record AbandonedRun(UUID run, String source, String connectorInstance, String connectorType,
            String deliveredBy, Instant startedAt, Instant lastActivityAt) {
    }

    /** Records an explicit abandonment in the evidence ledger, inside the abandonment's transaction. */
    @FunctionalInterface
    public interface AbandonmentRecorder {
        /** Appends the record and returns its event id; any failure rolls the abandonment back. */
        UUID record(Connection connection, AbandonedRun run, Instant closedAt) throws SQLException;
    }

    /**
     * An administrative abandonment the store refuses: {@code 404 unknown-run}, {@code 409 run-closed}, or
     * {@code 503 authorization-decision-expired} (the decision it relied on ended before it could commit).
     */
    public static final class AbandonmentRefused extends RuntimeException {
        private static final long serialVersionUID = 1L;

        private final int status;
        private final String code;
        private final transient Optional<String> currentStatus;

        AbandonmentRefused(int status, String code, Optional<String> currentStatus) {
            super(status + " " + code, null, false, false);
            this.status = status;
            this.code = code;
            this.currentStatus = currentStatus;
        }

        public int status() {
            return status;
        }

        public String code() {
            return code;
        }

        /** The run's state, if it exists. */
        public Optional<String> currentStatus() {
            return currentStatus;
        }
    }

    /**
     * What a publication changed, counts only, and whether the run was eligible to record negative
     * observations ({@link NegativeObservationPolicy}).
     */
    public record Publication(long newObjects, long changedObjects, long unchangedObjects, long newRelationships,
            long objectsNotObserved, long relationshipsNotObserved, Eligibility negativeObservations, int eligibleEntries) {

        static Publication none(Eligibility negativeObservations) {
            return new Publication(0, 0, 0, 0, 0, 0, negativeObservations, 0);
        }
    }

    /** Re-authorizes a later delivery against the stored run; throws an {@link IngestRejection} to refuse. */
    @FunctionalInterface
    public interface Authorizer {
        void check(ConnectorAuthorization.RunFacts run);
    }

    private static final Logger LOG = LoggerFactory.getLogger(JdbcObservationStore.class);
    private static final JsonMapper JSON = JsonMapper.builder().build();

    private final DataSource dataSource;

    public JdbcObservationStore(DataSource dataSource) {
        this.dataSource = dataSource;
    }

    // --- Start ----------------------------------------------------------------------------------

    /**
     * Opens a run. {@code pinned} is the source identity the core's policy pins for the instance, if
     * any: a source system already bound to another identity by its published runs refuses it (R02).
     */
    public Stored start(RunStart start, String peer, byte[] digest, Instant now, Duration abandonAfter,
            Optional<String> pinned) {
        return inTransaction(c -> {
            try (PreparedStatement lock = c.prepareStatement(
                    "SELECT pg_advisory_xact_lock(hashtextextended('identivyr.observation-source:' || ?, 0))")) {
                lock.setString(1, start.source().value());
                lock.execute();
            }
            if (pinned.isPresent()) {
                checkBinding(c, start.source().value(), pinned, start.run());
            }
            try (PreparedStatement existing = c.prepareStatement(
                    "SELECT start_digest, delivered_by FROM observation_run WHERE run_id = ?")) {
                existing.setObject(1, start.run().value());
                try (ResultSet row = existing.executeQuery()) {
                    if (row.next()) {
                        if (Arrays.equals(row.getBytes(1), digest) && peer.equals(row.getString(2))) {
                            return Stored.DUPLICATE;
                        }
                        throw IngestRejection.conflict("run-conflict");
                    }
                }
            }
            try (PreparedStatement open = c.prepareStatement(
                    "SELECT run_id, last_activity_at FROM observation_run WHERE source_system = ? AND status = 'OPEN' FOR UPDATE")) {
                open.setString(1, start.source().value());
                try (ResultSet row = open.executeQuery()) {
                    if (row.next()) {
                        UUID openRun = row.getObject(1, UUID.class);
                        Instant lastActivity = row.getObject(2, OffsetDateTime.class).toInstant();
                        if (lastActivity.isAfter(now.minus(abandonAfter))) {
                            throw IngestRejection.conflict("run-in-progress");
                        }
                        LOG.info("Observation run {} for {} abandoned (STALE): no activity since {}", openRun,
                                start.source(), lastActivity);
                        try (PreparedStatement abandon = c.prepareStatement(
                                "UPDATE observation_run SET status = 'ABANDONED', close_reason = 'STALE', closed_at = ?"
                                + " WHERE run_id = ?")) {
                            abandon.setObject(1, utc(now));
                            abandon.setObject(2, openRun);
                            abandon.executeUpdate();
                        }
                    }
                }
            }
            String boundary = CanonicalJson.write(ObservationWireFormat.encode(start.boundary()));
            try (PreparedStatement insert = c.prepareStatement("INSERT INTO observation_run (run_id, source_system, "
                    + "connector_instance, connector_type, connector_version, delivered_by, mode, from_cursor, scope, "
                    + "started_at, received_at, last_activity_at, start_digest, status, boundary, boundary_digest, capabilities) "
                    + "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?::jsonb, ?, ?, ?, ?, 'OPEN', ?::jsonb, ?, ?::jsonb)")) {
                insert.setObject(1, start.run().value());
                insert.setString(2, start.source().value());
                insert.setString(3, start.instance().value());
                insert.setString(4, start.connectorType());
                insert.setString(5, start.connectorVersion());
                insert.setString(6, peer);
                insert.setString(7, start.mode().name());
                insert.setString(8, start.fromCursor().map(Cursor::value).orElse(null));
                insert.setString(9, CanonicalJson.write(start.scope().stream().map(JdbcObservationStore::type).toList()));
                insert.setObject(10, utc(start.startedAt()));
                insert.setObject(11, utc(now));
                insert.setObject(12, utc(now));
                insert.setBytes(13, digest);
                insert.setString(14, boundary);
                insert.setBytes(15, Digests.sha256(boundary));
                insert.setString(16, CanonicalJson.write(List.copyOf(new TreeSet<>(start.capabilities()))));
                insert.executeUpdate();
            }
            return Stored.CREATED;
        });
    }

    // --- Batches --------------------------------------------------------------------------------

    public Stored batch(ObservationBatch batch, String peer, byte[] digest, Instant now, Authorizer authorizer) {
        return inTransaction(c -> {
            OpenRun run = lockRun(c, batch.run(), peer);
            authorizer.check(run.facts());
            try (PreparedStatement existing = c.prepareStatement(
                    "SELECT digest FROM observation_batch WHERE run_id = ? AND sequence = ?")) {
                existing.setObject(1, batch.run().value());
                existing.setInt(2, batch.sequence());
                try (ResultSet row = existing.executeQuery()) {
                    if (row.next()) {
                        if (Arrays.equals(row.getBytes(1), digest)) {
                            return Stored.DUPLICATE;
                        }
                        throw IngestRejection.conflict("batch-conflict");
                    }
                }
            }
            if (!run.status.equals("OPEN")) {
                throw IngestRejection.conflict("run-closed");
            }
            checkScope(batch, run);
            try (PreparedStatement insert = c.prepareStatement("INSERT INTO observation_batch (run_id, sequence, digest, "
                    + "object_count, relationship_count, received_at) VALUES (?, ?, ?, ?, ?, ?)")) {
                insert.setObject(1, batch.run().value());
                insert.setInt(2, batch.sequence());
                insert.setBytes(3, digest);
                insert.setInt(4, batch.objects().size());
                insert.setInt(5, batch.relationships().size());
                insert.setObject(6, utc(now));
                insert.executeUpdate();
            }
            insertObjects(c, batch);
            insertRelationships(c, batch);
            touch(c, batch.run(), now);
            return Stored.CREATED;
        });
    }

    /** Every observation lies in the run's source system and in a partition and type of its boundary. */
    private static void checkScope(ObservationBatch batch, OpenRun run) {
        CoverageBoundary boundary = run.boundary();
        for (ObjectObservation o : batch.objects()) {
            if (!o.object().source().value().equals(run.source) || !boundary.covers(o.partition(), o.object().type())) {
                throw IngestRejection.unprocessable("outside-run-scope");
            }
        }
        for (RelationshipObservation r : batch.relationships()) {
            if (!r.from().source().value().equals(run.source) || !boundary.covers(r.partition(), r.type())) {
                throw IngestRejection.unprocessable("outside-run-scope");
            }
        }
    }

    private static void insertObjects(Connection c, ObservationBatch batch) throws SQLException {
        if (batch.objects().isEmpty()) {
            return;
        }
        try (PreparedStatement insert = c.prepareStatement("INSERT INTO object_observation (observation_id, run_id, "
                + "sequence, source_system, object_type, native_id, facts, facts_digest, locator, observed_at, uncertainties, "
                + "partition) VALUES (?, ?, ?, ?, ?, ?, ?::jsonb, ?, ?, ?, ?, ?)")) {
            for (ObjectObservation o : batch.objects()) {
                insert.setObject(1, o.id().value());
                insert.setObject(2, batch.run().value());
                insert.setInt(3, batch.sequence());
                insert.setString(4, o.object().source().value());
                insert.setString(5, o.object().type().value());
                insert.setString(6, o.object().nativeId().value());
                insert.setString(7, CanonicalJson.write(o.facts().values()));
                insert.setBytes(8, Digests.sha256(o.facts().canonicalBytes()));
                insert.setString(9, o.locator().value());
                insert.setObject(10, utc(o.observedAt()));
                insert.setArray(11, c.createArrayOf("text", names(o.uncertainties())));
                insert.setString(12, o.partition().value());
                insert.addBatch();
            }
            insert.executeBatch();
        }
    }

    private static void insertRelationships(Connection c, ObservationBatch batch) throws SQLException {
        if (batch.relationships().isEmpty()) {
            return;
        }
        try (PreparedStatement insert = c.prepareStatement("INSERT INTO relationship_observation (observation_id, run_id, "
                + "sequence, source_system, relationship_type, from_type, from_native_id, to_type, to_native_id, locator, "
                + "observed_at, uncertainties, partition) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)")) {
            for (RelationshipObservation r : batch.relationships()) {
                insert.setObject(1, r.id().value());
                insert.setObject(2, batch.run().value());
                insert.setInt(3, batch.sequence());
                insert.setString(4, r.from().source().value());
                insert.setString(5, r.type().value());
                insert.setString(6, r.from().type().value());
                insert.setString(7, r.from().nativeId().value());
                insert.setString(8, r.to().type().value());
                insert.setString(9, r.to().nativeId().value());
                insert.setString(10, r.locator().value());
                insert.setObject(11, utc(r.observedAt()));
                insert.setArray(12, c.createArrayOf("text", names(r.uncertainties())));
                insert.setString(13, r.partition().value());
                insert.addBatch();
            }
            insert.executeBatch();
        }
    }

    // --- Completion and publication -------------------------------------------------------------

    /**
     * Completes a run, in this order, all in one transaction:
     *
     * <ol>
     *   <li>the run is locked and must have been opened by this peer ({@code 404 unknown-run} otherwise);
     *   <li>the completion is re-authorized against the stored run and the current policy, except for
     *       its source identity ({@code 403}; nothing changes);
     *   <li>a closed run is answered from its record: the same completion gets the same answer (a
     *       {@code REJECTED} run: the same {@code 403}, from its recorded {@link RejectionBasis}, whatever
     *       the policy now pins), any other gets {@code 409 run-closed};
     *   <li>coverage must equal the run's boundary and every announced batch must have arrived
     *       ({@code 422}/{@code 409}; nothing changes);
     *   <li>only then is the reported source identity compared with the policy pin and with the source's
     *       binding. A mismatch closes the run {@code REJECTED}, with the claim and the expectation as
     *       evidence and nothing published, and the transaction commits; the caller then answers
     *       {@code 403} with {@link Closed#rejection()}.
     * </ol>
     */
    public Closed complete(RunCompletion completion, String peer, byte[] digest, Instant now,
            CompletionAuthorizer authorizer) {
        return inTransaction(c -> {
            OpenRun run = lockRun(c, completion.run(), peer);
            Optional<String> pinned = authorizer.authorize(run.facts());
            if (!run.status.equals("OPEN")) {
                if (run.completionDigest != null && Arrays.equals(run.completionDigest, digest)) {
                    if (run.status.equals("REJECTED")) {
                        // From the record only: the policy may have changed since (R01 of the M1.4a review).
                        return new Closed(run.status, true, Optional.empty(),
                                Optional.of(RejectionBasis.valueOf(run.rejectionBasis).code()));
                    }
                    return new Closed(run.status, true, Optional.empty());
                }
                throw IngestRejection.conflict("run-closed");
            }
            Set<CoverageBoundary.Entry> reported = new HashSet<>();
            completion.coverage().forEach(cov -> reported.add(cov.entry()));
            if (!reported.equals(new HashSet<>(run.boundary().entries()))) {
                throw IngestRejection.unprocessable("coverage-not-scope");
            }
            checkDelivered(c, completion);
            Optional<Rejection> rejection = identityRejection(c, run, completion, pinned);
            if (rejection.isPresent()) {
                return reject(c, completion, digest, now, rejection.get());
            }
            insertCoverage(c, completion);
            insertProblems(c, completion);
            boolean publish = completion.outcome() != RunOutcome.FAILED;
            Publication publication = publish ? publish(c, completion, run, now) : Publication.none(Eligibility.INCOMPLETE_RUN);
            try (PreparedStatement close = c.prepareStatement("UPDATE observation_run SET status = ?, outcome = ?, "
                    + "consistency = ?, batch_count = ?, object_count = ?, relationship_count = ?, next_cursor = ?, "
                    + "source_version = ?, finished_at = ?, closed_at = ?, completion_digest = ?, last_activity_at = ?, "
                    + "source_identity = ? WHERE run_id = ?")) {
                close.setString(1, publish ? "PUBLISHED" : "FAILED");
                close.setString(2, completion.outcome().name());
                close.setString(3, completion.consistency().name());
                close.setInt(4, completion.batchCount());
                close.setLong(5, completion.objectCount());
                close.setLong(6, completion.relationshipCount());
                close.setString(7, completion.nextCursor().map(Cursor::value).orElse(null));
                close.setString(8, completion.sourceVersion().orElse(null));
                close.setObject(9, utc(completion.finishedAt()));
                close.setObject(10, utc(now));
                close.setBytes(11, digest);
                close.setObject(12, utc(now));
                close.setString(13, completion.sourceIdentity().orElse(null));
                close.setObject(14, completion.run().value());
                close.executeUpdate();
            }
            return new Closed(publish ? "PUBLISHED" : "FAILED", false, Optional.of(publication));
        });
    }

    /** A source-identity refusal: the reason and the basis recorded, and the identity expected. */
    private record Rejection(RejectionReason reason, RejectionBasis basis, String expected) {
    }

    /**
     * Compares the reported identity with the policy pin, then with the identity the source is bound to
     * by its published runs (R02 of M1.2). The pin is checked first, as before V6.
     */
    private static Optional<Rejection> identityRejection(Connection c, OpenRun run, RunCompletion completion,
            Optional<String> pinned) throws SQLException {
        Optional<String> claimed = completion.sourceIdentity();
        if (pinned.isPresent() && !pinned.equals(claimed)) {
            return Optional.of(new Rejection(claimed.isEmpty() ? RejectionReason.SOURCE_IDENTITY_ABSENT
                    : RejectionReason.SOURCE_IDENTITY_MISMATCH, RejectionBasis.POLICY_PIN, pinned.get()));
        }
        Optional<String> bound = boundIdentity(c, run.source, completion.run());
        if (bound.isPresent() && !bound.equals(claimed)) {
            return Optional.of(new Rejection(claimed.isEmpty() ? RejectionReason.SOURCE_IDENTITY_ABSENT
                    : RejectionReason.SOURCE_IDENTITY_CHANGED, RejectionBasis.SOURCE_BINDING, bound.get()));
        }
        return Optional.empty();
    }

    /**
     * Closes the run {@code REJECTED}: the reported outcome, consistency, counts and identity are kept as
     * claims, with the expected identity, the completion digest and the read plane's classified
     * problems. No coverage, observation, relationship or version is written, and the run's
     * {@code source_identity} stays empty, so it can never bind the source.
     */
    private static Closed reject(Connection c, RunCompletion completion, byte[] digest, Instant now, Rejection rejection)
            throws SQLException {
        insertProblems(c, completion);
        try (PreparedStatement close = c.prepareStatement("UPDATE observation_run SET status = 'REJECTED', outcome = ?, "
                + "consistency = ?, batch_count = ?, object_count = ?, relationship_count = ?, finished_at = ?, "
                + "closed_at = ?, completion_digest = ?, last_activity_at = ?, close_reason = ?, "
                + "claimed_source_identity = ?, expected_source_identity = ?, rejection_basis = ? WHERE run_id = ?")) {
            close.setString(1, completion.outcome().name());
            close.setString(2, completion.consistency().name());
            close.setInt(3, completion.batchCount());
            close.setLong(4, completion.objectCount());
            close.setLong(5, completion.relationshipCount());
            close.setObject(6, utc(completion.finishedAt()));
            close.setObject(7, utc(now));
            close.setBytes(8, digest);
            close.setObject(9, utc(now));
            close.setString(10, rejection.reason().name());
            close.setString(11, completion.sourceIdentity().orElse(null));
            close.setString(12, rejection.expected());
            close.setString(13, rejection.basis().name());
            close.setObject(14, completion.run().value());
            close.executeUpdate();
        }
        LOG.warn("Observation run {} rejected ({}): the source identity it reports is not accepted; nothing published",
                completion.run(), rejection.reason());
        return new Closed("REJECTED", false, Optional.empty(), Optional.of(rejection.basis().code()));
    }

    // --- Administrative abandonment -------------------------------------------------------------

    /**
     * Abandons an {@code OPEN} run on an administrator's request ({@code EXPLICIT}, ADR-041), in one
     * transaction: lock the run, check it is open, append the evidence record through {@code recorder}
     * on the same connection, then close the run with the record's id. Either both commit or neither
     * does. Nothing staged is published, and the source binding (published runs only) is unchanged.
     *
     * <p>The abandonment relies on an authorization decision valid until {@code deadline} (M1.4a review,
     * R02). It is refused before anything is locked if the deadline has passed; the transaction's lock
     * waits and statements are bounded by what remains of it (never loosened beyond the role's own
     * timeouts); and the deadline is checked again as the last step before commit. Past it, the
     * transaction rolls back: a delayed operation fails rather than completing on an outdated decision.
     * The commit itself, once requested, is not bounded here.
     *
     * @throws AbandonmentRefused {@code 404 unknown-run}, {@code 409 run-closed} or {@code 503
     *     authorization-decision-expired}; nothing changes
     */
    public AbandonedRun abandon(RunId run, String actor, Instant now, Instant deadline, Clock clock,
            AbandonmentRecorder recorder) {
        return inTransaction(c -> {
            DecisionBound[] bound = new DecisionBound[1];
            try {
                return abandonWithin(c, run, actor, now, deadline, clock, recorder, bound);
            } catch (SQLException e) {
                // A lock wait or statement cut short by the limit derived from the decision: the decision ran out.
                if (interruptedByDecisionLimit(e.getSQLState(), bound[0], clock.instant(), deadline, System.nanoTime())) {
                    throw decisionExpired();
                }
                throw e;
            }
        });
    }

    /** {@code lock_not_available} (lock_timeout) and {@code query_canceled} (statement_timeout). */
    private static final Set<String> DEADLINE_STATES = Set.of("55P03", "57014");

    /**
     * How much earlier than the decision's remaining lifetime, measured by the core's monotonic clock from
     * when the limit was set, a database timer may fire and still count as the decision's limit (M1.4b
     * review, R04): the database runs on another clock (in the laboratory, a VM whose timers were seen to
     * fire some milliseconds early by the host clock). Far below any decision
     * lifetime (at least one second), so an operation cut short well before its limit is never taken
     * for an expired decision.
     */
    static final Duration TIMER_SKEW_ALLOWANCE = Duration.ofMillis(250);

    /**
     * The limits {@link #boundBy} set: when ({@link System#nanoTime()}), the decision's remaining lifetime
     * then, and whether each limit is that remaining lifetime (rather than the role's own, smaller setting).
     */
    record DecisionBound(long setAtNanos, long remainingMillis, boolean lockTimeoutIsDecisions,
            boolean statementTimeoutIsDecisions) {
    }

    /**
     * Whether a database failure is the decision's lifetime running out (M1.4b review, R04, a follow-up
     * to the accepted M1.4a lifecycle). Only a lock or statement timeout qualifies, and only if either the
     * core's clock has reached the deadline, or the limit that fired ({@code 55P03}: lock_timeout,
     * {@code 57014}: statement_timeout) was set from the decision's remaining lifetime and fired no
     * earlier than that lifetime, less {@link #TIMER_SKEW_ALLOWANCE}, by the core's monotonic clock. The
     * second case is the database's timer enforcing the deadline a few milliseconds ahead of the core's
     * clock; before M1.4b it surfaced as a generic store failure without the refusal record. Any other
     * failure, a timeout set by the role's own limit, and a cancellation well before the limit stay
     * failures of the store.
     */
    static boolean interruptedByDecisionLimit(String sqlState, DecisionBound bound, Instant now, Instant deadline,
            long nowNanos) {
        if (sqlState == null || !DEADLINE_STATES.contains(sqlState)) {
            return false;
        }
        if (!now.isBefore(deadline)) {
            return true;
        }
        if (bound == null) {
            return false;
        }
        boolean decisionsLimit = sqlState.equals("55P03") ? bound.lockTimeoutIsDecisions() : bound.statementTimeoutIsDecisions();
        long elapsedMillis = Duration.ofNanos(nowNanos - bound.setAtNanos()).toMillis();
        return decisionsLimit && elapsedMillis >= bound.remainingMillis() - TIMER_SKEW_ALLOWANCE.toMillis();
    }

    private static AbandonmentRefused decisionExpired() {
        return new AbandonmentRefused(503, "authorization-decision-expired", Optional.empty());
    }

    private static AbandonedRun abandonWithin(Connection c, RunId run, String actor, Instant now, Instant deadline,
            Clock clock, AbandonmentRecorder recorder, DecisionBound[] bound) throws SQLException {
        bound[0] = boundBy(c, deadline, clock);
        AbandonedRun open;
        String status;
        try (PreparedStatement select = c.prepareStatement("SELECT status, source_system, connector_instance, "
                + "connector_type, delivered_by, started_at, last_activity_at FROM observation_run WHERE run_id = ? FOR UPDATE")) {
            select.setObject(1, run.value());
            try (ResultSet row = select.executeQuery()) {
                if (!row.next()) {
                    throw new AbandonmentRefused(404, "unknown-run", Optional.empty());
                }
                status = row.getString(1);
                open = new AbandonedRun(run.value(), row.getString(2), row.getString(3), row.getString(4),
                        row.getString(5), row.getObject(6, OffsetDateTime.class).toInstant(),
                        row.getObject(7, OffsetDateTime.class).toInstant());
            }
        }
        if (!status.equals("OPEN")) {
            throw new AbandonmentRefused(409, "run-closed", Optional.of(status));
        }
        UUID event = recorder.record(c, open, now);
        try (PreparedStatement close = c.prepareStatement("UPDATE observation_run SET status = 'ABANDONED', "
                + "close_reason = 'EXPLICIT', closed_by = ?, close_event_id = ?, closed_at = ? WHERE run_id = ?")) {
            close.setString(1, actor);
            close.setObject(2, event);
            close.setObject(3, utc(now));
            close.setObject(4, run.value());
            close.executeUpdate();
        }
        // The last step before commit: past the deadline, nothing of this is kept.
        if (!clock.instant().isBefore(deadline)) {
            throw decisionExpired();
        }
        LOG.info("Observation run {} for {} abandoned (EXPLICIT) by an administrator; ledger event {}", run,
                open.source(), event);
        return open;
    }

    /**
     * Refuses an expired decision, then bounds this transaction's lock waits and statements by what
     * remains of it: {@code SET LOCAL}, to the smaller of the remaining time and the role's own setting
     * (a setting of 0, no limit, becomes the remaining time).
     */
    private static DecisionBound boundBy(Connection c, Instant deadline, Clock clock) throws SQLException {
        long setAt = System.nanoTime();
        long remaining = Duration.between(clock.instant(), deadline).toMillis();
        if (remaining <= 0) {
            throw decisionExpired();
        }
        Map<String, Long> current = new HashMap<>();
        try (Statement read = c.createStatement(); ResultSet row = read.executeQuery(
                "SELECT name, setting::bigint FROM pg_settings WHERE name IN ('lock_timeout', 'statement_timeout')")) {
            while (row.next()) {
                current.put(row.getString(1), row.getLong(2));
            }
        }
        Map<String, Boolean> decisions = new HashMap<>();
        try (Statement set = c.createStatement()) {
            for (String name : List.of("lock_timeout", "statement_timeout")) {
                long setting = current.getOrDefault(name, 0L);
                long bound = setting <= 0 ? remaining : Math.min(setting, remaining);
                decisions.put(name, bound == remaining);
                set.execute("SET LOCAL " + name + " = " + bound);
            }
        }
        return new DecisionBound(setAt, remaining, decisions.get("lock_timeout"), decisions.get("statement_timeout"));
    }

    /** Every announced batch arrived, and the counts per run and per type match what was stored. */
    private static void checkDelivered(Connection c, RunCompletion completion) throws SQLException {
        try (PreparedStatement batches = c.prepareStatement("SELECT count(*), coalesce(max(sequence), -1), "
                + "coalesce(sum(object_count), 0), coalesce(sum(relationship_count), 0) FROM observation_batch WHERE run_id = ?")) {
            batches.setObject(1, completion.run().value());
            try (ResultSet row = batches.executeQuery()) {
                row.next();
                if (row.getLong(1) != completion.batchCount() || row.getLong(2) != completion.batchCount() - 1) {
                    throw IngestRejection.conflict("batches-missing");
                }
                if (row.getLong(3) != completion.objectCount() || row.getLong(4) != completion.relationshipCount()) {
                    throw IngestRejection.conflict("counts-mismatch");
                }
            }
        }
        Map<String, Long> stored = new HashMap<>();
        try (PreparedStatement types = c.prepareStatement(
                "SELECT 'object', partition, object_type, count(*) FROM object_observation WHERE run_id = ?"
                + " GROUP BY partition, object_type"
                + " UNION ALL SELECT 'relationship', partition, relationship_type, count(*) FROM relationship_observation"
                + " WHERE run_id = ? GROUP BY partition, relationship_type")) {
            types.setObject(1, completion.run().value());
            types.setObject(2, completion.run().value());
            try (ResultSet row = types.executeQuery()) {
                while (row.next()) {
                    stored.put(row.getString(1) + " " + row.getString(2) + " " + row.getString(3), row.getLong(4));
                }
            }
        }
        for (Coverage coverage : completion.coverage()) {
            String key = (coverage.type() instanceof ObjectType ? "object" : "relationship") + " "
                    + coverage.partition().value() + " " + coverage.type().value();
            if (stored.getOrDefault(key, 0L) != coverage.observed()) {
                throw IngestRejection.conflict("coverage-counts-mismatch");
            }
        }
    }

    private static void insertCoverage(Connection c, RunCompletion completion) throws SQLException {
        try (PreparedStatement insert = c.prepareStatement("INSERT INTO observation_coverage (run_id, kind, observed_type, "
                + "status, observed, rejected, partition, consistency) VALUES (?, ?, ?, ?, ?, ?, ?, ?)")) {
            for (Coverage coverage : completion.coverage()) {
                insert.setObject(1, completion.run().value());
                insert.setString(2, coverage.type() instanceof ObjectType ? "object" : "relationship");
                insert.setString(3, coverage.type().value());
                insert.setString(4, coverage.status().name());
                insert.setLong(5, coverage.observed());
                insert.setLong(6, coverage.rejected());
                insert.setString(7, coverage.partition().value());
                insert.setString(8, coverage.consistency().name());
                insert.addBatch();
            }
            insert.executeBatch();
        }
    }

    private static void insertProblems(Connection c, RunCompletion completion) throws SQLException {
        if (completion.problems().isEmpty()) {
            return;
        }
        try (PreparedStatement insert = c.prepareStatement("INSERT INTO observation_problem (run_id, ordinal, error_class, "
                + "code, locator, occurrences) VALUES (?, ?, ?, ?, ?, ?)")) {
            int ordinal = 0;
            for (Problem problem : completion.problems()) {
                insert.setObject(1, completion.run().value());
                insert.setShort(2, (short) ordinal++);
                insert.setString(3, problem.errorClass().name());
                insert.setString(4, problem.code());
                insert.setString(5, problem.locator().map(SourceLocator::value).orElse(null));
                insert.setLong(6, problem.occurrences());
                insert.addBatch();
            }
            insert.executeBatch();
        }
    }

    /**
     * Publishes a run's observations as current knowledge, in the same transaction that closes the
     * run: upsert the objects and relationships it observed (with the partition they were observed
     * in), add a fact version for each object whose facts changed (never overwrite one), and, for each
     * coverage entry eligible under the {@link NegativeObservationPolicy} (full and complete run;
     * complete entry; point-in-time or bracketed entry), mark the objects and relationships of that
     * partition and type that it did not observe as "not observed in a complete run". Only those last
     * observed by a run of the same connector instance and connector type, an equal coverage boundary
     * (equal digest) and the same source identity are marked. Nothing is deleted, and a negative
     * observation is never proof of deletion.
     */
    private static Publication publish(Connection c, RunCompletion completion, OpenRun run, Instant now) throws SQLException {
        UUID runId = completion.run().value();
        long newObjects;
        try (PreparedStatement objects = c.prepareStatement("WITH upserted AS ("
                + " INSERT INTO source_object AS so (source_system, object_type, native_id, first_run_id, first_observed_at,"
                + "   last_run_id, last_observed_at, presence, presence_run_id, current_version, partition)"
                + " SELECT o.source_system, o.object_type, o.native_id, o.run_id, o.observed_at, o.run_id, o.observed_at,"
                + "   'OBSERVED', o.run_id, 0, o.partition FROM object_observation o WHERE o.run_id = ?"
                + " ON CONFLICT (source_system, object_type, native_id) DO UPDATE SET last_run_id = EXCLUDED.last_run_id,"
                + "   last_observed_at = EXCLUDED.last_observed_at, presence = 'OBSERVED', presence_run_id = EXCLUDED.presence_run_id,"
                + "   partition = EXCLUDED.partition"
                + " RETURNING (xmax = 0) AS inserted)"
                + " SELECT count(*) FILTER (WHERE inserted) FROM upserted")) {
            objects.setObject(1, runId);
            newObjects = single(objects);
        }
        long versions;
        try (PreparedStatement insertVersions = c.prepareStatement("INSERT INTO source_object_version (object_id, version, "
                + "facts, facts_digest, run_id, observation_id, observed_at, recorded_at)"
                + " SELECT so.object_id, so.current_version + 1, o.facts, o.facts_digest, o.run_id, o.observation_id,"
                + "   o.observed_at, ? FROM object_observation o"
                + " JOIN source_object so ON so.source_system = o.source_system AND so.object_type = o.object_type"
                + "   AND so.native_id = o.native_id"
                + " LEFT JOIN source_object_version v ON v.object_id = so.object_id AND v.version = so.current_version"
                + " WHERE o.run_id = ? AND (v.object_id IS NULL OR v.facts_digest <> o.facts_digest)")) {
            insertVersions.setObject(1, utc(now));
            insertVersions.setObject(2, runId);
            versions = insertVersions.executeUpdate();
        }
        try (PreparedStatement advance = c.prepareStatement("UPDATE source_object so SET current_version = v.version"
                + " FROM source_object_version v WHERE v.object_id = so.object_id AND v.run_id = ?"
                + " AND v.version = so.current_version + 1")) {
            advance.setObject(1, runId);
            advance.executeUpdate();
        }
        long observedObjects;
        try (PreparedStatement count = c.prepareStatement("SELECT count(*) FROM object_observation WHERE run_id = ?")) {
            count.setObject(1, runId);
            observedObjects = single(count);
        }
        long newRelationships;
        try (PreparedStatement relationships = c.prepareStatement("WITH upserted AS ("
                + " INSERT INTO source_relationship AS sr (source_system, relationship_type, from_type, from_native_id, to_type,"
                + "   to_native_id, first_run_id, first_observed_at, last_run_id, last_observed_at, presence, presence_run_id,"
                + "   partition)"
                + " SELECT r.source_system, r.relationship_type, r.from_type, r.from_native_id, r.to_type, r.to_native_id,"
                + "   r.run_id, r.observed_at, r.run_id, r.observed_at, 'OBSERVED', r.run_id, r.partition"
                + "   FROM relationship_observation r WHERE r.run_id = ?"
                + " ON CONFLICT (source_system, relationship_type, from_type, from_native_id, to_type, to_native_id)"
                + " DO UPDATE SET last_run_id = EXCLUDED.last_run_id, last_observed_at = EXCLUDED.last_observed_at,"
                + "   presence = 'OBSERVED', presence_run_id = EXCLUDED.presence_run_id, partition = EXCLUDED.partition"
                + " RETURNING (xmax = 0) AS inserted)"
                + " SELECT count(*) FILTER (WHERE inserted) FROM upserted")) {
            relationships.setObject(1, runId);
            newRelationships = single(relationships);
        }
        long objectsNotObserved = 0;
        long relationshipsNotObserved = 0;
        int eligibleEntries = 0;
        for (Coverage coverage : completion.coverage()) {
            if (NegativeObservationPolicy.assess(run.mode, completion.outcome(), coverage) != Eligibility.ELIGIBLE) {
                continue; // not looked at completely, or not consistently: nothing may be concluded
            }
            eligibleEntries++;
            String table = coverage.type() instanceof ObjectType ? "source_object" : "source_relationship";
            String typeColumn = coverage.type() instanceof ObjectType ? "object_type" : "relationship_type";
            // Equivalent run: the run that last observed it is of the same instance and connector type,
            // has an equal boundary (equal digest; NULL before V3, equal to nothing) and reported the same
            // source identity. And it was observed in this entry's partition (NULL before V3).
            try (PreparedStatement absent = c.prepareStatement("UPDATE " + table + " t"
                    + " SET presence = 'NOT_OBSERVED_IN_COMPLETE_RUN', presence_run_id = cur.run_id"
                    + " FROM observation_run cur, observation_run seen"
                    + " WHERE cur.run_id = ? AND seen.run_id = t.last_run_id"
                    + " AND t.source_system = ? AND t." + typeColumn + " = ? AND t.partition = ?"
                    + " AND t.last_run_id <> cur.run_id AND t.presence = 'OBSERVED'"
                    + " AND seen.source_system = cur.source_system AND seen.connector_instance = cur.connector_instance"
                    + " AND seen.connector_type = cur.connector_type"
                    + " AND cur.boundary_digest IS NOT NULL AND seen.boundary_digest = cur.boundary_digest"
                    + " AND seen.source_identity IS NOT DISTINCT FROM ?")) {
                absent.setObject(1, runId);
                absent.setString(2, run.source);
                absent.setString(3, coverage.type().value());
                absent.setString(4, coverage.partition().value());
                absent.setString(5, completion.sourceIdentity().orElse(null));
                long n = absent.executeUpdate();
                if (coverage.type() instanceof ObjectType) {
                    objectsNotObserved += n;
                } else {
                    relationshipsNotObserved += n;
                }
            }
        }
        Eligibility summary = NegativeObservationPolicy.summarize(run.mode, completion.outcome(), completion.coverage());
        long changed = versions - newObjects;
        return new Publication(newObjects, changed, observedObjects - versions, newRelationships, objectsNotObserved,
                relationshipsNotObserved, summary, eligibleEntries);
    }

    // --- Shared ---------------------------------------------------------------------------------

    /**
     * A source system stays bound to the source identity its published runs observed (R02): once a run
     * of the source was published with an identity (for Kubernetes, the cluster's {@code kube-system}
     * UID), a run with another identity, or with none, is refused ({@code 403 source-identity-changed}),
     * so two clusters never share or overwrite one logical inventory. The binding is read from the
     * append-only run log; nothing is stored for it. Sources whose published runs reported no identity
     * (HR, runs before V3) are not bound. Moving a source to another cluster needs a new source system,
     * or a separately approved migration procedure (none exists).
     */
    private static void checkBinding(Connection c, String source, Optional<String> identity, RunId run) throws SQLException {
        try (PreparedStatement bound = c.prepareStatement("SELECT 1 FROM observation_run WHERE source_system = ?"
                + " AND status = 'PUBLISHED' AND source_identity IS NOT NULL AND source_identity IS DISTINCT FROM ?"
                + " AND run_id <> ? LIMIT 1")) {
            bound.setString(1, source);
            bound.setString(2, identity.orElse(null));
            bound.setObject(3, run.value());
            try (ResultSet row = bound.executeQuery()) {
                if (row.next()) {
                    LOG.warn("Observation run {} for {} refused: the source is bound to another source identity", run, source);
                    throw IngestRejection.forbidden("source-identity-changed");
                }
            }
        }
    }

    /** The identity the source is bound to by its published runs, if any (excluding this run). */
    private static Optional<String> boundIdentity(Connection c, String source, RunId run) throws SQLException {
        try (PreparedStatement bound = c.prepareStatement("SELECT source_identity FROM observation_run"
                + " WHERE source_system = ? AND status = 'PUBLISHED' AND source_identity IS NOT NULL AND run_id <> ?"
                + " ORDER BY closed_at DESC LIMIT 1")) {
            bound.setString(1, source);
            bound.setObject(2, run.value());
            try (ResultSet row = bound.executeQuery()) {
                return row.next() ? Optional.of(row.getString(1)) : Optional.empty();
            }
        }
    }

    private record OpenRun(String status, String source, String peer, DiscoveryMode mode, byte[] completionDigest,
            String rejectionBasis, ConnectorAuthorization.RunFacts facts) {

        /** The run's boundary; a run is re-authorized (and refused without one) before this is used. */
        CoverageBoundary boundary() {
            return facts.boundary().orElseThrow(() -> IngestRejection.forbidden("authorization-revoked"));
        }
    }

    /**
     * Locks the run's row. A run delivered by another peer is reported as unknown, like a run that does
     * not exist, so that one read plane cannot probe another's runs.
     */
    private static OpenRun lockRun(Connection c, RunId run, String peer) throws SQLException {
        try (PreparedStatement select = c.prepareStatement("SELECT status, source_system, delivered_by, mode, "
                + "completion_digest, connector_instance, connector_type, boundary::text, capabilities::text, rejection_basis "
                + "FROM observation_run WHERE run_id = ? FOR UPDATE")) {
            select.setObject(1, run.value());
            try (ResultSet row = select.executeQuery()) {
                if (!row.next() || !peer.equals(row.getString(3))) {
                    throw IngestRejection.unknownRun();
                }
                DiscoveryMode mode = DiscoveryMode.valueOf(row.getString(4));
                Optional<CoverageBoundary> boundary = ConnectorAuthorization.boundary(json(row.getString(8)));
                Set<String> capabilities = new HashSet<>();
                if (json(row.getString(9)) instanceof List<?> names) {
                    names.forEach(n -> capabilities.add(String.valueOf(n)));
                }
                ConnectorAuthorization.RunFacts facts = new ConnectorAuthorization.RunFacts(
                        new SourceSystemKey(row.getString(2)), new ConnectorInstanceId(row.getString(6)), row.getString(7),
                        mode, boundary, Set.copyOf(capabilities));
                return new OpenRun(row.getString(1), row.getString(2), row.getString(3), mode, row.getBytes(5),
                        row.getString(10), facts);
            }
        }
    }

    private static Object json(String text) {
        if (text == null) {
            return null;
        }
        try {
            return JSON.readValue(text, Object.class);
        } catch (JacksonException e) {
            return null;
        }
    }

    private static void touch(Connection c, RunId run, Instant now) throws SQLException {
        try (PreparedStatement touch = c.prepareStatement("UPDATE observation_run SET last_activity_at = ? WHERE run_id = ?")) {
            touch.setObject(1, utc(now));
            touch.setObject(2, run.value());
            touch.executeUpdate();
        }
    }

    private static long single(PreparedStatement statement) throws SQLException {
        try (ResultSet row = statement.executeQuery()) {
            row.next();
            return row.getLong(1);
        }
    }

    private static Map<String, Object> type(ObservedType type) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("kind", type instanceof ObjectType ? "object" : "relationship");
        m.put("type", type.value());
        return m;
    }

    private static String[] names(Set<Uncertainty> uncertainties) {
        return uncertainties.stream().map(Enum::name).sorted().toArray(String[]::new);
    }

    private static OffsetDateTime utc(Instant instant) {
        return instant.atOffset(ZoneOffset.UTC);
    }

    @FunctionalInterface
    private interface Work<T> {
        T run(Connection connection) throws SQLException;
    }

    /**
     * Runs work in one transaction. {@link IngestRejection}s roll back and propagate. A unique or
     * foreign-key violation (a concurrent or conflicting delivery) becomes a conflict; any other SQL
     * failure is reported as unavailability, without statement parameters (delivered content).
     */
    private <T> T inTransaction(Work<T> work) {
        try (Connection c = dataSource.getConnection()) {
            c.setAutoCommit(false);
            try {
                T result = work.run(c);
                c.commit();
                return result;
            } catch (RuntimeException e) {
                c.rollback();
                throw e;
            } catch (SQLException e) {
                c.rollback();
                String state = Optional.ofNullable(e.getSQLState()).orElse("");
                if (state.equals("23505") || state.equals("23503")) {
                    throw IngestRejection.conflict("observation-conflict");
                }
                throw new ObservationStoreUnavailableException(state);
            }
        } catch (SQLException e) {
            throw new ObservationStoreUnavailableException(Optional.ofNullable(e.getSQLState()).orElse(""));
        }
    }

    /** The platform database could not complete an observation operation; nothing was stored. */
    public static final class ObservationStoreUnavailableException extends RuntimeException {
        private static final long serialVersionUID = 1L;

        ObservationStoreUnavailableException(String sqlState) {
            super("observation store unavailable (SQL state " + sqlState + ")", null, false, false);
        }
    }
}
