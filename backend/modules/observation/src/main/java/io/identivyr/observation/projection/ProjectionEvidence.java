package io.identivyr.observation.projection;

import java.time.Duration;
import java.time.Instant;
import java.util.Comparator;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;

/**
 * The stored evidence the projection is evaluated from (M1.4b, ADR-042): published runs, the lifecycle
 * of every run, coverage, and published objects and relationships, exactly as the platform database
 * holds them, plus the core's configuration of each source. Plain values, loaded in one read-only
 * snapshot; nothing here is derived.
 *
 * <p>Times are of two kinds and never mixed: {@code receivedAt}, {@code lastActivityAt} and
 * {@code closedAt} are the core's clock; {@code startedAtClaim}, {@code finishedAtClaim} and
 * {@code observedAtClaim} are what the read plane reported, kept as claims.
 */
public final class ProjectionEvidence {

    private ProjectionEvidence() {
    }

    /** The reasons a run is refused for because of its source identity (V6). */
    public static final Set<String> IDENTITY_REJECTIONS = Set.of("SOURCE_IDENTITY_MISMATCH", "SOURCE_IDENTITY_CHANGED",
            "SOURCE_IDENTITY_ABSENT");

    /** Object or relationship. */
    public enum Kind { OBJECT, RELATIONSHIP }

    /**
     * One coverage entry: a type in a partition. {@code partition} is {@code null} for entries recorded
     * before coverage boundaries existed (migration V3).
     */
    public record EntryKey(String partition, Kind kind, String type) implements Comparable<EntryKey> {

        public static final Comparator<EntryKey> ORDER = Comparator
                .comparing(EntryKey::partition, Comparator.nullsLast(Comparator.<String>naturalOrder()))
                .thenComparing(EntryKey::kind)
                .thenComparing(EntryKey::type);

        public EntryKey {
            Objects.requireNonNull(kind, "kind");
            Objects.requireNonNull(type, "type");
        }

        public boolean legacy() {
            return partition == null;
        }

        @Override
        public int compareTo(EntryKey other) {
            return ORDER.compare(this, other);
        }
    }

    /**
     * One run of the source, any state. {@code requested} is the run's coverage boundary as entries
     * (empty and {@code hasBoundary} false for runs before V3). {@code connectorVersion} is what the connector said
     * it was when it started the run; {@code null} only where nobody carried it here.
     */
    public record Run(UUID runId, String status, String outcome, String consistency, String mode, String connectorInstance,
            String connectorType, boolean hasBoundary, Set<EntryKey> requested, String sourceIdentity, String closeReason,
            String rejectionBasis, String claimedSourceIdentity, String expectedSourceIdentity, Instant receivedAt,
            Instant lastActivityAt, Instant closedAt, Instant startedAtClaim, Instant finishedAtClaim, String connectorVersion) {

        /** A run whose connector version is not known. */
        public Run(UUID runId, String status, String outcome, String consistency, String mode, String connectorInstance,
                String connectorType, boolean hasBoundary, Set<EntryKey> requested, String sourceIdentity, String closeReason,
                String rejectionBasis, String claimedSourceIdentity, String expectedSourceIdentity, Instant receivedAt,
                Instant lastActivityAt, Instant closedAt, Instant startedAtClaim, Instant finishedAtClaim) {
            this(runId, status, outcome, consistency, mode, connectorInstance, connectorType, hasBoundary, requested, sourceIdentity,
                    closeReason, rejectionBasis, claimedSourceIdentity, expectedSourceIdentity, receivedAt, lastActivityAt, closedAt,
                    startedAtClaim, finishedAtClaim, null);
        }

        public Run {
            Objects.requireNonNull(runId, "run id");
            Objects.requireNonNull(status, "status");
            Objects.requireNonNull(receivedAt, "received at");
            requested = Set.copyOf(requested);
        }

        /** In progress: being delivered, or received and not decided yet (V8). Neither is a result. */
        public boolean open() {
            return status.equals("OPEN") || status.equals("COMPLETING");
        }

        public boolean published() {
            return status.equals("PUBLISHED");
        }

        /**
         * Whether the run was refused for the source identity it reported, or did not report. The other
         * refusals (V8: authorization revoked, publication failed) say nothing about the identity.
         */
        public boolean identityRejected() {
            return status.equals("REJECTED") && closeReason != null && IDENTITY_REJECTIONS.contains(closeReason);
        }

        /** The stored reason of a refusal, with the expectation that refused it where one is recorded. */
        public String rejectionDetail() {
            return rejectionBasis == null ? closeReason : closeReason + "/" + rejectionBasis;
        }

        /**
         * The order of attempts, newest first (M1.4b review, R02): by the core's receipt of the start; on an
         * equal receipt time, an open run first, then the later close. Runs of one source never overlap, so
         * receipt and close order them. Runs equal in both cannot be ordered by the evidence: the source
         * then reports {@code run-order-ambiguous}, an unsuccessful run is taken as the later one (the
         * weaker conclusion), and the run id (in PostgreSQL's order of uuid) only makes the order
         * deterministic. Comparisons that decide a qualification count any equal receipt time as later
         * ({@link #notBefore}). The loader's SQL orders the same way.
         */
        public static final Comparator<Run> NEWEST_FIRST = Comparator.comparing(Run::receivedAt)
                .thenComparing(Run::closedAt, Comparator.nullsLast(Comparator.<Instant>naturalOrder()))
                .thenComparing(r -> r.published() ? 0 : 1)
                .thenComparing(r -> r.runId().toString()).reversed();

        /**
         * Whether this run is later than {@code other} for a qualification: received after it, or received
         * at the same instant (a tie is never resolved in favour of the stronger conclusion).
         */
        public boolean notBefore(Run other) {
            return !runId.equals(other.runId) && !receivedAt.isBefore(other.receivedAt);
        }
    }

    /** A coverage entry of one run, as recorded with its completion (published and failed runs only). */
    public record Coverage(Run run, String status, String consistency) {

        public Coverage {
            Objects.requireNonNull(run, "run");
            Objects.requireNonNull(status, "status");
        }
    }

    /**
     * What the store holds about one entry, selected from the whole history (never from the bounded list
     * of recent runs; M1.4b review, R02): the coverage of the latest published or failed run that reported
     * it, the latest published run that observed anything in it (complete or partial), the latest
     * published candidate for an absence-eligible entry (to be confirmed against the
     * {@link io.identivyr.observation.NegativeObservationPolicy}), and the latest rejected or abandoned run
     * whose boundary requested it: such a run reports no coverage, while a published or failed run reports
     * coverage of every entry it requested, so the later of this run and the latest covering run is the
     * latest closed run that requested the entry.
     *
     * <p>{@code tiedAtLatestCovering} holds the published or failed runs that covered the entry with the
     * same receipt and close time as its latest covering run, when there are two or more (empty
     * otherwise): their order is ambiguous, so none of them can be taken as the later one, and an item
     * observed by one of them can never be more than UNCERTAIN.
     */
    public record EntryHistory(EntryKey key, Optional<Coverage> latestCovering, Optional<Coverage> latestPositive,
            Optional<Coverage> latestCompleteCandidate, Optional<Run> latestRequestingAttempt,
            Set<UUID> tiedAtLatestCovering) {

        public EntryHistory {
            Objects.requireNonNull(key, "key");
            Objects.requireNonNull(latestCovering, "latest covering");
            Objects.requireNonNull(latestPositive, "latest positive");
            Objects.requireNonNull(latestCompleteCandidate, "latest complete candidate");
            Objects.requireNonNull(latestRequestingAttempt, "latest requesting attempt");
            tiedAtLatestCovering = Set.copyOf(Objects.requireNonNull(tiedAtLatestCovering, "tied runs"));
            if (tiedAtLatestCovering.size() == 1) {
                throw new IllegalArgumentException("a tie needs at least two runs");
            }
        }

        /** An entry whose latest covering run is not tied with another. */
        public EntryHistory(EntryKey key, Optional<Coverage> latestCovering, Optional<Coverage> latestPositive,
                Optional<Coverage> latestCompleteCandidate, Optional<Run> latestRequestingAttempt) {
            this(key, latestCovering, latestPositive, latestCompleteCandidate, latestRequestingAttempt, Set.of());
        }

        public static EntryHistory none(EntryKey key) {
            return new EntryHistory(key, Optional.empty(), Optional.empty(), Optional.empty(), Optional.empty());
        }
    }

    /**
     * The core's configuration of one source, the only source configuration authority (the ingest
     * policy of its connector instance). No credential, certificate or client identity is carried.
     */
    public record SourceConfiguration(String source, String connectorInstance, String connectorType,
            Set<EntryKey> granted, Optional<String> pinnedIdentity, boolean identityRequired, Duration freshnessThreshold,
            ConsistencyScope consistencyScope, List<String> limitations, Duration openRunIdleLimit) {

        public SourceConfiguration {
            limitations = List.copyOf(limitations);
            Objects.requireNonNull(source, "source");
            Objects.requireNonNull(connectorInstance, "connector instance");
            Objects.requireNonNull(connectorType, "connector type");
            granted = Set.copyOf(granted);
            Objects.requireNonNull(pinnedIdentity, "pinned identity");
            Objects.requireNonNull(freshnessThreshold, "freshness threshold");
            Objects.requireNonNull(consistencyScope, "consistency scope");
            Objects.requireNonNull(openRunIdleLimit, "open run idle limit");
        }
    }

    /**
     * The evidence about a source's identity since its latest confirmation, selected from the whole
     * history (M1.4b review, R02): the latest rejection that conflicts with the configuration or the
     * binding, the number of closed runs since the confirmation (all closed runs, without one), and
     * whether any run was ever refused for its source identity ({@link Run#identityRejected()}). The recent runs only list these; they never decide them.
     */
    public record IdentityEvidence(Optional<Run> latestConflict, long closedRunsSinceConfirmation,
            boolean identityRejectionsRecorded) {

        public IdentityEvidence {
            Objects.requireNonNull(latestConflict, "latest conflict");
        }
    }

    /**
     * Everything about one source: its configuration (absent for a source that only has history), its
     * most recent runs, newest first (bounded, for presentation only; {@code runsTruncated} says whether
     * older runs exist), and the evidence every conclusion rests on, each selected from the whole history
     * by a narrow query (M1.4b review, R02): the open run (at most one per source), the latest closed run,
     * publication and complete
     * publication, the latest published run with a source identity (the binding), the latest identity
     * confirmation, the identity evidence since it, the number of unsuccessful closed runs since the latest
     * publication, whether two runs are ordered by their id alone, and the history of every entry.
     * {@code defaults} applies to a source that is not configured.
     */
    public record Source(String source, Optional<SourceConfiguration> configuration, List<Run> recentRuns,
            boolean runsTruncated, Optional<Run> openRun, Optional<Run> latestClosed, Optional<Run> latestPublished,
            Optional<Run> latestComplete,
            Optional<Run> latestIdentityConfirmation, Optional<Run> bindingRun, IdentityEvidence identityEvidence,
            long unsuccessfulSinceLatestPublished, boolean runOrderAmbiguous, Map<EntryKey, EntryHistory> entries,
            SourceConfiguration defaults) {

        public Source {
            Objects.requireNonNull(source, "source");
            Objects.requireNonNull(configuration, "configuration");
            recentRuns = List.copyOf(recentRuns);
            Objects.requireNonNull(openRun, "open run");
            Objects.requireNonNull(latestClosed, "latest closed");
            Objects.requireNonNull(latestPublished, "latest published");
            Objects.requireNonNull(latestComplete, "latest complete");
            Objects.requireNonNull(latestIdentityConfirmation, "latest identity confirmation");
            Objects.requireNonNull(bindingRun, "binding run");
            Objects.requireNonNull(identityEvidence, "identity evidence");
            entries = Map.copyOf(entries);
            Objects.requireNonNull(defaults, "defaults");
        }

        /** The configuration in force, or the defaults for an unconfigured source. */
        public SourceConfiguration effective() {
            return configuration.orElse(defaults);
        }
    }

    /**
     * The item's own evidence, as the store recorded it (M1.4b review, R01): the run of its latest positive
     * observation (core receipt and close) and that run's coverage of the item's entry (status and
     * consistency; {@code null} before V3), and, for an item not observed in a complete run, the run that
     * recorded the negative observation (core receipt and close). Never the evidence of a later run about
     * the entry. {@code lastRunConnectorVersion} is the version of the connector that observed the item last.
     */
    public record ItemRuns(Instant lastRunReceivedAt, Instant lastRunClosedAt, String lastRunEntryStatus,
            String lastRunEntryConsistency, Instant presenceRunReceivedAt, Instant presenceRunClosedAt,
            String lastRunConnectorVersion) {
    }

    /** One published object, with its current fact version, its latest observation and its own evidence. */
    public record ObjectRecord(long objectId, String type, String nativeId, String partition, String presence,
            UUID presenceRunId, UUID firstRunId, UUID lastRunId, Instant firstObservedAtClaim, Instant lastObservedAtClaim,
            int currentVersion, UUID versionRunId, UUID versionObservationId, Instant versionRecordedAt,
            Map<String, String> facts, UUID lastObservationId, Set<String> lastUncertainties, String lastRunConnectorInstance,
            String lastRunConnectorType, ItemRuns runs) {

        public ObjectRecord {
            Objects.requireNonNull(type, "type");
            Objects.requireNonNull(nativeId, "native id");
            Objects.requireNonNull(presence, "presence");
            Objects.requireNonNull(runs, "runs");
            facts = facts == null ? Map.of() : Map.copyOf(facts);
            lastUncertainties = lastUncertainties == null ? Set.of() : Set.copyOf(lastUncertainties);
        }

        public Instant lastRunReceivedAt() {
            return runs.lastRunReceivedAt();
        }

        public boolean observed() {
            return presence.equals("OBSERVED");
        }
    }

    /** One published relationship, with its latest observation, its own evidence and its endpoints, if published. */
    public record RelationshipRecord(long relationshipId, String type, String fromType, String fromNativeId, String toType,
            String toNativeId, String partition, String presence, UUID presenceRunId, UUID firstRunId, UUID lastRunId,
            Instant firstObservedAtClaim, Instant lastObservedAtClaim, UUID lastObservationId, Set<String> lastUncertainties,
            String lastRunConnectorInstance, String lastRunConnectorType, ItemRuns runs,
            Optional<ObjectRecord> from, Optional<ObjectRecord> to) {

        public RelationshipRecord {
            Objects.requireNonNull(type, "type");
            Objects.requireNonNull(presence, "presence");
            Objects.requireNonNull(runs, "runs");
            lastUncertainties = lastUncertainties == null ? Set.of() : Set.copyOf(lastUncertainties);
            Objects.requireNonNull(from, "from");
            Objects.requireNonNull(to, "to");
        }

        public boolean observed() {
            return presence.equals("OBSERVED");
        }

        public Instant lastRunReceivedAt() {
            return runs.lastRunReceivedAt();
        }
    }
}
