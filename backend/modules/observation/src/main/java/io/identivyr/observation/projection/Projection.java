package io.identivyr.observation.projection;

import io.identivyr.observation.projection.ProjectionEvidence.EntryKey;
import java.time.Duration;
import java.time.Instant;
import java.util.Comparator;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.UUID;

/**
 * The vocabulary of the current-state projection (M1.4b, ADR-042): what the projection says about
 * sources, coverage entries, objects and relationships, always with the evidence behind it.
 *
 * <p>The dimensions are kept apart and never folded into one status: discovery health, freshness,
 * coverage, identity confidence, observation consistency, historical evidence and current
 * applicability. None is a confidence score. Every conclusion carries {@link Finding}s naming the rule
 * and, where there is one, the run it rests on.
 */
public final class Projection {

    private Projection() {
    }

    // --- Dimensions -------------------------------------------------------------------------------

    /** Whether discovery of a source is succeeding, from its attempts only (ADR-042 §4). */
    public enum DiscoveryHealth {
        /** Configured, and no run was ever recorded. */
        NEVER_ATTEMPTED,
        /** Runs exist, but none was ever published. */
        NO_SUCCESSFUL_RUN,
        /** The latest closed attempt was published with outcome COMPLETE. */
        SUCCEEDING,
        /** The latest closed attempt was published with outcome PARTIAL. */
        PARTIALLY_SUCCEEDING,
        /** The source was published before, and its latest closed attempt failed, was rejected or abandoned. */
        FAILING,
        /** An open run has had no activity for longer than the idle limit after which it would be abandoned. */
        STALLED
    }

    /** Whether the system observed is still the one the inventory is bound to (ADR-042 §6). */
    public enum IdentityConfidence {
        /** The connector type has no source identity, none is pinned, and none is bound. */
        NOT_APPLICABLE,
        /** No accepted completion has ever reported an identity for the source. */
        UNIDENTIFIED,
        /** Recently reconfirmed (within the freshness threshold), compatible with the pin and the binding. */
        CONFIRMED,
        /** Compatible when last confirmed, but not reconfirmed recently or by the attempts since. */
        NOT_RECENTLY_CONFIRMED,
        /** Since the last confirmation, a completion reported an identity other than the configured pin. */
        CONFLICTS_WITH_CONFIGURATION,
        /** Since the last confirmation, a completion reported an identity other than the published binding. */
        CONFLICTS_WITH_BINDING,
        /** The configured pin differs from the identity the published history is bound to. */
        CONFIGURATION_CONFLICTS_WITH_BINDING
    }

    /** How old the latest positive evidence is, on the core's clock (ADR-042 §5). */
    public enum FreshnessState {
        /** Age at most the threshold (the boundary is fresh). */
        FRESH,
        /** Age above the threshold. */
        STALE,
        /** No published run ever observed anything here. */
        NEVER_OBSERVED,
        /** The evidence is dated after the evaluation time (the core's clock moved back). */
        UNDETERMINED
    }

    /** What the latest closed attempt that requested an entry produced for it (ADR-042 §7). */
    public enum EntryResult {
        /** No closed run ever requested the entry. */
        NEVER_ATTEMPTED,
        /** Published, entry complete, and eligible for negative observations (NegativeObservationPolicy). */
        COMPLETE_ELIGIBLE,
        /** Published, entry complete, but not eligible: partial run, fuzzy entry or incremental run. */
        COMPLETE_NOT_ELIGIBLE,
        /** Published, entry partial: positive evidence, no absence. */
        PARTIAL,
        /** Published (partial run), entry failed: no new evidence. */
        FAILED,
        /** Published, entry unsupported: not looked at. */
        UNSUPPORTED,
        /** The run failed: nothing published. */
        FAILED_RUN,
        /** The run was rejected for its source identity: nothing published. */
        REJECTED_RUN,
        /** The run was abandoned: nothing published. */
        ABANDONED_RUN
    }

    /** How a consumer may use an object or relationship now (ADR-042 §9, §10). */
    public enum Applicability {
        /**
         * Observed by the latest evidence about its entry, which was complete, consistent and fresh, with no
         * later unsuccessful attempt, in the configured scope and with a confirmed (or inapplicable) source
         * identity. Contemporary evidence about an observation interval, not continuous proof of the
         * target's state.
         */
        CONTEMPORARY,
        /** Observed by the latest evidence about its entry, but qualified (see the findings). */
        UNCERTAIN,
        /**
         * Observed earlier; the latest evidence neither re-observed it nor eligibly established its absence,
         * or the identity of the source is in question since. Its current state is not known.
         */
        UNKNOWN,
        /** Not observed in an eligible complete run of an equivalent boundary. Never proof of deletion. */
        NOT_OBSERVED_IN_COMPLETE_RUN,
        /** Evidence outside the current configuration (source, scope or connector instance); history only. */
        HISTORICAL_ONLY
    }

    /** Whether a relationship and its endpoints come from one consistency scope (ADR-042 §10). */
    public enum SnapshotRelation {
        /** Same run and one consistency scope (still not atomic for a BRACKETED scope). */
        SAME_SCOPE,
        /** Same run, different consistency scopes: a cross-snapshot join (the relationship is at best UNCERTAIN). */
        DIFFERENT_SCOPES_SAME_RUN,
        /** An endpoint was last observed by another run. */
        DIFFERENT_RUNS,
        /** An endpoint is not published (an unresolved reference). */
        UNRESOLVED
    }

    /** Whether an open run is still making progress (no lifecycle mutation is implied). */
    public enum OpenRunActivity { ACTIVE, POSSIBLY_STALLED }

    /** The rule behind a conclusion. Codes are stable. */
    public enum Reason {
        // Source health
        NEVER_ATTEMPTED("never-attempted"),
        NO_PUBLISHED_RUN("no-published-run"),
        LATEST_PUBLICATION_PARTIAL("latest-publication-partial"),
        LATEST_ATTEMPT_FAILED("latest-attempt-failed"),
        LATEST_ATTEMPT_REJECTED("latest-attempt-rejected"),
        LATEST_ATTEMPT_ABANDONED_STALE("latest-attempt-abandoned-stale"),
        LATEST_ATTEMPT_ABANDONED_EXPLICIT("latest-attempt-abandoned-explicit"),
        LATEST_ATTEMPT_ABANDONED_UNRECORDED("latest-attempt-abandoned-reason-not-recorded"),
        OPEN_RUN_ACTIVE("open-run-active"),
        OPEN_RUN_POSSIBLY_STALLED("open-run-possibly-stalled"),
        RUN_HISTORY_TRUNCATED("run-history-truncated"),
        RUN_ORDER_AMBIGUOUS("run-order-ambiguous"),
        SOURCE_NOT_CONFIGURED("source-not-configured"),
        // Identity confidence
        IDENTITY_NOT_REQUIRED("identity-not-required"),
        NEVER_IDENTIFIED("never-identified"),
        IDENTITY_MISMATCH_WITH_CONFIGURATION("identity-mismatch-with-configuration"),
        IDENTITY_CHANGED_FROM_BINDING("identity-changed-from-binding"),
        TARGET_NOT_IDENTIFIED_SINCE("target-not-identified-since"),
        CONFIGURED_IDENTITY_DIFFERS_FROM_BINDING("configured-identity-differs-from-binding"),
        IDENTITY_CONFIRMATION_STALE("identity-confirmation-stale"),
        LATER_ATTEMPTS_DID_NOT_RECONFIRM("later-attempts-did-not-reconfirm"),
        // Coverage and freshness
        NEVER_OBSERVED("never-observed"),
        EVIDENCE_STALE("evidence-stale"),
        FRESHNESS_UNDETERMINED("freshness-undetermined"),
        OUTSIDE_CONFIGURED_SCOPE("outside-configured-scope"),
        NOT_REQUESTED_BY_LATEST_ATTEMPT("not-requested-by-latest-attempt"),
        LEGACY_ENTRY_WITHOUT_PARTITION("legacy-entry-without-partition"),
        ABSENCE_NOT_ELIGIBLE("absence-not-eligible"),
        UNSUPPORTED_ENTRY("unsupported-entry"),
        // Objects and relationships
        DIFFERENT_CONNECTOR_INSTANCE("different-connector-instance"),
        NEGATIVE_OBSERVATION_NOT_PROOF_OF_DELETION("negative-observation-not-proof-of-deletion"),
        NEGATIVE_OBSERVATION_STALE("negative-observation-stale"),
        NEGATIVE_OBSERVATION_NOT_RENEWED("negative-observation-not-renewed"),
        NOT_OBSERVED_BY_LATEST_EVIDENCE("not-observed-by-latest-evidence"),
        ENTRY_PARTIAL("entry-partial"),
        ENTRY_FUZZY("entry-fuzzy"),
        RUN_OUTCOME_PARTIAL("run-outcome-partial"),
        OBSERVATION_CONCURRENT_CHANGE_POSSIBLE("observation-concurrent-change-possible"),
        OBSERVATION_UNRESOLVED_REFERENCE("observation-unresolved-reference"),
        LATER_ATTEMPT_UNSUCCESSFUL("later-attempt-unsuccessful"),
        IDENTITY_IN_QUESTION("identity-in-question"),
        IDENTITY_NOT_RECENTLY_CONFIRMED("identity-not-recently-confirmed"),
        ENDPOINT_UNRESOLVED("endpoint-unresolved"),
        ENDPOINT_NOT_OBSERVED_IN_COMPLETE_RUN("endpoint-not-observed-in-complete-run"),
        ENDPOINT_NOT_CONTEMPORARY("endpoint-not-contemporary"),
        ENDPOINTS_FROM_DIFFERENT_RUNS("endpoints-from-different-runs"),
        CROSS_CONSISTENCY_SCOPE("cross-consistency-scope");

        private final String code;

        Reason(String code) {
            this.code = code;
        }

        public String code() {
            return code;
        }
    }

    // --- Evidence references ----------------------------------------------------------------------

    /**
     * A reason with the evidence it rests on: the run, if any, and a detail (a rejection reason and
     * basis, an eligibility code, a coverage status), never content read from a source.
     */
    public record Finding(Reason reason, UUID run, String detail) {

        public static final Comparator<Finding> ORDER = Comparator.comparing(Finding::reason)
                .thenComparing(Finding::run, Comparator.nullsFirst(Comparator.naturalOrder()))
                .thenComparing(Finding::detail, Comparator.nullsFirst(Comparator.naturalOrder()));

        public Finding {
            Objects.requireNonNull(reason, "reason");
        }

        public static Finding of(Reason reason) {
            return new Finding(reason, null, null);
        }

        public static Finding of(Reason reason, UUID run) {
            return new Finding(reason, run, null);
        }

        public String code() {
            return reason.code();
        }
    }

    /**
     * A run as evidence: its state and the core's times. Read-plane times are claims. For a REJECTED run,
     * the reason, the basis, the claimed and expected identities are the stored evidence of V6.
     * {@code connectorVersion} is the version the connector gave; {@code null} if it is not known.
     */
    public record RunRef(UUID runId, String status, String outcome, String consistency, String connectorInstance,
            String connectorType, Instant receivedAt, Instant closedAt, Instant lastActivityAt, String closeReason,
            String rejectionBasis, String claimedSourceIdentity, String expectedSourceIdentity, String sourceIdentity,
            Instant startedAtClaim, Instant finishedAtClaim, String connectorVersion) {

        public static RunRef of(ProjectionEvidence.Run run) {
            return new RunRef(run.runId(), run.status(), run.outcome(), run.consistency(), run.connectorInstance(),
                    run.connectorType(), run.receivedAt(), run.closedAt(), run.lastActivityAt(), run.closeReason(),
                    run.rejectionBasis(), run.claimedSourceIdentity(), run.expectedSourceIdentity(), run.sourceIdentity(),
                    run.startedAtClaim(), run.finishedAtClaim(), run.connectorVersion());
        }
    }

    /**
     * The age of evidence. {@code anchor} is the core's receipt of the start of the run that produced it:
     * an observation of the reference runner is made after that instant, so the age is never understated,
     * and a delayed publication never makes old observations look new. {@code intervalEnd} is the run's
     * close: the evidence is about the interval [anchor, intervalEnd], not continuous proof.
     */
    public record Freshness(FreshnessState state, Instant anchor, Instant intervalEnd, Duration age, Duration threshold) {

        public Freshness {
            Objects.requireNonNull(state, "state");
            Objects.requireNonNull(threshold, "threshold");
        }
    }

    // --- States -----------------------------------------------------------------------------------

    /** An open run: an attempt without a result. It neither confirms nor contradicts the published state. */
    public record OpenRun(RunRef run, OpenRunActivity activity, Duration idleFor, Duration idleLimit) {
    }

    /**
     * The projected state of one source (ADR-042 §4). {@code limitations} are the standing limits of the
     * connector type's evidence (for example, a directory bracket is not an atomic snapshot), the same for
     * every run. {@code unsuccessfulSinceLatestPublished} lists at most a bounded number of the most recent
     * such runs (a presentation); {@code unsuccessfulSinceLatestPublishedCount} counts all of them, and no
     * conclusion depends on the bound (ADR-042 §4, M1.4b review R02).
     */
    public record SourceState(String source, boolean configured, String connectorInstance, String connectorType,
            List<EntryKey> configuredBoundary, String configuredIdentity, String boundIdentity, RunRef latestAttempt,
            RunRef latestClosedAttempt, RunRef latestPublished, RunRef latestComplete, OpenRun openRun,
            List<RunRef> unsuccessfulSinceLatestPublished, long unsuccessfulSinceLatestPublishedCount,
            boolean runHistoryTruncated, DiscoveryHealth health,
            List<Finding> healthFindings, IdentityConfidence identityConfidence, List<Finding> identityFindings,
            RunRef latestIdentityConfirmation, Freshness freshness, List<String> limitations, String epoch) {

        public SourceState {
            limitations = List.copyOf(limitations);
            configuredBoundary = List.copyOf(configuredBoundary);
            unsuccessfulSinceLatestPublished = List.copyOf(unsuccessfulSinceLatestPublished);
            healthFindings = List.copyOf(healthFindings);
            identityFindings = List.copyOf(identityFindings);
        }
    }

    /** A coverage entry's latest record of one kind, with the run's outcome and mode. */
    public record EntryCoverage(RunRef run, String status, String consistency) {
    }

    /**
     * The consistency scope of the latest coverage of an entry (ADR-042 §8, amendment of M2-1): the run that
     * recorded it and, within that run, the scope the entry was read in. Two entries of a source were read under
     * one consistency claim if and only if their scopes are equal. {@code key} is opaque: compare it, never
     * parse it. Equal scopes are still not an atomic snapshot where the claim itself is only bracketed.
     */
    public record EvidenceScope(UUID runId, String key) {

        public EvidenceScope {
            Objects.requireNonNull(runId, "run id");
            Objects.requireNonNull(key, "key");
        }
    }

    /**
     * The projected state of one coverage entry (ADR-042 §7). Requested and observed coverage are kept apart.
     * {@code scope} is the consistency scope of {@code latestCoverage}, and {@code null} without one.
     */
    public record CoverageEntryState(EntryKey entry, boolean inConfiguredScope, Boolean requestedByLatestAttempt,
            EntryResult latestResult, RunRef latestAttempt, EntryCoverage latestCoverage, EntryCoverage latestPositive,
            EntryCoverage latestEligibleForAbsence, String latestPositiveEligibility, Freshness freshness,
            List<Finding> findings, EvidenceScope scope) {

        public CoverageEntryState {
            Objects.requireNonNull(entry, "entry");
            Objects.requireNonNull(latestResult, "latest result");
            findings = List.copyOf(findings);
        }
    }

    /** The current fact version of an object: the facts and where they were first recorded. */
    public record FactVersion(int version, UUID runId, UUID observationId, Instant recordedAt, Map<String, String> facts) {

        public FactVersion {
            facts = facts == null ? Map.of() : Map.copyOf(facts);
        }
    }

    /**
     * The latest positive observation of an object or relationship. {@code connectorVersion} is the version of the
     * connector that made it; {@code null} if it is not known, which a consumer that needs it takes as too old.
     */
    public record LatestObservation(UUID runId, UUID observationId, Instant runReceivedAt, Instant observedAtClaim,
            List<String> uncertainties, String connectorVersion) {

        /** An observation of a connector whose version is not known. */
        public LatestObservation(UUID runId, UUID observationId, Instant runReceivedAt, Instant observedAtClaim, List<String> uncertainties) {
            this(runId, observationId, runReceivedAt, observedAtClaim, uncertainties, null);
        }

        public LatestObservation {
            uncertainties = List.copyOf(uncertainties);
        }
    }

    /**
     * The item's own evidence (ADR-042 §9, M1.4b review R01): the age of its latest positive observation
     * (anchored on that run's receipt), that run's coverage of the item's entry (status and consistency:
     * the consistency of the item's own observation; {@code null} before V3), and, for an item not observed
     * in a complete run, the run that recorded the negative observation and its age. A later run that
     * covered the entry gives none of these a newer date or another consistency: a historical positive or
     * negative observation stays as old as the run that recorded it.
     */
    public record ItemEvidence(Freshness positiveFreshness, String positiveEntryStatus, String positiveConsistency,
            UUID negativeObservationRun, Freshness negativeFreshness) {
    }

    /**
     * What the item's entry's coverage says (ADR-042 §7 and §9, M1.4b review R01): the latest result of an
     * attempt on the entry, the latest positive coverage of the entry (its run, age and consistency), and
     * whether that coverage is later than the item's own evidence. It qualifies the item; it never dates
     * the item or stands for the consistency of the item's own observation.
     */
    public record CoveringEvidence(EntryResult latestResult, UUID latestPositiveRun, Freshness freshness,
            String consistency, boolean laterThanItemEvidence) {

        public CoveringEvidence {
            Objects.requireNonNull(latestResult, "latest result");
        }
    }

    /** The projected state of one published object (ADR-042 §9). */
    public record ObjectState(String source, String type, String nativeId, String partition, Applicability applicability,
            List<Finding> findings, String presence, FactVersion applicableVersion, LatestObservation latestObservation,
            UUID firstRunId, Instant firstObservedAtClaim, ItemEvidence evidence, CoveringEvidence coverage,
            IdentityConfidence identityConfidence) {

        public ObjectState {
            findings = List.copyOf(findings);
        }
    }

    /** One end of a relationship: the published object it names, or an unresolved reference. */
    public record EndpointState(String type, String nativeId, boolean resolved, Applicability applicability,
            String partition, UUID lastRunId) {
    }

    /** The projected state of one published relationship (ADR-042 §10). */
    public record RelationshipState(String source, String type, EndpointState from, EndpointState to, String partition,
            Applicability applicability, List<Finding> findings, String presence, LatestObservation latestObservation,
            UUID firstRunId, Instant firstObservedAtClaim, ItemEvidence evidence, CoveringEvidence coverage,
            SnapshotRelation snapshot, IdentityConfidence identityConfidence) {

        public RelationshipState {
            findings = List.copyOf(findings);
        }
    }

    /**
     * The context of one evaluation (ADR-042 §11): the core's time, and per source an epoch, a digest over
     * its closed runs (their number and latest close) and its configuration. Objects, relationships and
     * coverage entries depend only on closed runs, the published inventory (written only by a publication,
     * which closes a run), the configuration and the evaluation time; never on open runs, their activity or
     * the bound on listed runs. So a later read at the same evaluation time with the same epoch evaluates
     * the same evidence and gives the same items. Source health and open-run activity also depend on open
     * runs and are not covered by the epoch. The epoch is not a database snapshot: it detects a change of
     * the evidence between two reads, it does not make two reads one.
     */
    public record EvaluationContext(Instant evaluatedAt, String configurationDigest, Map<String, String> epochs) {

        public EvaluationContext {
            Objects.requireNonNull(evaluatedAt, "evaluated at");
            epochs = Map.copyOf(epochs);
        }
    }
}
