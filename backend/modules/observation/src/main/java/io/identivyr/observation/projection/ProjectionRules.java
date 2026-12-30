package io.identivyr.observation.projection;

import io.identivyr.observation.ConsistencyClass;
import io.identivyr.observation.Coverage;
import io.identivyr.observation.CoverageStatus;
import io.identivyr.observation.DiscoveryMode;
import io.identivyr.observation.NegativeObservationPolicy;
import io.identivyr.observation.NegativeObservationPolicy.Eligibility;
import io.identivyr.observation.ObjectType;
import io.identivyr.observation.ObservedType;
import io.identivyr.observation.Partition;
import io.identivyr.observation.RelationshipType;
import io.identivyr.observation.RunOutcome;
import io.identivyr.observation.projection.Projection.Applicability;
import io.identivyr.observation.projection.Projection.CoverageEntryState;
import io.identivyr.observation.projection.Projection.CoveringEvidence;
import io.identivyr.observation.projection.Projection.DiscoveryHealth;
import io.identivyr.observation.projection.Projection.EndpointState;
import io.identivyr.observation.projection.Projection.EntryCoverage;
import io.identivyr.observation.projection.Projection.EntryResult;
import io.identivyr.observation.projection.Projection.FactVersion;
import io.identivyr.observation.projection.Projection.Finding;
import io.identivyr.observation.projection.Projection.Freshness;
import io.identivyr.observation.projection.Projection.FreshnessState;
import io.identivyr.observation.projection.Projection.IdentityConfidence;
import io.identivyr.observation.projection.Projection.ItemEvidence;
import io.identivyr.observation.projection.Projection.LatestObservation;
import io.identivyr.observation.projection.Projection.ObjectState;
import io.identivyr.observation.projection.Projection.OpenRun;
import io.identivyr.observation.projection.Projection.OpenRunActivity;
import io.identivyr.observation.projection.Projection.Reason;
import io.identivyr.observation.projection.Projection.RelationshipState;
import io.identivyr.observation.projection.Projection.RunRef;
import io.identivyr.observation.projection.Projection.SnapshotRelation;
import io.identivyr.observation.projection.Projection.SourceState;
import io.identivyr.observation.projection.ProjectionEvidence.EntryHistory;
import io.identivyr.observation.projection.ProjectionEvidence.EntryKey;
import io.identivyr.observation.projection.ProjectionEvidence.ItemRuns;
import io.identivyr.observation.projection.ProjectionEvidence.Kind;
import io.identivyr.observation.projection.ProjectionEvidence.ObjectRecord;
import io.identivyr.observation.projection.ProjectionEvidence.RelationshipRecord;
import io.identivyr.observation.projection.ProjectionEvidence.Run;
import io.identivyr.observation.projection.ProjectionEvidence.Source;
import io.identivyr.observation.projection.ProjectionEvidence.SourceConfiguration;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.UUID;

/**
 * The interpretation rules of the current-state projection (M1.4b, ADR-042). Pure functions of the
 * stored evidence, the configuration and the evaluation time: the same inputs give the same result,
 * and nothing here reads a clock, a database or a request.
 *
 * <p>The rules never conclude more than the evidence supports. In particular:
 *
 * <ul>
 *   <li>absence is concluded only where the store recorded a negative observation, under the
 *       unchanged {@link NegativeObservationPolicy}; the projection adds no negative inference;
 *   <li>a past success is not evidence that nothing changed since; an unsuccessful later attempt
 *       qualifies earlier evidence but never removes or confirms it;
 *   <li>an open run neither confirms nor contradicts the published state;
 *   <li>a rejected run's claimed identity is a claim; {@code SOURCE_IDENTITY_ABSENT} is not evidence of
 *       a changed target;
 *   <li>only runs started and delivered by an authorized read plane exist in the evidence, so
 *       unauthenticated or unauthorized requests cannot influence any conclusion.
 * </ul>
 */
public final class ProjectionRules {

    /**
     * At most this many unsuccessful attempts are listed per source (a presentation; they are also bounded
     * by the loader's recent runs). Their number is always given in full.
     */
    public static final int MAX_LISTED_ATTEMPTS = 20;

    private ProjectionRules() {
    }

    // --- Sources ----------------------------------------------------------------------------------

    /** The projected state of a source. {@code epoch} is the loader's digest of its closed runs and configuration. */
    public static SourceState source(Source s, Instant at, String epoch) {
        SourceConfiguration config = s.effective();
        // Every conclusion rests on evidence selected from the whole history; the recent runs only list (R02).
        Run open = s.openRun().orElse(null);
        Run latestClosed = s.latestClosed().orElse(null);
        Run latestAttempt = open == null ? latestClosed
                : latestClosed == null || Run.NEWEST_FIRST.compare(open, latestClosed) <= 0 ? open : latestClosed;
        Run latestPublished = s.latestPublished().orElse(null);

        List<Run> unsuccessful = new ArrayList<>();
        for (Run r : s.recentRuns()) {
            if (!r.open() && !r.published() && (latestPublished == null || r.notBefore(latestPublished))
                    && unsuccessful.size() < MAX_LISTED_ATTEMPTS) {
                unsuccessful.add(r);
            }
        }

        TreeSet<Finding> health = new TreeSet<>(Finding.ORDER);
        OpenRun openRun = null;
        if (open != null) {
            Duration idle = nonNegative(Duration.between(open.lastActivityAt(), at));
            OpenRunActivity activity = idle.compareTo(config.openRunIdleLimit()) > 0
                    ? OpenRunActivity.POSSIBLY_STALLED
                    : OpenRunActivity.ACTIVE;
            openRun = new OpenRun(RunRef.of(open), activity, idle, config.openRunIdleLimit());
            health.add(Finding.of(activity == OpenRunActivity.ACTIVE ? Reason.OPEN_RUN_ACTIVE : Reason.OPEN_RUN_POSSIBLY_STALLED,
                    open.runId()));
        }
        DiscoveryHealth state;
        if (latestAttempt == null) {
            state = DiscoveryHealth.NEVER_ATTEMPTED;
            health.add(Finding.of(Reason.NEVER_ATTEMPTED));
        } else if (openRun != null && openRun.activity() == OpenRunActivity.POSSIBLY_STALLED) {
            state = DiscoveryHealth.STALLED;
            if (latestPublished == null) {
                health.add(Finding.of(Reason.NO_PUBLISHED_RUN));
            }
        } else if (latestClosed == null) {
            state = DiscoveryHealth.NO_SUCCESSFUL_RUN;
            health.add(Finding.of(Reason.NO_PUBLISHED_RUN));
        } else if (latestClosed.published()) {
            boolean complete = "COMPLETE".equals(latestClosed.outcome());
            state = complete ? DiscoveryHealth.SUCCEEDING : DiscoveryHealth.PARTIALLY_SUCCEEDING;
            if (!complete) {
                health.add(Finding.of(Reason.LATEST_PUBLICATION_PARTIAL, latestClosed.runId()));
            }
        } else {
            state = latestPublished == null ? DiscoveryHealth.NO_SUCCESSFUL_RUN : DiscoveryHealth.FAILING;
            if (latestPublished == null) {
                health.add(Finding.of(Reason.NO_PUBLISHED_RUN));
            }
            health.add(unsuccessfulFinding(latestClosed));
        }
        if (s.runsTruncated() || s.unsuccessfulSinceLatestPublished() > unsuccessful.size()) {
            health.add(Finding.of(Reason.RUN_HISTORY_TRUNCATED)); // a presentation limit; no conclusion depends on it
        }
        if (s.runOrderAmbiguous()) {
            health.add(Finding.of(Reason.RUN_ORDER_AMBIGUOUS));
        }
        if (s.configuration().isEmpty()) {
            health.add(Finding.of(Reason.SOURCE_NOT_CONFIGURED));
        }

        IdentityAssessment identity = identity(s, at);
        Freshness freshness = freshness(latestPublished, at, config.freshnessThreshold());
        return new SourceState(s.source(), s.configuration().isPresent(), config.connectorInstance(),
                config.connectorType(),
                s.configuration().map(c -> sorted(c.granted())).orElse(List.of()),
                s.configuration().flatMap(SourceConfiguration::pinnedIdentity).orElse(null),
                s.bindingRun().map(Run::sourceIdentity).orElse(null),
                ref(latestAttempt), ref(latestClosed), ref(latestPublished), ref(s.latestComplete().orElse(null)), openRun,
                unsuccessful.stream().map(RunRef::of).toList(), s.unsuccessfulSinceLatestPublished(), s.runsTruncated(), state,
                List.copyOf(health),
                identity.confidence, identity.findings, ref(s.latestIdentityConfirmation().orElse(null)), freshness,
                config.limitations(), epoch);
    }

    private static Finding unsuccessfulFinding(Run r) {
        return switch (r.status()) {
            case "FAILED" -> Finding.of(Reason.LATEST_ATTEMPT_FAILED, r.runId());
            case "REJECTED" -> new Finding(Reason.LATEST_ATTEMPT_REJECTED, r.runId(), r.rejectionDetail());
            default -> {
                if ("EXPLICIT".equals(r.closeReason())) {
                    yield Finding.of(Reason.LATEST_ATTEMPT_ABANDONED_EXPLICIT, r.runId());
                }
                if ("STALE".equals(r.closeReason())) {
                    yield Finding.of(Reason.LATEST_ATTEMPT_ABANDONED_STALE, r.runId());
                }
                yield Finding.of(Reason.LATEST_ATTEMPT_ABANDONED_UNRECORDED, r.runId());
            }
        };
    }

    private record IdentityAssessment(IdentityConfidence confidence, List<Finding> findings) {
    }

    /**
     * Identity confidence (ADR-042 §6). Evaluated against the latest confirmation: the latest accepted
     * completion (published or failed) that reported the bound identity. A failed run is identity evidence
     * only: the store compared its identity with the pin and the binding before accepting it, but it
     * refreshes no object, relationship or coverage (D5). Rejections before the confirmation are superseded
     * by it; refusals of the identity after it are evidence against it, by their stored reason and basis,
     * never by the policy in force now. A run refused for another reason (V8) is an attempt that did not
     * confirm the identity again, like an abandoned one. A later accepted run of the same identity restores confidence by becoming the
     * confirmation. The decisive evidence (the latest conflicting rejection since the confirmation, the
     * number of closed runs since it, whether any identity was ever refused) is selected from the whole history;
     * the recent runs only add findings for the runs they list (M1.4b review, R02).
     */
    private static IdentityAssessment identity(Source s, Instant at) {
        SourceConfiguration config = s.effective();
        Optional<String> pin = s.configuration().flatMap(SourceConfiguration::pinnedIdentity);
        Optional<String> bound = s.bindingRun().map(Run::sourceIdentity);
        Run confirmation = s.latestIdentityConfirmation().orElse(null);
        ProjectionEvidence.IdentityEvidence evidence = s.identityEvidence();
        TreeSet<Finding> findings = new TreeSet<>(Finding.ORDER);
        if (!config.identityRequired() && pin.isEmpty() && bound.isEmpty() && confirmation == null
                && !evidence.identityRejectionsRecorded()) {
            return new IdentityAssessment(IdentityConfidence.NOT_APPLICABLE, List.of(Finding.of(Reason.IDENTITY_NOT_REQUIRED)));
        }
        int listed = 0;
        for (Run r : s.recentRuns()) {
            if (r.open() || (confirmation != null && !r.notBefore(confirmation))) {
                continue;
            }
            listed++;
            findings.add(identityFinding(r));
        }
        if (evidence.closedRunsSinceConfirmation() > listed) {
            findings.add(new Finding(Reason.RUN_HISTORY_TRUNCATED, null, "closed-runs-since-confirmation="
                    + evidence.closedRunsSinceConfirmation()));
            if (listed == 0) {
                findings.add(new Finding(Reason.LATER_ATTEMPTS_DID_NOT_RECONFIRM, null,
                        String.valueOf(evidence.closedRunsSinceConfirmation())));
            }
        }
        evidence.latestConflict().ifPresent(r -> findings.add(identityFinding(r)));
        boolean configConflict = pin.isPresent() && bound.isPresent() && !pin.get().equals(bound.get());
        if (configConflict) {
            findings.add(Finding.of(Reason.CONFIGURED_IDENTITY_DIFFERS_FROM_BINDING, s.bindingRun().get().runId()));
        }
        if (evidence.latestConflict().isPresent()) {
            Run latest = evidence.latestConflict().get();
            IdentityConfidence c = latest.closeReason().equals("SOURCE_IDENTITY_MISMATCH")
                    ? IdentityConfidence.CONFLICTS_WITH_CONFIGURATION
                    : IdentityConfidence.CONFLICTS_WITH_BINDING;
            return new IdentityAssessment(c, List.copyOf(findings));
        }
        if (configConflict) {
            return new IdentityAssessment(IdentityConfidence.CONFIGURATION_CONFLICTS_WITH_BINDING, List.copyOf(findings));
        }
        if (confirmation == null) {
            findings.add(Finding.of(Reason.NEVER_IDENTIFIED));
            return new IdentityAssessment(IdentityConfidence.UNIDENTIFIED, List.copyOf(findings));
        }
        Freshness age = freshness(confirmation, at, config.freshnessThreshold());
        if (age.state() != FreshnessState.FRESH) {
            findings.add(Finding.of(Reason.IDENTITY_CONFIRMATION_STALE, confirmation.runId()));
        }
        boolean recent = evidence.closedRunsSinceConfirmation() == 0 && age.state() == FreshnessState.FRESH;
        return new IdentityAssessment(recent ? IdentityConfidence.CONFIRMED : IdentityConfidence.NOT_RECENTLY_CONFIRMED,
                List.copyOf(findings));
    }

    /** What one closed run since the confirmation says about the identity, by its stored reason and basis. */
    private static Finding identityFinding(Run r) {
        if (!r.status().equals("REJECTED")) {
            return Finding.of(Reason.LATER_ATTEMPTS_DID_NOT_RECONFIRM, r.runId());
        }
        String detail = r.rejectionDetail();
        if (!r.identityRejected()) {
            return new Finding(Reason.LATER_ATTEMPTS_DID_NOT_RECONFIRM, r.runId(), detail);
        }
        return switch (r.closeReason()) {
            case "SOURCE_IDENTITY_MISMATCH" -> new Finding(Reason.IDENTITY_MISMATCH_WITH_CONFIGURATION, r.runId(), detail);
            case "SOURCE_IDENTITY_CHANGED" -> new Finding(Reason.IDENTITY_CHANGED_FROM_BINDING, r.runId(), detail);
            default -> new Finding(Reason.TARGET_NOT_IDENTIFIED_SINCE, r.runId(), detail);
        };
    }

    // --- Coverage entries ---------------------------------------------------------------------------

    /**
     * The state of every entry of the source: those the configuration grants and those any recorded run
     * covered, in deterministic order.
     */
    public static Map<EntryKey, CoverageEntryState> coverage(Source s, Instant at) {
        SourceConfiguration config = s.effective();
        Set<EntryKey> keys = new TreeSet<>(s.entries().keySet());
        s.configuration().ifPresent(c -> keys.addAll(c.granted()));
        Run latestClosed = s.latestClosed().orElse(null);
        Map<EntryKey, CoverageEntryState> result = new TreeMap<>();
        for (EntryKey key : keys) {
            EntryHistory history = s.entries().getOrDefault(key, EntryHistory.none(key));
            result.put(key, entry(s, config, key, history, latestClosed, at));
        }
        return Collections.unmodifiableMap(result);
    }

    private static CoverageEntryState entry(Source s, SourceConfiguration config, EntryKey key, EntryHistory history,
            Run latestClosed, Instant at) {
        boolean configured = s.configuration().isPresent();
        boolean inScope = configured && s.configuration().get().granted().contains(key);
        Boolean requestedByLatest = latestClosed == null ? null : requests(latestClosed, key);

        // The latest closed run that requested the entry, from the whole history (R02); a run that reported
        // coverage requested it, so only a pre-V3 covering run (no boundary) can be later.
        Run attempt = history.latestRequestingAttempt().orElse(null);
        ProjectionEvidence.Coverage covering = history.latestCovering().orElse(null);
        if (covering != null && (attempt == null || Run.NEWEST_FIRST.compare(covering.run(), attempt) < 0)) {
            attempt = covering.run();
        }

        EntryResult result;
        if (attempt == null) {
            result = EntryResult.NEVER_ATTEMPTED;
        } else {
            result = switch (attempt.status()) {
                case "PUBLISHED" -> {
                    ProjectionEvidence.Coverage c = covering != null && covering.run().runId().equals(attempt.runId())
                            ? covering
                            : null;
                    if (c == null) {
                        yield EntryResult.FAILED; // a published run that did not report the entry claims nothing about it
                    }
                    yield switch (c.status()) {
                        case "COMPLETE" -> eligibility(key, c) == Eligibility.ELIGIBLE
                                ? EntryResult.COMPLETE_ELIGIBLE
                                : EntryResult.COMPLETE_NOT_ELIGIBLE;
                        case "PARTIAL" -> EntryResult.PARTIAL;
                        case "UNSUPPORTED" -> EntryResult.UNSUPPORTED;
                        default -> EntryResult.FAILED;
                    };
                }
                case "FAILED" -> EntryResult.FAILED_RUN;
                case "REJECTED" -> EntryResult.REJECTED_RUN;
                default -> EntryResult.ABANDONED_RUN;
            };
        }

        ProjectionEvidence.Coverage positive = history.latestPositive().orElse(null);
        ProjectionEvidence.Coverage eligible = history.latestCompleteCandidate()
                .filter(c -> eligibility(key, c) == Eligibility.ELIGIBLE).orElse(null);
        String positiveEligibility = positive == null ? null : eligibilityCode(key, positive);
        Freshness freshness = freshness(positive == null ? null : positive.run(), at, config.freshnessThreshold());

        TreeSet<Finding> findings = new TreeSet<>(Finding.ORDER);
        if (!configured) {
            findings.add(Finding.of(Reason.SOURCE_NOT_CONFIGURED));
        } else if (!inScope) {
            findings.add(Finding.of(Reason.OUTSIDE_CONFIGURED_SCOPE));
        }
        if (key.legacy()) {
            findings.add(Finding.of(Reason.LEGACY_ENTRY_WITHOUT_PARTITION));
        }
        if (inScope && Boolean.FALSE.equals(requestedByLatest)) {
            findings.add(Finding.of(Reason.NOT_REQUESTED_BY_LATEST_ATTEMPT, latestClosed.runId()));
        }
        if (result == EntryResult.UNSUPPORTED) {
            findings.add(Finding.of(Reason.UNSUPPORTED_ENTRY, attempt.runId()));
        }
        if (result != EntryResult.COMPLETE_ELIGIBLE && result != EntryResult.NEVER_ATTEMPTED) {
            String detail = result == EntryResult.COMPLETE_NOT_ELIGIBLE ? eligibilityCode(key, covering) : result.name();
            findings.add(new Finding(Reason.ABSENCE_NOT_ELIGIBLE, attempt.runId(), detail));
        }
        if (attempt != null && positive != null && !attempt.runId().equals(positive.run().runId()) && unsuccessful(result)) {
            findings.add(new Finding(Reason.LATER_ATTEMPT_UNSUCCESSFUL, attempt.runId(), result.name()));
        }
        freshnessFinding(freshness).ifPresent(findings::add);
        // Runs that covered the entry at the same receipt and close time as its latest covering run: their
        // order is ambiguous, none of them is the later one (R02), so each is named.
        for (UUID tied : history.tiedAtLatestCovering()) {
            findings.add(Finding.of(Reason.RUN_ORDER_AMBIGUOUS, tied));
        }

        return new CoverageEntryState(key, inScope, requestedByLatest, result, ref(attempt),
                entryCoverage(covering), entryCoverage(positive), entryCoverage(eligible), positiveEligibility, freshness,
                List.copyOf(findings), covering == null ? null : new Projection.EvidenceScope(covering.run().runId(),
                        scopeKey(config.consistencyScope(), key.partition(), key.kind(), key.type())));
    }

    private static boolean unsuccessful(EntryResult result) {
        return switch (result) {
            case FAILED, UNSUPPORTED, FAILED_RUN, REJECTED_RUN, ABANDONED_RUN -> true;
            default -> false;
        };
    }

    /** A run requested an entry if its boundary names it; runs before V3 requested no partitioned entry. */
    private static boolean requests(Run run, EntryKey key) {
        return !key.legacy() && run.hasBoundary() && run.requested().contains(key);
    }

    /**
     * The negative-observation eligibility of an entry's coverage, decided by the accepted
     * {@link NegativeObservationPolicy} alone. Entries before V3 are equivalent to no run.
     */
    static Eligibility eligibility(EntryKey key, ProjectionEvidence.Coverage c) {
        if (key.legacy() || c.consistency() == null || c.run().mode() == null || c.run().outcome() == null) {
            return Eligibility.INCOMPLETE_RUN;
        }
        if (!c.run().published()) {
            return Eligibility.INCOMPLETE_RUN;
        }
        ObservedType type = key.kind() == Kind.OBJECT ? new ObjectType(key.type()) : new RelationshipType(key.type());
        CoverageStatus status = CoverageStatus.valueOf(c.status());
        ConsistencyClass consistency = ConsistencyClass.valueOf(c.consistency());
        Coverage coverage = new Coverage(new Partition(key.partition()), type, status, consistency, 0, 0);
        return NegativeObservationPolicy.assess(DiscoveryMode.valueOf(c.run().mode()), RunOutcome.valueOf(c.run().outcome()),
                coverage);
    }

    private static String eligibilityCode(EntryKey key, ProjectionEvidence.Coverage c) {
        if (c == null) {
            return null;
        }
        return key.legacy() ? "legacy-entry" : eligibility(key, c).code();
    }

    // --- Objects ------------------------------------------------------------------------------------

    /**
     * The projected state of one published object, evaluated at {@code at}. Its age and the consistency of
     * its observation are its own (the run that last observed it, or that recorded its negative
     * observation); the coverage of its entry by later runs qualifies it, never dates it (M1.4b review, R01).
     */
    public static ObjectState object(Source s, SourceState source, Map<EntryKey, CoverageEntryState> entries, ObjectRecord o,
            Instant at) {
        return new Evaluation(s, source, entries, at).object(o);
    }

    /**
     * The rules over one source at one time. What the items of one entry and one run have in common is the same for each of
     * them, so it is evaluated once and shared: the states are equal to those evaluated one by one.
     */
    public static final class Evaluation {

        /** Everything {@link #item} and {@link #assess} depend on, beside the source and the time. */
        private record Common(EntryKey key, boolean observed, UUID presenceRunId, UUID lastRunId, Set<String> uncertainties,
                String instance, String type, ItemRuns runs) {
        }

        private record Assessed(Item item, Assessment assessment, List<String> uncertainties) {
        }

        /** Runs and entries are few. A history with more combinations than this is evaluated as if nothing were shared. */
        private static final int MOST = 50_000;

        private final Source s;
        private final SourceState source;
        private final Map<EntryKey, CoverageEntryState> entries;
        private final Instant at;
        private final Map<Common, Assessed> assessed = new HashMap<>();
        private final Map<List<Finding>, List<Finding>> findings = new HashMap<>();

        public Evaluation(Source s, SourceState source, Map<EntryKey, CoverageEntryState> entries, Instant at) {
            this.s = s;
            this.source = source;
            this.entries = entries;
            this.at = at;
        }

        private Assessed assessed(Common c) {
            Assessed known = assessed.get(c);
            if (known == null) {
                CoverageEntryState entry = entries.get(c.key);
                Item item = item(c.key, c.observed, c.presenceRunId, c.lastRunId, c.uncertainties, c.instance, c.type, c.runs, entry, at, s.effective());
                known = new Assessed(item, assess(source, entry, item), sortedNames(c.uncertainties));
                if (assessed.size() < MOST) {
                    assessed.put(c, known);
                }
            }
            return known;
        }

        /** The findings of a relationship also depend on its ends: they are few different ones, each many times. */
        private List<Finding> same(List<Finding> all) {
            List<Finding> known = findings.size() < MOST ? findings.putIfAbsent(all, all) : findings.get(all);
            return known == null ? all : known;
        }

        public ObjectState object(ObjectRecord o) {
            return ProjectionRules.object(this, o, assessed(new Common(new EntryKey(o.partition(), Kind.OBJECT, o.type()), o.observed(),
                    o.presenceRunId(), o.lastRunId(), o.lastUncertainties(), o.lastRunConnectorInstance(), o.lastRunConnectorType(), o.runs())));
        }

        /** The relationship between two ends as {@link #end} gives them; an end that is not a published object is unresolved. */
        public RelationshipState relationship(RelationshipRecord r, Optional<EndpointState> from, Optional<EndpointState> to) {
            return ProjectionRules.relationship(this, r, assessed(new Common(new EntryKey(r.partition(), Kind.RELATIONSHIP, r.type()), r.observed(),
                    r.presenceRunId(), r.lastRunId(), r.lastUncertainties(), r.lastRunConnectorInstance(), r.lastRunConnectorType(), r.runs())),
                    from.orElseGet(() -> unresolved(r.fromType(), r.fromNativeId())), to.orElseGet(() -> unresolved(r.toType(), r.toNativeId())));
        }

        /** An object as the end of a relationship. */
        public static EndpointState end(ObjectState o) {
            return new EndpointState(o.type(), o.nativeId(), true, o.applicability(), o.partition(), o.latestObservation().runId());
        }

        private static EndpointState unresolved(String type, String nativeId) {
            return new EndpointState(type, nativeId, false, null, null, null);
        }
    }

    private static ObjectState object(Evaluation e, ObjectRecord o, Evaluation.Assessed assessed) {
        Item item = assessed.item;
        Assessment a = assessed.assessment;
        FactVersion version = o.currentVersion() == 0 ? null
                : new FactVersion(o.currentVersion(), o.versionRunId(), o.versionObservationId(), o.versionRecordedAt(), o.facts());
        LatestObservation latest = new LatestObservation(o.lastRunId(), o.lastObservationId(), o.lastRunReceivedAt(),
                o.lastObservedAtClaim(), assessed.uncertainties, o.runs().lastRunConnectorVersion());
        return new ObjectState(e.s.source(), o.type(), o.nativeId(), o.partition(), a.applicability, a.findings, o.presence(),
                version, latest, o.firstRunId(), o.firstObservedAtClaim(), item.evidence, item.covering,
                e.source.identityConfidence());
    }

    // --- Relationships ------------------------------------------------------------------------------

    /**
     * The projected state of one published relationship, with both ends evaluated as
     * objects. As for objects, its age and consistency are those of its own observation (R01).
     */
    private static RelationshipState relationship(Evaluation evaluation, RelationshipRecord r, Evaluation.Assessed assessed, EndpointState from,
            EndpointState to) {
        Item item = assessed.item;
        Assessment own = assessed.assessment;
        SnapshotRelation snapshot = snapshot(evaluation.s.effective().consistencyScope(), r, from, to);

        Applicability applicability = own.applicability;
        TreeSet<Finding> findings = new TreeSet<>(Finding.ORDER);
        findings.addAll(own.findings);
        if (applicability == Applicability.CONTEMPORARY || applicability == Applicability.UNCERTAIN) {
            boolean uncertain = applicability == Applicability.UNCERTAIN;
            boolean unknown = false;
            for (EndpointState e : List.of(from, to)) {
                if (!e.resolved()) {
                    findings.add(new Finding(Reason.ENDPOINT_UNRESOLVED, null, e.type()));
                    uncertain = true;
                } else if (e.applicability() == Applicability.NOT_OBSERVED_IN_COMPLETE_RUN) {
                    findings.add(new Finding(Reason.ENDPOINT_NOT_OBSERVED_IN_COMPLETE_RUN, e.lastRunId(), e.type()));
                    unknown = true;
                } else if (e.applicability() != Applicability.CONTEMPORARY) {
                    findings.add(new Finding(Reason.ENDPOINT_NOT_CONTEMPORARY, e.lastRunId(),
                            e.type() + ":" + e.applicability().name()));
                    uncertain = true;
                }
            }
            if (snapshot == SnapshotRelation.DIFFERENT_RUNS) {
                findings.add(Finding.of(Reason.ENDPOINTS_FROM_DIFFERENT_RUNS));
                uncertain = true;
            } else if (snapshot == SnapshotRelation.DIFFERENT_SCOPES_SAME_RUN) {
                // Same run, but the endpoints were read under other consistency claims than the relationship
                // (another transaction, list or partition): a join of two reads, never one snapshot.
                findings.add(Finding.of(Reason.CROSS_CONSISTENCY_SCOPE, r.lastRunId()));
                uncertain = true;
            }
            applicability = unknown ? Applicability.UNKNOWN : uncertain ? Applicability.UNCERTAIN : Applicability.CONTEMPORARY;
        }
        LatestObservation latest = new LatestObservation(r.lastRunId(), r.lastObservationId(), r.lastRunReceivedAt(),
                r.lastObservedAtClaim(), assessed.uncertainties, r.runs().lastRunConnectorVersion());
        return new RelationshipState(evaluation.s.source(), r.type(), from, to, r.partition(), applicability, evaluation.same(List.copyOf(findings)),
                r.presence(), latest, r.firstRunId(), r.firstObservedAtClaim(), item.evidence, item.covering, snapshot,
                evaluation.source.identityConfidence());
    }

    private static SnapshotRelation snapshot(ConsistencyScope scope, RelationshipRecord r, EndpointState from, EndpointState to) {
        if (!from.resolved() || !to.resolved()) {
            return SnapshotRelation.UNRESOLVED;
        }
        if (!r.lastRunId().equals(from.lastRunId()) || !r.lastRunId().equals(to.lastRunId())) {
            return SnapshotRelation.DIFFERENT_RUNS;
        }
        String own = scopeKey(scope, r.partition(), Kind.RELATIONSHIP, r.type());
        boolean same = own.equals(scopeKey(scope, from.partition(), Kind.OBJECT, from.type()))
                && own.equals(scopeKey(scope, to.partition(), Kind.OBJECT, to.type()));
        return same ? SnapshotRelation.SAME_SCOPE : SnapshotRelation.DIFFERENT_SCOPES_SAME_RUN;
    }

    /** The consistency scope an entry belongs to, within one run. */
    static String scopeKey(ConsistencyScope scope, String partition, Kind kind, String type) {
        String p = partition == null ? "legacy" : partition;
        return switch (scope) {
            case RUN -> "run";
            case ENTRY -> p + "|" + kind + "|" + type;
            case DATABASE -> {
                if (p.startsWith("database:")) {
                    yield "database:" + p.substring("database:".length());
                }
                if (p.startsWith("schema:")) {
                    String rest = p.substring("schema:".length());
                    yield "database:" + rest.substring(0, rest.indexOf('.'));
                }
                yield p;
            }
        };
    }

    // --- The shared assessment of one object or relationship ----------------------------------------

    private record Item(EntryKey key, boolean observed, UUID presenceRunId, UUID lastRunId, Set<String> uncertainties,
            String lastRunConnectorInstance, String lastRunConnectorType, ItemEvidence evidence, CoveringEvidence covering) {
    }

    /**
     * The item with its own evidence and the evidence about its entry, kept apart (R01): the item's age is
     * that of the run that last observed it (or, for a negative observation, of the run that recorded it);
     * its observation's consistency is that run's coverage of the entry.
     */
    private static Item item(EntryKey key, boolean observed, UUID presenceRunId, UUID lastRunId, Set<String> uncertainties,
            String instance, String type, ItemRuns runs, CoverageEntryState entry, Instant at, SourceConfiguration config) {
        Duration threshold = config.freshnessThreshold();
        Freshness positive = freshness(runs.lastRunReceivedAt(), runs.lastRunClosedAt(), at, threshold);
        Freshness negative = observed ? null : freshness(runs.presenceRunReceivedAt(), runs.presenceRunClosedAt(), at, threshold);
        ItemEvidence evidence = new ItemEvidence(positive, runs.lastRunEntryStatus(), runs.lastRunEntryConsistency(),
                observed ? null : presenceRunId, negative);
        UUID ownRun = observed ? lastRunId : presenceRunId;
        EntryCoverage latestPositive = entry == null ? null : entry.latestPositive();
        CoveringEvidence covering = new CoveringEvidence(entry == null ? EntryResult.NEVER_ATTEMPTED : entry.latestResult(),
                latestPositive == null ? null : latestPositive.run().runId(), entry == null ? null : entry.freshness(),
                latestPositive == null ? null : latestPositive.consistency(),
                latestPositive != null && !latestPositive.run().runId().equals(ownRun) && !tiedAtLatest(entry, ownRun));
        return new Item(key, observed, presenceRunId, lastRunId, uncertainties, instance, type, evidence, covering);
    }

    /** Whether the run is one of the entry's tied latest covering runs (an ambiguous order, R02). */
    private static boolean tiedAtLatest(CoverageEntryState entry, UUID run) {
        return entry != null && run != null && entry.findings().stream()
                .anyMatch(x -> x.reason() == Reason.RUN_ORDER_AMBIGUOUS && run.equals(x.run()));
    }

    private record Assessment(Applicability applicability, List<Finding> findings) {

        static Assessment of(Applicability applicability, TreeSet<Finding> findings) {
            return new Assessment(applicability, List.copyOf(findings));
        }
    }

    /**
     * The applicability rules (ADR-042 §9), in order; the first that applies decides, and the findings
     * say why:
     *
     * <ol>
     *   <li>source not configured, entry outside the configured scope, or last observed by another
     *       connector instance or type: HISTORICAL_ONLY;
     *   <li>observed before coverage boundaries existed: UNKNOWN;
     *   <li>a negative observation recorded by the store: NOT_OBSERVED_IN_COMPLETE_RUN;
     *   <li>the source identity in question since (a conflicting rejection, or a pin that differs from
     *       the binding): UNKNOWN;
     *   <li>not observed by the latest published evidence about its entry: UNKNOWN (absence was not
     *       established, or the boundary was not equivalent);
     *   <li>observed by it: CONTEMPORARY, unless qualified (partial or fuzzy entry, an uncertain
     *       observation, a later unsuccessful attempt, stale or undetermined freshness, an identity not
     *       recently confirmed, an entry the latest attempt no longer requested, or a run order that is
     *       ambiguous because the item's run is tied with another latest covering run), then UNCERTAIN.
     * </ol>
     *
     * <p>An item observed by one of several runs tied at the entry's latest coverage is observed by the
     * latest evidence, but never CONTEMPORARY: the tied runs cannot be ordered, and another of them may not
     * have observed it (R02).
     */
    private static Assessment assess(SourceState source, CoverageEntryState entry, Item item) {
        TreeSet<Finding> f = new TreeSet<>(Finding.ORDER);
        if (!source.configured()) {
            f.add(Finding.of(Reason.SOURCE_NOT_CONFIGURED));
            return Assessment.of(Applicability.HISTORICAL_ONLY, f);
        }
        if (item.key.legacy()) {
            f.add(Finding.of(Reason.LEGACY_ENTRY_WITHOUT_PARTITION));
            return Assessment.of(item.observed ? Applicability.UNKNOWN : Applicability.NOT_OBSERVED_IN_COMPLETE_RUN, f);
        }
        if (entry == null || !entry.inConfiguredScope()) {
            f.add(Finding.of(Reason.OUTSIDE_CONFIGURED_SCOPE));
            return Assessment.of(Applicability.HISTORICAL_ONLY, f);
        }
        if (!source.connectorInstance().equals(item.lastRunConnectorInstance)
                || !source.connectorType().equals(item.lastRunConnectorType)) {
            f.add(new Finding(Reason.DIFFERENT_CONNECTOR_INSTANCE, item.lastRunId,
                    item.lastRunConnectorInstance + "/" + item.lastRunConnectorType));
            return Assessment.of(Applicability.HISTORICAL_ONLY, f);
        }
        boolean identityConflict = switch (source.identityConfidence()) {
            case CONFLICTS_WITH_CONFIGURATION, CONFLICTS_WITH_BINDING, CONFIGURATION_CONFLICTS_WITH_BINDING -> true;
            default -> false;
        };
        if (!item.observed) {
            // A historical negative observation stays as old as the run that recorded it (R01): a later run
            // that covered the entry neither renews nor reverses it (the store records no repeated absence).
            f.add(Finding.of(Reason.NEGATIVE_OBSERVATION_NOT_PROOF_OF_DELETION, item.presenceRunId));
            Freshness negative = item.evidence.negativeFreshness();
            if (negative.state() == FreshnessState.STALE) {
                f.add(Finding.of(Reason.NEGATIVE_OBSERVATION_STALE, item.presenceRunId));
            } else if (negative.state() == FreshnessState.UNDETERMINED) {
                f.add(Finding.of(Reason.FRESHNESS_UNDETERMINED, item.presenceRunId));
            }
            if (item.covering.laterThanItemEvidence()) {
                f.add(Finding.of(Reason.NEGATIVE_OBSERVATION_NOT_RENEWED, item.covering.latestPositiveRun()));
            }
            if (identityConflict) {
                f.add(Finding.of(Reason.IDENTITY_IN_QUESTION));
            }
            return Assessment.of(Applicability.NOT_OBSERVED_IN_COMPLETE_RUN, f);
        }
        if (identityConflict) {
            f.add(new Finding(Reason.IDENTITY_IN_QUESTION, null, source.identityConfidence().name()));
            return Assessment.of(Applicability.UNKNOWN, f);
        }
        EntryCoverage positive = entry.latestPositive();
        Optional<Finding> ownAge = freshnessFinding(item.evidence.positiveFreshness())
                .map(x -> new Finding(x.reason(), item.lastRunId, x.detail()));
        boolean ownRunTied = tiedAtLatest(entry, item.lastRunId);
        if (!ownRunTied && (positive == null || !positive.run().runId().equals(item.lastRunId))) {
            f.add(Finding.of(Reason.NOT_OBSERVED_BY_LATEST_EVIDENCE, positive == null ? null : positive.run().runId()));
            String eligibility = entry.latestPositiveEligibility();
            f.add(new Finding(Reason.ABSENCE_NOT_ELIGIBLE, positive == null ? null : positive.run().runId(),
                    "eligible".equals(eligibility) ? "boundary-or-identity-not-equivalent" : eligibility));
            ownAge.ifPresent(f::add); // the age of the item's own observation, not of the later coverage (R01)
            return Assessment.of(Applicability.UNKNOWN, f);
        }
        // From here the latest positive coverage of the entry is the run that observed the item: its coverage
        // status and consistency are the item's own.
        boolean qualified = false;
        if ("PARTIAL".equals(item.evidence.positiveEntryStatus())) {
            f.add(Finding.of(Reason.ENTRY_PARTIAL, item.lastRunId));
            qualified = true;
        }
        if ("FUZZY".equals(item.evidence.positiveConsistency())) {
            f.add(Finding.of(Reason.ENTRY_FUZZY, item.lastRunId));
            qualified = true;
        }
        if (item.uncertainties.contains("CONCURRENT_CHANGE_POSSIBLE")) {
            f.add(Finding.of(Reason.OBSERVATION_CONCURRENT_CHANGE_POSSIBLE, item.lastRunId));
            qualified = true;
        }
        if (item.uncertainties.contains("UNRESOLVED_REFERENCE")) {
            f.add(Finding.of(Reason.OBSERVATION_UNRESOLVED_REFERENCE, item.lastRunId));
            qualified = true;
        }
        if (ownRunTied) {
            f.add(Finding.of(Reason.RUN_ORDER_AMBIGUOUS, item.lastRunId));
            qualified = true;
        }
        boolean tiedSuccessfulAttempt = ownRunTied && entry.latestAttempt() != null
                && tiedAtLatest(entry, entry.latestAttempt().runId()) && !unsuccessful(entry.latestResult());
        if (entry.latestAttempt() != null && !entry.latestAttempt().runId().equals(item.lastRunId) && !tiedSuccessfulAttempt) {
            f.add(new Finding(Reason.LATER_ATTEMPT_UNSUCCESSFUL, entry.latestAttempt().runId(), entry.latestResult().name()));
            qualified = true;
        }
        if (ownAge.isPresent()) {
            f.add(ownAge.get());
            qualified = true;
        }
        if (source.identityConfidence() == IdentityConfidence.NOT_RECENTLY_CONFIRMED
                || source.identityConfidence() == IdentityConfidence.UNIDENTIFIED) {
            f.add(new Finding(Reason.IDENTITY_NOT_RECENTLY_CONFIRMED, null, source.identityConfidence().name()));
            qualified = true;
        }
        if (Boolean.FALSE.equals(entry.requestedByLatestAttempt())) {
            f.add(Finding.of(Reason.NOT_REQUESTED_BY_LATEST_ATTEMPT));
            qualified = true;
        }
        if (positive != null && "PARTIAL".equals(positive.run().outcome())) {
            f.add(Finding.of(Reason.RUN_OUTCOME_PARTIAL, item.lastRunId)); // informational: positives of a complete entry stand
        }
        return Assessment.of(qualified ? Applicability.UNCERTAIN : Applicability.CONTEMPORARY, f);
    }

    // --- Freshness ----------------------------------------------------------------------------------

    /**
     * The age of a run's evidence at {@code at}, from the core's receipt of the run's start. FRESH iff the
     * age is at most the threshold (the rule of {@link io.identivyr.observation.Freshness}).
     */
    public static Freshness freshness(Run run, Instant at, Duration threshold) {
        return run == null ? freshness(null, null, at, threshold) : freshness(run.receivedAt(), run.closedAt(), at, threshold);
    }

    /** The age at {@code at} of evidence from the run received at {@code anchor} and closed at {@code end}. */
    public static Freshness freshness(Instant anchor, Instant end, Instant at, Duration threshold) {
        if (anchor == null) {
            return new Freshness(FreshnessState.NEVER_OBSERVED, null, null, null, threshold);
        }
        if (anchor.isAfter(at)) {
            return new Freshness(FreshnessState.UNDETERMINED, anchor, end, null, threshold);
        }
        Duration age = Duration.between(anchor, at);
        FreshnessState state = io.identivyr.observation.Freshness.of(anchor, at, threshold)
                == io.identivyr.observation.Freshness.FRESH ? FreshnessState.FRESH : FreshnessState.STALE;
        return new Freshness(state, anchor, end, age, threshold);
    }

    private static Optional<Finding> freshnessFinding(Freshness freshness) {
        if (freshness == null) {
            return Optional.of(Finding.of(Reason.NEVER_OBSERVED));
        }
        return switch (freshness.state()) {
            case FRESH -> Optional.empty();
            case STALE -> Optional.of(Finding.of(Reason.EVIDENCE_STALE));
            case NEVER_OBSERVED -> Optional.of(Finding.of(Reason.NEVER_OBSERVED));
            case UNDETERMINED -> Optional.of(Finding.of(Reason.FRESHNESS_UNDETERMINED));
        };
    }

    // --- Helpers ------------------------------------------------------------------------------------

    private static Duration nonNegative(Duration d) {
        return d.isNegative() ? Duration.ZERO : d;
    }

    private static RunRef ref(Run run) {
        return run == null ? null : RunRef.of(run);
    }

    private static EntryCoverage entryCoverage(ProjectionEvidence.Coverage c) {
        return c == null ? null : new EntryCoverage(RunRef.of(c.run()), c.status(), c.consistency());
    }

    private static List<EntryKey> sorted(Set<EntryKey> keys) {
        return List.copyOf(new TreeSet<>(keys));
    }

    private static List<String> sortedNames(Set<String> names) {
        return List.copyOf(new TreeSet<>(names));
    }
}
