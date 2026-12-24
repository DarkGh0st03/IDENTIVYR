package io.identivyr.observation.projection;

import static org.assertj.core.api.Assertions.assertThat;

import io.identivyr.observation.NegativeObservationPolicy.Eligibility;
import io.identivyr.observation.projection.Projection.DiscoveryHealth;
import io.identivyr.observation.projection.Projection.Finding;
import io.identivyr.observation.projection.Projection.FreshnessState;
import io.identivyr.observation.projection.Projection.IdentityConfidence;
import io.identivyr.observation.projection.Projection.OpenRunActivity;
import io.identivyr.observation.projection.Projection.Reason;
import io.identivyr.observation.projection.Projection.SourceState;
import io.identivyr.observation.projection.ProjectionEvidence.Coverage;
import io.identivyr.observation.projection.ProjectionEvidence.EntryHistory;
import io.identivyr.observation.projection.ProjectionEvidence.EntryKey;
import io.identivyr.observation.projection.ProjectionEvidence.Kind;
import io.identivyr.observation.projection.ProjectionEvidence.Run;
import io.identivyr.observation.projection.ProjectionEvidence.Source;
import io.identivyr.observation.projection.ProjectionEvidence.SourceConfiguration;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/** The pure rules of the projection (M1.4b, ADR-042): boundaries and precedence, without a database. */
class ProjectionRulesTest {

    static final Instant T = Instant.parse("2026-11-02T08:00:00Z");
    static final EntryKey ROLES = new EntryKey("namespace:alpha", Kind.OBJECT, "k8s.role");

    static SourceConfiguration config(Optional<String> pin, boolean identityRequired) {
        return new SourceConfiguration("k8s-x", "k8s-1", "kubernetes", Set.of(ROLES), pin, identityRequired,
                Duration.ofHours(1), ConsistencyScope.ENTRY, List.of(), Duration.ofMinutes(15));
    }

    static Run run(String status, Instant at, String identity, String closeReason, String basis) {
        return new Run(UUID.randomUUID(), status, status.equals("PUBLISHED") ? "COMPLETE" : status.equals("FAILED") ? "FAILED"
                : status.equals("REJECTED") ? "COMPLETE" : null, status.equals("OPEN") || status.equals("ABANDONED") ? null
                : "POINT_IN_TIME", "FULL", "k8s-1", "kubernetes", true, Set.of(ROLES), identity, closeReason, basis,
                closeReason != null && closeReason.equals("SOURCE_IDENTITY_ABSENT") ? null : "claimed",
                status.equals("REJECTED") ? "uid-a" : null, at, at, status.equals("OPEN") ? null : at.plusSeconds(5), at,
                at.plusSeconds(5));
    }

    static Source source(Optional<String> pin, List<Run> newestFirst) {
        return source(pin, newestFirst, newestFirst.size(), Map.of());
    }

    /**
     * A source whose whole history is {@code newestFirst}: the decisive evidence is selected from all of it,
     * as the loader's narrow queries do; only the first {@code window} runs are listed (R02).
     */
    static Source source(Optional<String> pin, List<Run> newestFirst, int window, Map<EntryKey, EntryHistory> entries) {
        List<Run> runs = new ArrayList<>(newestFirst);
        Optional<Run> open = runs.stream().filter(Run::open).findFirst();
        Optional<Run> closed = runs.stream().filter(r -> !r.open()).findFirst();
        Optional<Run> published = runs.stream().filter(Run::published).findFirst();
        Optional<Run> binding = runs.stream().filter(r -> r.published() && r.sourceIdentity() != null).findFirst();
        Optional<Run> confirmation = runs.stream().filter(r -> (r.published() || r.status().equals("FAILED"))
                && r.sourceIdentity() != null
                && (binding.isEmpty() || r.sourceIdentity().equals(binding.get().sourceIdentity()))).findFirst();
        List<Run> since = runs.stream().filter(r -> !r.open() && (confirmation.isEmpty() || r.notBefore(confirmation.get())))
                .toList();
        Optional<Run> conflict = since.stream().filter(r -> r.status().equals("REJECTED")
                && List.of("SOURCE_IDENTITY_MISMATCH", "SOURCE_IDENTITY_CHANGED").contains(r.closeReason())).findFirst();
        long unsuccessful = runs.stream().filter(r -> !r.open() && !r.published()
                && (published.isEmpty() || r.notBefore(published.get()))).count();
        SourceConfiguration c = config(pin, true);
        return new Source("k8s-x", Optional.of(c), runs.subList(0, Math.min(window, runs.size())), window < runs.size(), open,
                closed, published, published, confirmation, binding,
                new ProjectionEvidence.IdentityEvidence(conflict, since.size(),
                        runs.stream().anyMatch(Run::identityRejected)),
                unsuccessful, false, entries, c);
    }

    @Test
    @DisplayName("Freshness: the boundary is fresh, one nanosecond over is stale, a future anchor is undetermined")
    void freshnessBoundaries() {
        Run r = run("PUBLISHED", T, "uid-a", null, null);
        Duration h = Duration.ofHours(1);
        assertThat(ProjectionRules.freshness(r, T.plus(h), h).state()).isEqualTo(FreshnessState.FRESH);
        assertThat(ProjectionRules.freshness(r, T.plus(h).plusNanos(1), h).state()).isEqualTo(FreshnessState.STALE);
        assertThat(ProjectionRules.freshness(r, T.minusNanos(1), h).state()).isEqualTo(FreshnessState.UNDETERMINED);
        assertThat(ProjectionRules.freshness(null, T, h).state()).isEqualTo(FreshnessState.NEVER_OBSERVED);
        assertThat(ProjectionRules.freshness(r, T.plus(h), h).anchor()).as("anchored at the core's receipt").isEqualTo(T);
    }

    @Test
    @DisplayName("Identity: the latest conflict decides; a later confirmation supersedes every earlier rejection")
    void identityPrecedence() {
        Run published = run("PUBLISHED", T, "uid-a", null, null);
        Run changed = run("REJECTED", T.plusSeconds(60), null, "SOURCE_IDENTITY_CHANGED", "SOURCE_BINDING");
        Run mismatch = run("REJECTED", T.plusSeconds(120), null, "SOURCE_IDENTITY_MISMATCH", "POLICY_PIN");
        Instant at = T.plusSeconds(180);
        SourceState s = ProjectionRules.source(source(Optional.of("uid-a"), List.of(mismatch, changed, published)), at, "e");
        assertThat(s.identityConfidence()).isEqualTo(IdentityConfidence.CONFLICTS_WITH_CONFIGURATION);
        assertThat(s.identityFindings()).extracting(Finding::reason)
                .contains(Reason.IDENTITY_MISMATCH_WITH_CONFIGURATION, Reason.IDENTITY_CHANGED_FROM_BINDING);
        SourceState reversed = ProjectionRules.source(source(Optional.of("uid-a"),
                List.of(run("REJECTED", T.plusSeconds(120), null, "SOURCE_IDENTITY_CHANGED", "SOURCE_BINDING"),
                        run("REJECTED", T.plusSeconds(60), null, "SOURCE_IDENTITY_MISMATCH", "POLICY_PIN"), published)), at, "e");
        assertThat(reversed.identityConfidence()).isEqualTo(IdentityConfidence.CONFLICTS_WITH_BINDING);

        Run recovered = run("PUBLISHED", T.plusSeconds(150), "uid-a", null, null);
        SourceState restored = ProjectionRules.source(source(Optional.of("uid-a"),
                List.of(recovered, mismatch, changed, published)), at, "e");
        assertThat(restored.identityConfidence()).isEqualTo(IdentityConfidence.CONFIRMED);
    }

    @Test
    @DisplayName("Identity: an absent identity, or a failure since, is never a conflict; a failed completion reconfirms")
    void absentIsNotAConflict() {
        Run published = run("PUBLISHED", T, "uid-a", null, null);
        Run absent = run("REJECTED", T.plusSeconds(60), null, "SOURCE_IDENTITY_ABSENT", "POLICY_PIN");
        SourceState s = ProjectionRules.source(source(Optional.of("uid-a"), List.of(absent, published)), T.plusSeconds(90), "e");
        assertThat(s.identityConfidence()).isEqualTo(IdentityConfidence.NOT_RECENTLY_CONFIRMED);
        Run failedWithIdentity = run("FAILED", T.plusSeconds(70), "uid-a", null, null);
        SourceState f = ProjectionRules.source(source(Optional.of("uid-a"), List.of(failedWithIdentity, absent, published)),
                T.plusSeconds(90), "e");
        assertThat(f.identityConfidence()).isEqualTo(IdentityConfidence.CONFIRMED);
        assertThat(f.health()).isEqualTo(DiscoveryHealth.FAILING);
    }

    @Test
    @DisplayName("Identity: a run refused after its receipt did not reconfirm the identity; it neither conflicts nor lacks a target")
    void refusedAfterTheReceiptSaysNothingOfTheIdentity() {
        Run published = run("PUBLISHED", T, "uid-a", null, null);
        for (String reason : List.of("PUBLICATION_FAILED", "AUTHORIZATION_REVOKED")) {
            Run refused = run("REJECTED", T.plusSeconds(60), null, reason, null);
            SourceState s = ProjectionRules.source(source(Optional.of("uid-a"), List.of(refused, published)), T.plusSeconds(90), "e");
            assertThat(s.identityConfidence()).isEqualTo(IdentityConfidence.NOT_RECENTLY_CONFIRMED);
            assertThat(s.identityFindings()).containsExactly(
                    new Finding(Reason.LATER_ATTEMPTS_DID_NOT_RECONFIRM, refused.runId(), reason));
            assertThat(s.healthFindings()).containsExactly(new Finding(Reason.LATEST_ATTEMPT_REJECTED, refused.runId(), reason));
            SourceState never = ProjectionRules.source(source(Optional.of("uid-a"), List.of(refused)), T.plusSeconds(90), "e");
            assertThat(never.identityConfidence()).as("an identity is required and none was ever accepted")
                    .isEqualTo(IdentityConfidence.UNIDENTIFIED);
        }
        Run absent = run("REJECTED", T.plusSeconds(60), null, "SOURCE_IDENTITY_ABSENT", "POLICY_PIN");
        assertThat(ProjectionRules.source(source(Optional.of("uid-a"), List.of(absent, published)), T.plusSeconds(90), "e")
                .identityFindings()).containsExactly(
                        new Finding(Reason.TARGET_NOT_IDENTIFIED_SINCE, absent.runId(), "SOURCE_IDENTITY_ABSENT/POLICY_PIN"));
    }

    @Test
    @DisplayName("Open runs: idle exactly at the limit is active; beyond it, possibly stalled; neither closes the run")
    void openRunIdleBoundary() {
        Run published = run("PUBLISHED", T, "uid-a", null, null);
        Run open = run("OPEN", T.plusSeconds(60), null, null, null);
        Instant limit = T.plusSeconds(60).plus(Duration.ofMinutes(15));
        SourceState at = ProjectionRules.source(source(Optional.of("uid-a"), List.of(open, published)), limit, "e");
        assertThat(at.openRun().activity()).isEqualTo(OpenRunActivity.ACTIVE);
        assertThat(at.health()).isEqualTo(DiscoveryHealth.SUCCEEDING);
        SourceState over = ProjectionRules.source(source(Optional.of("uid-a"), List.of(open, published)),
                limit.plusNanos(1000), "e");
        assertThat(over.openRun().activity()).isEqualTo(OpenRunActivity.POSSIBLY_STALLED);
        assertThat(over.health()).isEqualTo(DiscoveryHealth.STALLED);
        assertThat(over.openRun().run().status()).isEqualTo("OPEN");
    }

    @Test
    @DisplayName("Absence eligibility is the accepted NegativeObservationPolicy's, unchanged; legacy entries are never eligible")
    void eligibilityIsThePolicys() {
        Run full = run("PUBLISHED", T, "uid-a", null, null);
        assertThat(ProjectionRules.eligibility(ROLES, new Coverage(full, "COMPLETE", "POINT_IN_TIME")))
                .isEqualTo(Eligibility.ELIGIBLE);
        assertThat(ProjectionRules.eligibility(ROLES, new Coverage(full, "COMPLETE", "FUZZY")))
                .isNotEqualTo(Eligibility.ELIGIBLE);
        assertThat(ProjectionRules.eligibility(ROLES, new Coverage(full, "PARTIAL", "POINT_IN_TIME")))
                .isNotEqualTo(Eligibility.ELIGIBLE);
        Run partialRun = new Run(UUID.randomUUID(), "PUBLISHED", "PARTIAL", "POINT_IN_TIME", "FULL", "k8s-1", "kubernetes",
                true, Set.of(ROLES), "uid-a", null, null, null, null, T, T, T, T, T);
        assertThat(ProjectionRules.eligibility(ROLES, new Coverage(partialRun, "COMPLETE", "POINT_IN_TIME")))
                .isNotEqualTo(Eligibility.ELIGIBLE);
        Run incremental = new Run(UUID.randomUUID(), "PUBLISHED", "COMPLETE", "POINT_IN_TIME", "INCREMENTAL", "k8s-1",
                "kubernetes", true, Set.of(ROLES), "uid-a", null, null, null, null, T, T, T, T, T);
        assertThat(ProjectionRules.eligibility(ROLES, new Coverage(incremental, "COMPLETE", "POINT_IN_TIME")))
                .isNotEqualTo(Eligibility.ELIGIBLE);
        EntryKey legacy = new EntryKey(null, Kind.OBJECT, "k8s.role");
        assertThat(ProjectionRules.eligibility(legacy, new Coverage(full, "COMPLETE", null))).isNotEqualTo(Eligibility.ELIGIBLE);
    }

    @Test
    @DisplayName("Consistency scopes: one per database for PostgreSQL (schemas included), the cluster apart; one per entry otherwise")
    void consistencyScopes() {
        assertThat(ProjectionRules.scopeKey(ConsistencyScope.DATABASE, "schema:app1.public", Kind.OBJECT, "pg.table"))
                .isEqualTo(ProjectionRules.scopeKey(ConsistencyScope.DATABASE, "database:app1", Kind.RELATIONSHIP, "pg.owns"));
        assertThat(ProjectionRules.scopeKey(ConsistencyScope.DATABASE, "cluster", Kind.OBJECT, "pg.role"))
                .isNotEqualTo(ProjectionRules.scopeKey(ConsistencyScope.DATABASE, "database:app1", Kind.OBJECT, "pg.schema"));
        assertThat(ProjectionRules.scopeKey(ConsistencyScope.DATABASE, "database:app1", Kind.OBJECT, "pg.schema"))
                .isNotEqualTo(ProjectionRules.scopeKey(ConsistencyScope.DATABASE, "database:app2", Kind.OBJECT, "pg.schema"));
        assertThat(ProjectionRules.scopeKey(ConsistencyScope.ENTRY, "namespace:a", Kind.OBJECT, "k8s.role"))
                .isNotEqualTo(ProjectionRules.scopeKey(ConsistencyScope.ENTRY, "namespace:a", Kind.RELATIONSHIP, "k8s.binds-role"));
        assertThat(ProjectionRules.scopeKey(ConsistencyScope.RUN, "subtree:ou=a,dc=lab", Kind.OBJECT, "ad.user"))
                .isEqualTo(ProjectionRules.scopeKey(ConsistencyScope.RUN, "subtree:ou=b,dc=lab", Kind.RELATIONSHIP, "ad.member-of"));
    }

    @Test
    @DisplayName("R02: a conflict older than the listed runs still decides identity; the listing says it is truncated")
    void identityConflictBeyondTheListedRuns() {
        Run published = run("PUBLISHED", T, "uid-a", null, null);
        Run mismatch = run("REJECTED", T.plusSeconds(60), null, "SOURCE_IDENTITY_MISMATCH", "POLICY_PIN");
        List<Run> history = new ArrayList<>();
        for (int i = 5; i >= 1; i--) {
            history.add(run("FAILED", T.plusSeconds(60 + i * 10), null, null, null)); // no identity reported: no reconfirmation
        }
        history.add(mismatch);
        history.add(published);
        Instant at = T.plusSeconds(200);
        SourceState bounded = ProjectionRules.source(source(Optional.of("uid-a"), history, 2, Map.of()), at, "e");
        SourceState whole = ProjectionRules.source(source(Optional.of("uid-a"), history), at, "e");
        assertThat(bounded.identityConfidence()).isEqualTo(IdentityConfidence.CONFLICTS_WITH_CONFIGURATION)
                .isEqualTo(whole.identityConfidence());
        assertThat(bounded.identityFindings()).extracting(Finding::reason)
                .contains(Reason.IDENTITY_MISMATCH_WITH_CONFIGURATION, Reason.RUN_HISTORY_TRUNCATED);
        assertThat(bounded.unsuccessfulSinceLatestPublishedCount()).isEqualTo(6);
        assertThat(bounded.unsuccessfulSinceLatestPublished()).hasSize(2);
        assertThat(bounded.healthFindings()).extracting(Finding::reason).contains(Reason.RUN_HISTORY_TRUNCATED);
        assertThat(bounded.health()).isEqualTo(whole.health()).isEqualTo(DiscoveryHealth.FAILING);
    }

    @Test
    @DisplayName("R02: runs received at the same instant are ordered deterministically; a tie never counts as earlier")
    void tiedReceiptTimes() {
        UUID low = UUID.fromString("00000000-0000-0000-0000-000000000001");
        UUID high = UUID.fromString("f0000000-0000-0000-0000-000000000001");
        Run a = new Run(high, "PUBLISHED", "COMPLETE", "POINT_IN_TIME", "FULL", "k8s-1", "kubernetes", true, Set.of(ROLES),
                "uid-a", null, null, null, null, T, T, T.plusSeconds(5), T, T);
        Run b = new Run(low, "FAILED", "FAILED", "POINT_IN_TIME", "FULL", "k8s-1", "kubernetes", true, Set.of(ROLES),
                null, null, null, null, null, T, T, T.plusSeconds(5), T, T);
        Run laterClose = new Run(UUID.randomUUID(), "FAILED", "FAILED", "POINT_IN_TIME", "FULL", "k8s-1", "kubernetes", true,
                Set.of(ROLES),
                null, null, null, null, null, T, T, T.plusSeconds(6), T, T);
        // Same receipt and close: the unsuccessful run is taken as the later one, whatever the ids.
        assertThat(Run.NEWEST_FIRST.compare(b, a)).isNegative();
        // Same receipt: the later close first, whatever the id.
        assertThat(Run.NEWEST_FIRST.compare(laterClose, b)).isNegative();
        assertThat(a.notBefore(b)).isTrue();
        assertThat(b.notBefore(a)).isTrue();
        assertThat(a.notBefore(a)).isFalse();
        // A failure tied with the publication counts as since the publication: the weaker conclusion.
        SourceState s = ProjectionRules.source(source(Optional.of("uid-a"), List.of(b, a)), T.plusSeconds(10), "e");
        assertThat(s.unsuccessfulSinceLatestPublishedCount()).isEqualTo(1);
    }

    @Test
    @DisplayName("R01: an object observed long ago and not re-observed by a later fuzzy run keeps its own age and consistency")
    void itemEvidenceIsItsOwn() {
        Run a = run("PUBLISHED", T, "uid-a", null, null);
        Run b = run("PUBLISHED", T.plus(Duration.ofHours(3)), "uid-a", null, null);
        Map<EntryKey, EntryHistory> entries = Map.of(ROLES, new EntryHistory(ROLES,
                Optional.of(new Coverage(b, "COMPLETE", "FUZZY")), Optional.of(new Coverage(b, "COMPLETE", "FUZZY")),
                Optional.of(new Coverage(a, "COMPLETE", "POINT_IN_TIME")), Optional.of(b)));
        Source src = source(Optional.of("uid-a"), List.of(b, a), 2, entries);
        Instant at = T.plus(Duration.ofHours(3)).plusSeconds(60);
        SourceState state = ProjectionRules.source(src, at, "e");
        var coverage = ProjectionRules.coverage(src, at);
        ProjectionEvidence.ObjectRecord old = new ProjectionEvidence.ObjectRecord(1, "k8s.role", "uid-r1", "namespace:alpha",
                "OBSERVED", a.runId(), a.runId(), a.runId(), T, T, 1, a.runId(), UUID.randomUUID(), T, Map.of(),
                UUID.randomUUID(), Set.of(), "k8s-1", "kubernetes",
                new ProjectionEvidence.ItemRuns(a.receivedAt(), a.closedAt(), "COMPLETE", "POINT_IN_TIME", a.receivedAt(),
                        a.closedAt(), "1.2.3"));
        Projection.ObjectState o = ProjectionRules.object(src, state, coverage, old, at);
        assertThat(o.applicability()).isEqualTo(Projection.Applicability.UNKNOWN);
        assertThat(o.evidence().positiveFreshness().state()).isEqualTo(FreshnessState.STALE);
        assertThat(o.evidence().positiveFreshness().anchor()).isEqualTo(a.receivedAt());
        assertThat(o.evidence().positiveConsistency()).isEqualTo("POINT_IN_TIME");
        assertThat(o.coverage().freshness().state()).isEqualTo(FreshnessState.FRESH);
        assertThat(o.coverage().consistency()).isEqualTo("FUZZY");
        assertThat(o.coverage().laterThanItemEvidence()).isTrue();
        assertThat(o.findings()).contains(Finding.of(Reason.EVIDENCE_STALE, a.runId()));

        ProjectionEvidence.ObjectRecord negative = new ProjectionEvidence.ObjectRecord(2, "k8s.role", "uid-r2",
                "namespace:alpha", "NOT_OBSERVED_IN_COMPLETE_RUN", a.runId(), a.runId(), a.runId(), T, T, 1, a.runId(),
                UUID.randomUUID(), T, Map.of(), UUID.randomUUID(), Set.of(), "k8s-1", "kubernetes",
                new ProjectionEvidence.ItemRuns(a.receivedAt(), a.closedAt(), "COMPLETE", "POINT_IN_TIME", a.receivedAt(),
                        a.closedAt(), "1.2.3"));
        Projection.ObjectState n = ProjectionRules.object(src, state, coverage, negative, at);
        assertThat(n.applicability()).isEqualTo(Projection.Applicability.NOT_OBSERVED_IN_COMPLETE_RUN);
        assertThat(n.evidence().negativeObservationRun()).isEqualTo(a.runId());
        assertThat(n.evidence().negativeFreshness().state()).isEqualTo(FreshnessState.STALE);
        assertThat(n.findings()).extracting(Finding::reason).contains(Reason.NEGATIVE_OBSERVATION_STALE,
                Reason.NEGATIVE_OBSERVATION_NOT_RENEWED, Reason.NEGATIVE_OBSERVATION_NOT_PROOF_OF_DELETION);
    }

    @Test
    @DisplayName("R02: two publications tied at the entry's latest coverage never make an item CONTEMPORARY")
    void tiedPublicationsNeverSupportTheStrongerConclusion() {
        UUID low = UUID.fromString("00000000-0000-0000-0000-000000000001");
        UUID high = UUID.fromString("f0000000-0000-0000-0000-000000000001");
        for (boolean observingRunSortsFirst : List.of(true, false)) {
            // a observed the role (POINT_IN_TIME); b covered the entry FUZZY without it, at the same instant
            Run a = new Run(observingRunSortsFirst ? high : low, "PUBLISHED", "COMPLETE", "POINT_IN_TIME", "FULL", "k8s-1",
                    "kubernetes", true, Set.of(ROLES), "uid-a", null, null, "claimed", null, T, T, T.plusSeconds(5), T,
                    T.plusSeconds(5));
            Run b = new Run(observingRunSortsFirst ? low : high, "PUBLISHED", "COMPLETE", "FUZZY", "FULL", "k8s-1",
                    "kubernetes", true, Set.of(ROLES), "uid-a", null, null, "claimed", null, T, T, T.plusSeconds(5), T,
                    T.plusSeconds(5));
            Run first = Run.NEWEST_FIRST.compare(a, b) < 0 ? a : b; // what the loader's ordered selection returns
            Coverage latest = new Coverage(first, "COMPLETE", first == a ? "POINT_IN_TIME" : "FUZZY");
            Map<EntryKey, EntryHistory> entries = Map.of(ROLES, new EntryHistory(ROLES, Optional.of(latest),
                    Optional.of(latest), Optional.of(latest), Optional.empty(), Set.of(a.runId(), b.runId())));
            Source src = source(Optional.of("uid-a"), List.of(first, first == a ? b : a), 2, entries);
            Instant at = T.plusSeconds(60);
            SourceState state = ProjectionRules.source(src, at, "e");
            var coverage = ProjectionRules.coverage(src, at);
            assertThat(coverage.get(ROLES).findings()).contains(Finding.of(Reason.RUN_ORDER_AMBIGUOUS, a.runId()),
                    Finding.of(Reason.RUN_ORDER_AMBIGUOUS, b.runId()));
            ProjectionEvidence.ObjectRecord role = new ProjectionEvidence.ObjectRecord(1, "k8s.role", "uid-r1",
                    "namespace:alpha", "OBSERVED", a.runId(), a.runId(), a.runId(), T, T, 1, a.runId(), UUID.randomUUID(), T,
                    Map.of(), UUID.randomUUID(), Set.of(), "k8s-1", "kubernetes",
                    new ProjectionEvidence.ItemRuns(a.receivedAt(), a.closedAt(), "COMPLETE", "POINT_IN_TIME", null, null, "1.2.3"));
            Projection.ObjectState o = ProjectionRules.object(src, state, coverage, role, at);
            assertThat(o.applicability()).as("observing run sorts first: %s", observingRunSortsFirst)
                    .isEqualTo(Projection.Applicability.UNCERTAIN);
            assertThat(o.findings()).contains(Finding.of(Reason.RUN_ORDER_AMBIGUOUS, a.runId()));
            assertThat(o.coverage().laterThanItemEvidence()).isFalse();
        }

        // Without the tie the same evidence is ordered, and the observing run alone decides.
        Run a = run("PUBLISHED", T, "uid-a", null, null);
        Coverage own = new Coverage(a, "COMPLETE", "POINT_IN_TIME");
        Source src = source(Optional.of("uid-a"), List.of(a), 2, Map.of(ROLES, new EntryHistory(ROLES, Optional.of(own),
                Optional.of(own), Optional.of(own), Optional.empty())));
        Instant at = T.plusSeconds(60);
        Projection.ObjectState o = ProjectionRules.object(src, ProjectionRules.source(src, at, "e"),
                ProjectionRules.coverage(src, at), new ProjectionEvidence.ObjectRecord(1, "k8s.role", "uid-r1",
                        "namespace:alpha", "OBSERVED", a.runId(), a.runId(), a.runId(), T, T, 1, a.runId(), UUID.randomUUID(),
                        T, Map.of(), UUID.randomUUID(), Set.of(), "k8s-1", "kubernetes",
                        new ProjectionEvidence.ItemRuns(a.receivedAt(), a.closedAt(), "COMPLETE", "POINT_IN_TIME", null, null, "1.2.3")),
                at);
        assertThat(o.applicability()).isEqualTo(Projection.Applicability.CONTEMPORARY);
    }

    @Test
    @DisplayName("No reason code is shared or empty; every code is stable kebab case")
    void reasonCodes() {
        Set<String> codes = new java.util.HashSet<>();
        for (Reason r : Reason.values()) {
            assertThat(r.code()).matches("[a-z]+(-[a-z0-9]+)*");
            assertThat(codes.add(r.code())).as(r.code()).isTrue();
        }
    }
}
