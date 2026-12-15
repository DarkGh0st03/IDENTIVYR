package io.identivyr.app.core.projection;

import io.identivyr.observation.projection.Projection.CoverageEntryState;
import io.identivyr.observation.projection.Projection.EndpointState;
import io.identivyr.observation.projection.Projection.EntryCoverage;
import io.identivyr.observation.projection.Projection.EvaluationContext;
import io.identivyr.observation.projection.Projection.FactVersion;
import io.identivyr.observation.projection.Projection.Finding;
import io.identivyr.observation.projection.Projection.Freshness;
import io.identivyr.observation.projection.Projection.LatestObservation;
import io.identivyr.observation.projection.Projection.CoveringEvidence;
import io.identivyr.observation.projection.Projection.ItemEvidence;
import io.identivyr.observation.projection.Projection.ObjectState;
import io.identivyr.observation.projection.Projection.OpenRun;
import io.identivyr.observation.projection.Projection.RelationshipState;
import io.identivyr.observation.projection.Projection.RunRef;
import io.identivyr.observation.projection.Projection.SourceState;
import io.identivyr.observation.projection.ProjectionEvidence.EntryKey;
import java.time.Duration;
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

/**
 * The projection as JSON documents, field by field, for the read-only admin API and the
 * {@code projection-report} command (M1.4b). Explicit on purpose: only what the contract defines is
 * written, in a stable order. Times are ISO-8601; read-plane times are under {@code claims}.
 */
public final class ProjectionDocuments {

    private ProjectionDocuments() {
    }

    public static Map<String, Object> context(EvaluationContext c) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("evaluatedAt", text(c.evaluatedAt()));
        m.put("configurationDigest", c.configurationDigest());
        m.put("epochs", c.epochs());
        return m;
    }

    public static Map<String, Object> source(SourceState s) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("source", s.source());
        m.put("configured", s.configured());
        m.put("connectorInstance", s.connectorInstance());
        m.put("connectorType", s.connectorType());
        m.put("configuredBoundary", s.configuredBoundary().stream().map(ProjectionDocuments::entryKey).toList());
        m.put("configuredIdentity", s.configuredIdentity());
        m.put("boundIdentity", s.boundIdentity());
        m.put("health", s.health().name());
        m.put("healthFindings", findings(s.healthFindings()));
        m.put("identityConfidence", s.identityConfidence().name());
        m.put("identityFindings", findings(s.identityFindings()));
        m.put("latestIdentityConfirmation", run(s.latestIdentityConfirmation()));
        m.put("freshness", freshness(s.freshness()));
        m.put("latestAttempt", run(s.latestAttempt()));
        m.put("latestClosedAttempt", run(s.latestClosedAttempt()));
        m.put("latestPublished", run(s.latestPublished()));
        m.put("latestComplete", run(s.latestComplete()));
        m.put("openRun", openRun(s.openRun()));
        m.put("unsuccessfulSinceLatestPublished", s.unsuccessfulSinceLatestPublished().stream()
                .map(ProjectionDocuments::run).toList());
        m.put("unsuccessfulSinceLatestPublishedCount", s.unsuccessfulSinceLatestPublishedCount());
        m.put("runHistoryTruncated", s.runHistoryTruncated());
        m.put("limitations", s.limitations());
        m.put("epoch", s.epoch());
        return m;
    }

    public static Map<String, Object> entry(CoverageEntryState e) {
        Map<String, Object> m = entryKey(e.entry());
        m.put("inConfiguredScope", e.inConfiguredScope());
        m.put("requestedByLatestAttempt", e.requestedByLatestAttempt());
        m.put("latestResult", e.latestResult().name());
        m.put("latestAttempt", run(e.latestAttempt()));
        m.put("latestCoverage", coverage(e.latestCoverage()));
        m.put("latestPositive", coverage(e.latestPositive()));
        m.put("latestEligibleForAbsence", coverage(e.latestEligibleForAbsence()));
        m.put("latestPositiveEligibility", e.latestPositiveEligibility());
        m.put("freshness", freshness(e.freshness()));
        m.put("findings", findings(e.findings()));
        return m;
    }

    public static Map<String, Object> object(ObjectState o) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("source", o.source());
        m.put("type", o.type());
        m.put("nativeId", o.nativeId());
        m.put("partition", o.partition());
        m.put("applicability", o.applicability().name());
        m.put("findings", findings(o.findings()));
        m.put("presence", o.presence());
        m.put("applicableVersion", version(o.applicableVersion()));
        m.put("latestObservation", observation(o.latestObservation()));
        m.put("firstRunId", id(o.firstRunId()));
        m.put("claims", claim("firstObservedAt", text(o.firstObservedAtClaim())));
        m.put("evidence", evidence(o.evidence()));
        m.put("coverage", covering(o.coverage()));
        m.put("identityConfidence", o.identityConfidence().name());
        return m;
    }

    public static Map<String, Object> relationship(RelationshipState r) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("source", r.source());
        m.put("type", r.type());
        m.put("from", endpoint(r.from()));
        m.put("to", endpoint(r.to()));
        m.put("partition", r.partition());
        m.put("applicability", r.applicability().name());
        m.put("findings", findings(r.findings()));
        m.put("presence", r.presence());
        m.put("snapshot", r.snapshot().name());
        m.put("latestObservation", observation(r.latestObservation()));
        m.put("firstRunId", id(r.firstRunId()));
        m.put("claims", claim("firstObservedAt", text(r.firstObservedAtClaim())));
        m.put("evidence", evidence(r.evidence()));
        m.put("coverage", covering(r.coverage()));
        m.put("identityConfidence", r.identityConfidence().name());
        return m;
    }

    // --- Parts ---------------------------------------------------------------------------------------

    /** The item's own evidence (R01): its age and the consistency of its own observation, never a later run's. */
    static Map<String, Object> evidence(ItemEvidence e) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("positiveFreshness", freshness(e.positiveFreshness()));
        m.put("positiveEntryStatus", e.positiveEntryStatus());
        m.put("positiveConsistency", e.positiveConsistency());
        m.put("negativeObservationRun", id(e.negativeObservationRun()));
        m.put("negativeFreshness", freshness(e.negativeFreshness()));
        return m;
    }

    /** What the coverage of the item's entry says (R01): it qualifies the item, it never dates it. */
    static Map<String, Object> covering(CoveringEvidence c) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("latestResult", c.latestResult().name());
        m.put("latestPositiveRun", id(c.latestPositiveRun()));
        m.put("freshness", freshness(c.freshness()));
        m.put("consistency", c.consistency());
        m.put("laterThanItemEvidence", c.laterThanItemEvidence());
        return m;
    }

    static Map<String, Object> entryKey(EntryKey k) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("partition", k.partition());
        m.put("kind", k.kind().name().toLowerCase(java.util.Locale.ROOT));
        m.put("type", k.type());
        m.put("legacy", k.legacy());
        return m;
    }

    static List<Map<String, Object>> findings(List<Finding> findings) {
        return findings.stream().map(f -> {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("code", f.code());
            m.put("run", id(f.run()));
            m.put("detail", f.detail());
            return m;
        }).toList();
    }

    static Map<String, Object> run(RunRef r) {
        if (r == null) {
            return null;
        }
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("runId", id(r.runId()));
        m.put("status", r.status());
        m.put("outcome", r.outcome());
        m.put("consistency", r.consistency());
        m.put("connectorInstance", r.connectorInstance());
        m.put("connectorType", r.connectorType());
        m.put("receivedAt", text(r.receivedAt()));
        m.put("lastActivityAt", text(r.lastActivityAt()));
        m.put("closedAt", text(r.closedAt()));
        m.put("closeReason", r.closeReason());
        m.put("rejectionBasis", r.rejectionBasis());
        m.put("expectedSourceIdentity", r.expectedSourceIdentity());
        m.put("sourceIdentity", r.sourceIdentity());
        Map<String, Object> claims = new LinkedHashMap<>();
        claims.put("startedAt", text(r.startedAtClaim()));
        claims.put("finishedAt", text(r.finishedAtClaim()));
        claims.put("sourceIdentity", r.claimedSourceIdentity());
        m.put("claims", claims);
        return m;
    }

    static Map<String, Object> openRun(OpenRun o) {
        if (o == null) {
            return null;
        }
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("run", run(o.run()));
        m.put("activity", o.activity().name());
        m.put("idleFor", text(o.idleFor()));
        m.put("idleLimit", text(o.idleLimit()));
        return m;
    }

    static Map<String, Object> coverage(EntryCoverage c) {
        if (c == null) {
            return null;
        }
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("runId", id(c.run().runId()));
        m.put("runStatus", c.run().status());
        m.put("runOutcome", c.run().outcome());
        m.put("receivedAt", text(c.run().receivedAt()));
        m.put("status", c.status());
        m.put("consistency", c.consistency());
        return m;
    }

    static Map<String, Object> freshness(Freshness f) {
        if (f == null) {
            return null;
        }
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("state", f.state().name());
        m.put("anchor", text(f.anchor()));
        m.put("intervalEnd", text(f.intervalEnd()));
        m.put("age", text(f.age()));
        m.put("threshold", text(f.threshold()));
        return m;
    }

    static Map<String, Object> version(FactVersion v) {
        if (v == null) {
            return null;
        }
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("version", v.version());
        m.put("runId", id(v.runId()));
        m.put("observationId", id(v.observationId()));
        m.put("recordedAt", text(v.recordedAt()));
        m.put("facts", v.facts());
        return m;
    }

    static Map<String, Object> observation(LatestObservation o) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("runId", id(o.runId()));
        m.put("observationId", id(o.observationId()));
        m.put("runReceivedAt", text(o.runReceivedAt()));
        m.put("uncertainties", o.uncertainties());
        m.put("claims", claim("observedAt", text(o.observedAtClaim())));
        return m;
    }

    static Map<String, Object> endpoint(EndpointState e) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("type", e.type());
        m.put("nativeId", e.nativeId());
        m.put("resolved", e.resolved());
        m.put("applicability", e.applicability() == null ? null : e.applicability().name());
        m.put("partition", e.partition());
        m.put("lastRunId", id(e.lastRunId()));
        return m;
    }

    private static Map<String, Object> claim(String key, Object value) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put(key, value);
        return m;
    }

    private static String text(Instant t) {
        return t == null ? null : t.toString();
    }

    private static String text(Duration d) {
        return d == null ? null : d.toString();
    }

    private static String id(UUID id) {
        return id == null ? null : id.toString();
    }
}
