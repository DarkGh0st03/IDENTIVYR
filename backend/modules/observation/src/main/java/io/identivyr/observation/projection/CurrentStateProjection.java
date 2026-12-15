package io.identivyr.observation.projection;

import io.identivyr.observation.projection.Projection.CoverageEntryState;
import io.identivyr.observation.projection.Projection.EvaluationContext;
import io.identivyr.observation.projection.Projection.ObjectState;
import io.identivyr.observation.projection.Projection.RelationshipState;
import io.identivyr.observation.projection.Projection.SourceState;
import java.util.List;
import java.util.Optional;

/**
 * The supported, read-only consumption boundary for observed state (M1.4b, ADR-042 §12). Identity
 * correlation (M1.4c) and effective-access analysis (M2) read observations through this interface and
 * nothing else: they must not interpret {@code source_object}/{@code source_relationship} presence
 * flags, or the intermediate V4 applicability view, as current authorization evidence.
 *
 * <p>Conditions for safe downstream use:
 *
 * <ul>
 *   <li>Only {@link Projection.Applicability#CONTEMPORARY} is contemporary evidence, and only about an
 *       observation interval ({@link Projection.Freshness}): never continuous proof.
 *       {@code UNCERTAIN} is positive evidence whose findings must travel with any conclusion drawn
 *       from it. {@code UNKNOWN}, {@code NOT_OBSERVED_IN_COMPLETE_RUN} and {@code HISTORICAL_ONLY} are
 *       never evidence that something exists now, and {@code NOT_OBSERVED_IN_COMPLETE_RUN} is never
 *       evidence that it was deleted.
 *   <li>An unresolved relationship endpoint does not establish that an authorization is absent.
 *   <li>A relationship whose {@link Projection.SnapshotRelation} is not {@code SAME_SCOPE} joins reads
 *       that were not one snapshot; a {@code BRACKETED} scope is not atomic either.
 *   <li>Discovery health, freshness, coverage and identity confidence are separate; none implies another.
 *   <li>An item's age and the consistency of its observation are its own ({@link Projection.ItemEvidence}:
 *       the run that last observed it, or that recorded its negative observation). The coverage of its
 *       entry by later runs ({@link Projection.CoveringEvidence}) qualifies the item and never dates it:
 *       an old positive observation does not become fresh, and an old negative observation does not
 *       become recent absence, because the entry was covered again.
 *   <li>Time (ADR-042 §11): one session reads one database snapshot at one evaluation time, and the same
 *       evidence at the same evaluation time always gives the same results. Two sessions, which are two
 *       transactions, share no snapshot: with the same evaluation time and the same epoch of a source,
 *       they evaluate the same evidence for its objects, relationships and coverage (not for its health
 *       or open-run activity, which the epoch does not cover). The evaluation time fixes the freshness
 *       clock only: the evidence is always the latest stored; no session reconstructs the database as it
 *       was at a past time.
 * </ul>
 */
public interface CurrentStateProjection {

    /**
     * Evaluates the latest stored evidence at the core's current time and gives the session to
     * {@code reader}. The whole session reads one database snapshot, read-only; the session must not be
     * used after {@code reader} returns.
     */
    <T> T read(Reader<T> reader);

    /** Work done inside one session. */
    @FunctionalInterface
    interface Reader<T> {
        T read(ProjectionSession session);
    }

    /** One consistent evaluation: one database snapshot, one evaluation time, one configuration. */
    interface ProjectionSession {

        /** The evaluation time, the configuration digest and the epoch of every source. */
        EvaluationContext context();

        /** Every configured source and every source with recorded runs, ordered by source key. */
        List<SourceState> sources();

        Optional<SourceState> source(String source);

        /** The coverage entries of a source, in canonical order. */
        List<CoverageEntryState> coverage(String source);

        /** Objects of a source ordered by type and native id, after {@code after} (exclusive), at most {@code limit}. */
        List<ObjectState> objects(String source, Optional<ObjectKey> after, int limit);

        /** Relationships of a source in canonical order, after {@code after} (exclusive), at most {@code limit}. */
        List<RelationshipState> relationships(String source, Optional<RelationshipKey> after, int limit);
    }

    /** The position of an object in a source's ordering. */
    record ObjectKey(String type, String nativeId) {
    }

    /** The position of a relationship in a source's ordering. */
    record RelationshipKey(String type, String fromType, String fromNativeId, String toType, String toNativeId) {
    }
}
