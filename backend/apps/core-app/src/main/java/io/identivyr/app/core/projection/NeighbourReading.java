package io.identivyr.app.core.projection;

import io.identivyr.identity.EvidenceCurrency;
import io.identivyr.observation.projection.Projection.Applicability;
import io.identivyr.observation.projection.Projection.CoverageEntryState;
import io.identivyr.observation.projection.Projection.EntryResult;
import io.identivyr.observation.projection.Projection.Finding;
import io.identivyr.observation.projection.Projection.FreshnessState;
import io.identivyr.observation.projection.Projection.ObjectState;
import io.identivyr.observation.projection.Projection.Reason;
import io.identivyr.observation.projection.Projection.SourceState;
import io.identivyr.observation.projection.ProjectionEvidence.Kind;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.TreeMap;

/**
 * Whether the relationships that are known of an object are all those that its source could show (UIR-005).
 * Without this, an object without neighbours reads as isolated when nobody looked.
 *
 * <p>The types that are read are always named, because the absence of neighbours is worth only for them: a
 * source configured without a type of relationship says nothing about it. Which types can touch which objects
 * is not said, since that would be a second copy of what the connectors know.
 *
 * <p>An entry was read completely when a negative observation could rest on it: the rule of
 * {@code NegativeObservationPolicy}, which the projection has already applied, and not another one.
 *
 * @param complete no reason for the whole source or object, and every type complete
 * @param types every type of relationship in the configured scope of the source, by name
 * @param reasons what holds for the whole source or for the object
 */
record NeighbourReading(boolean complete, List<TypeReading> types, List<String> reasons) {

    static final int MAX_EXAMPLES = 5;

    /** One type of relationship, over the partitions where it is read. */
    record TypeReading(String relationshipType, boolean complete, int partitions, List<Gap> reasons) {
    }

    /** Why some partitions of a type were not read completely and recently: how many, and the first of them. */
    record Gap(String code, String detail, int partitions, List<String> examples) {
    }

    private record Cause(String code, String detail) {

        static final Comparator<Cause> ORDER = Comparator.comparing(Cause::code)
                .thenComparing(Cause::detail, Comparator.nullsFirst(Comparator.naturalOrder()));
    }

    static NeighbourReading of(SourceState source, Optional<ObjectState> object, List<CoverageEntryState> coverage) {
        Map<String, List<CoverageEntryState>> byType = new TreeMap<>();
        coverage.stream().filter(e -> e.entry().kind() == Kind.RELATIONSHIP && e.inConfiguredScope())
                .forEach(e -> byType.computeIfAbsent(e.entry().type(), k -> new ArrayList<>()).add(e));
        List<TypeReading> types = new ArrayList<>();
        byType.forEach((type, entries) -> types.add(type(type, entries)));

        List<String> reasons = new ArrayList<>();
        if (!source.configured()) {
            reasons.add(Reason.SOURCE_NOT_CONFIGURED.code());
        }
        if (EvidenceCurrency.conflict(source.identityConfidence())) {
            reasons.add(Reason.IDENTITY_IN_QUESTION.code());
        }
        if (object.isEmpty()) {
            reasons.add("object-never-observed");
        } else if (object.get().applicability() != Applicability.CONTEMPORARY) {
            reasons.add("object-not-contemporary");
        }
        if (source.configured() && types.isEmpty()) {
            reasons.add("no-relationship-type-configured");
        }
        return new NeighbourReading(reasons.isEmpty() && types.stream().allMatch(TypeReading::complete), List.copyOf(types),
                List.copyOf(reasons));
    }

    private static TypeReading type(String type, List<CoverageEntryState> entries) {
        Map<Cause, List<String>> causes = new TreeMap<>(Cause.ORDER);
        boolean complete = true;
        for (CoverageEntryState e : entries) {
            if (!complete(e)) {
                complete = false;
                e.findings().stream().map(f -> new Cause(f.code(), f.detail())).distinct()
                        .forEach(c -> causes.computeIfAbsent(c, k -> new ArrayList<>()).add(e.entry().partition()));
            }
        }
        List<Gap> gaps = new ArrayList<>();
        causes.forEach((c, partitions) -> gaps.add(new Gap(c.code(), c.detail(), partitions.size(),
                partitions.stream().sorted().limit(MAX_EXAMPLES).toList())));
        return new TypeReading(type, complete, entries.size(), List.copyOf(gaps));
    }

    /** With two latest runs at one instant none of them is the later one, so neither says what there is now. */
    private static boolean complete(CoverageEntryState e) {
        return e.latestResult() == EntryResult.COMPLETE_ELIGIBLE && e.freshness().state() == FreshnessState.FRESH
                && e.findings().stream().map(Finding::reason).noneMatch(Reason.RUN_ORDER_AMBIGUOUS::equals);
    }
}
