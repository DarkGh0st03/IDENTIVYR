package io.identivyr.observation;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;

/**
 * What a run asks to observe, exactly (ADR-037 §2a, amended in M1.2): the source system, and for
 * each {@link Partition} the types it covers. This is the run's <em>requested</em> scope; what was
 * actually observed is the completion's coverage, one entry per partition and type of the boundary.
 *
 * <p>The boundary is canonical: partitions sorted by name, types within a partition sorted by kind
 * and name. Two runs have equivalent scopes if and only if their boundaries are equal (equal
 * canonical form: equal {@link CanonicalJson} of {@link ObservationWireFormat#encode(CoverageBoundary)}, hence
 * equal digest), together with the
 * same connector instance and type and the same observed source identity. Negative observations are
 * recorded only between equivalent runs ({@link NegativeObservationPolicy}): never across clusters,
 * namespace sets, filters or different source partitions.
 *
 * <p>Filters (label or field selectors, base-DN subtrees with filters) would make a partition
 * narrower than its name says. M1.2 and M1.3 support none, and the boundary states that explicitly:
 * its filter list must be empty. A directory subtree partition is the whole subtree (M1.3); which
 * entries each type holds is fixed by the connector type (a user is an entry of class {@code user}
 * that is not a computer), never configured per instance. Two subtree partitions of one boundary
 * never overlap. A connector that filtered would have to declare it, and the core would
 * refuse it.
 *
 * @param source the source system; equals the run's
 * @param partitions the covered partitions and their types
 * @param filters always empty (M1.2, M1.3)
 */
public record CoverageBoundary(SourceSystemKey source, List<PartitionScope> partitions, List<String> filters) {

    /** Most partitions in one boundary. */
    public static final int MAX_PARTITIONS = 64;

    /** Most partition-and-type entries in one boundary, and so in one completion's coverage. */
    public static final int MAX_ENTRIES = 512;

    /** The types a run covers in one partition. */
    public record PartitionScope(Partition partition, List<ObservedType> types) {

        public PartitionScope {
            Checks.present(partition, "partition");
            Checks.present(types, "partition types");
            if (types.isEmpty()) {
                throw new InvalidObservationException("a partition must cover at least one type");
            }
            Checks.atMost(types, RunStart.MAX_SCOPE, "partition types");
            if (new HashSet<>(types).size() != types.size()) {
                throw new InvalidObservationException("a partition names a type more than once");
            }
            List<ObservedType> sorted = new ArrayList<>(types);
            sorted.sort(TYPE_ORDER);
            types = List.copyOf(sorted);
        }
    }

    /** Objects before relationships, then by name. */
    public static final Comparator<ObservedType> TYPE_ORDER = Comparator
            .comparing((ObservedType t) -> t instanceof ObjectType ? 0 : 1).thenComparing(ObservedType::value);

    /** One partition and type: the unit of coverage. */
    public record Entry(Partition partition, ObservedType type) {
    }

    public CoverageBoundary {
        Checks.present(source, "boundary source system");
        Checks.present(partitions, "boundary partitions");
        Checks.present(filters, "boundary filters");
        if (partitions.isEmpty()) {
            throw new InvalidObservationException("a boundary must name at least one partition");
        }
        Checks.atMost(partitions, MAX_PARTITIONS, "boundary partitions");
        if (!filters.isEmpty()) {
            throw new InvalidObservationException("filtered boundaries are not supported");
        }
        Set<Partition> seen = new HashSet<>();
        Set<ObservedType> types = new HashSet<>();
        int entries = 0;
        for (PartitionScope scope : partitions) {
            Checks.present(scope, "partition scope");
            if (!seen.add(scope.partition())) {
                throw new InvalidObservationException("a boundary names a partition more than once");
            }
            types.addAll(scope.types());
            entries += scope.types().size();
        }
        if (seen.contains(Partition.SOURCE) && seen.size() > 1) {
            throw new InvalidObservationException("a whole-source boundary has no other partition");
        }
        for (Partition a : seen) {
            for (Partition b : seen) {
                if (!a.equals(b) && a.containsSubtree(b)) {
                    // An entry would belong to two partitions, and coverage of one would speak for the other.
                    throw new InvalidObservationException("a boundary names overlapping subtrees");
                }
            }
        }
        if (entries > MAX_ENTRIES) {
            throw new InvalidObservationException("a boundary exceeds " + MAX_ENTRIES + " entries");
        }
        if (types.size() > RunStart.MAX_SCOPE) {
            throw new InvalidObservationException("a boundary exceeds " + RunStart.MAX_SCOPE + " distinct types");
        }
        List<PartitionScope> sorted = new ArrayList<>(partitions);
        sorted.sort(Comparator.comparing(PartitionScope::partition));
        partitions = List.copyOf(sorted);
        filters = List.of();
    }

    /** A boundary covering the whole source with the given types (the HR case). */
    public static CoverageBoundary wholeSource(SourceSystemKey source, List<ObservedType> types) {
        return new CoverageBoundary(source, List.of(new PartitionScope(Partition.SOURCE, types)), List.of());
    }

    /** Every partition and type, in canonical order. */
    public List<Entry> entries() {
        List<Entry> result = new ArrayList<>();
        for (PartitionScope scope : partitions) {
            for (ObservedType type : scope.types()) {
                result.add(new Entry(scope.partition(), type));
            }
        }
        return List.copyOf(result);
    }

    /** Whether the boundary covers this type in this partition. */
    public boolean covers(Partition partition, ObservedType type) {
        return partitions.stream().anyMatch(p -> p.partition().equals(partition) && p.types().contains(type));
    }

    /** The distinct types of all partitions, in canonical order. */
    public List<ObservedType> types() {
        Set<ObservedType> result = new LinkedHashSet<>();
        partitions.forEach(p -> result.addAll(p.types()));
        List<ObservedType> sorted = new ArrayList<>(result);
        sorted.sort(TYPE_ORDER);
        return List.copyOf(sorted);
    }

    public List<Partition> partitionNames() {
        return partitions.stream().map(PartitionScope::partition).toList();
    }
}
