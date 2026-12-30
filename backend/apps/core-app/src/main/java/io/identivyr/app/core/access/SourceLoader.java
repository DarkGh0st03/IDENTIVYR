package io.identivyr.app.core.access;

import io.identivyr.access.ItemTypes;
import io.identivyr.access.Reads;
import io.identivyr.observation.projection.CurrentStateProjection;
import io.identivyr.observation.projection.CurrentStateProjection.ObjectKey;
import io.identivyr.observation.projection.CurrentStateProjection.ProjectionSession;
import io.identivyr.observation.projection.CurrentStateProjection.RelationshipKey;
import io.identivyr.observation.projection.Projection.CoverageEntryState;
import io.identivyr.observation.projection.Projection.EntryResult;
import io.identivyr.observation.projection.Projection.EvaluationContext;
import io.identivyr.observation.projection.Projection.ObjectState;
import io.identivyr.observation.projection.Projection.RelationshipState;
import io.identivyr.observation.projection.Projection.SourceState;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Collections;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.SortedSet;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.function.BiFunction;
import java.util.function.Consumer;
import java.util.function.Function;
import java.util.function.LongSupplier;
import java.util.function.Predicate;
import java.util.function.Supplier;
import java.util.function.ToIntFunction;

/**
 * Loads whole sources for an access evaluation (M2-1, ADR-045 §5): everything the projection says about
 * them, read in <b>one</b> projection session, or nothing.
 *
 * <p>The loader reads {@link CurrentStateProjection} only: no observation table, no second projection, no
 * interpretation of an item. Its answers cannot be confused with each other:
 *
 * <ul>
 *   <li>{@link Loaded}: every item of every requested source, or of the types that were asked for. {@link SourceFacts#summary()} describes its
 *       coverage for a report and proves no absence;
 *   <li>{@link Refused}: a source the projection does not know, or a bound that was exceeded. It carries no
 *       data. It is about the request, never about access: it must not become an UNKNOWN answer;
 *   <li>an exception: the projection could not be read, or it broke its contract. Nothing is concluded.
 * </ul>
 */
public final class SourceLoader {

    /**
     * The bounds of one load, all sources together. {@code maxDuration} is an application deadline: it is
     * compared with the clock after every call of the session and once more after the session is closed, so
     * no {@link Loaded} is returned late. It interrupts nothing: a call that is running ends by itself or by
     * the {@code statement_timeout} of the database role, and only then is the load refused.
     */
    public record Bounds(int maxSources, int maxItems, int maxCoverageEntries, int pageSize, Duration maxDuration) {

        public Bounds {
            Objects.requireNonNull(maxDuration, "max duration");
            if (maxSources < 1 || maxItems < 1 || maxCoverageEntries < 1 || pageSize < 1 || maxDuration.isNegative() || maxDuration.isZero()) {
                throw new IllegalArgumentException("the bounds of a source load must be positive");
            }
        }
    }

    public sealed interface Load permits Loaded, Refused {
    }

    /** The requested sources, from one snapshot at one evaluation time. */
    public record Loaded(EvaluationContext context, Map<String, SourceFacts> sources) implements Load {

        public Loaded {
            Objects.requireNonNull(context, "context");
            sources = Collections.unmodifiableMap(new TreeMap<>(sources));
        }
    }

    public enum Refusal {
        /** The projection knows no source with this key: neither configured nor with recorded runs. */
        UNKNOWN_SOURCE,
        TOO_MANY_SOURCES,
        /** More objects and relationships than the bound, all sources together. */
        TOO_MANY_ITEMS,
        /**
         * More coverage entries than the bound, all sources together. The session gives the entries of a source
         * in one list, so this bounds what a load hands on, not what the last call read.
         */
        TOO_MANY_COVERAGE_ENTRIES,
        /** The deadline had passed when a call returned, whatever the call brought. See {@link Bounds}. */
        TIME_LIMIT
    }

    /**
     * Nothing was loaded. {@code source} is where the load stopped; {@code null} if
     * that was outside any source (TOO_MANY_SOURCES, or the deadline passed while the session was closing).
     */
    public record Refused(Refusal reason, String source, Bounds bounds) implements Load, Fit {

        public Refused {
            Objects.requireNonNull(reason, "reason");
            Objects.requireNonNull(bounds, "bounds");
        }
    }

    /**
     * What a report may say about the coverage of a source in one word. <b>It never supports a conclusion from
     * an absence</b>: it says nothing about the age of the entries, about the identity of the source, about
     * whether the latest attempt asked for them, or about their consistency scopes. Such a conclusion rests on
     * the entries it depends on, one by one (ADR-044 §2.1).
     */
    public enum CoverageSummary {
        /** The latest result of every configured entry is complete, and there are items. */
        ENTRIES_READ,
        /** The latest result of every configured entry is complete, and there is no item, current or historical. */
        ENTRIES_READ_NO_ITEMS,
        /** Some configured entry has another latest result, or none is configured; with or without items. */
        ENTRIES_NOT_ALL_READ
    }

    /**
     * One source as the projection gives it, in the projection's order.
     *
     * @param only the types whose items were read, if not every type was: then nothing can be said about the items of another
     *     one. The coverage is always whole
     * @param reader what took the items, if the evaluator gave one: then they are not in the lists, which cannot be asked for
     */
    public record SourceFacts(SourceState state, List<ObjectState> objects, List<RelationshipState> relationships,
            List<CoverageEntryState> coverage, Optional<ItemTypes> only, Optional<Reads.Reader> reader) {

        public SourceFacts {
            Objects.requireNonNull(state, "state");
            objects = List.copyOf(objects);
            relationships = List.copyOf(relationships);
            coverage = List.copyOf(coverage);
            Objects.requireNonNull(only, "only");
            Objects.requireNonNull(reader, "reader");
        }

        @Override
        public List<ObjectState> objects() {
            return kept(objects);
        }

        @Override
        public List<RelationshipState> relationships() {
            return kept(relationships);
        }

        private <T> List<T> kept(List<T> items) {
            if (reader.isPresent()) {
                throw new IllegalStateException("the items were given to the reader of the evaluator, and not kept");
            }
            return items;
        }

        /** These facts, for an evaluator that reads {@code needed}. Without one of its types it would take what was not read for absent. */
        public SourceFacts with(ItemTypes needed) {
            if (only.isPresent() && !only.get().covers(needed)) {
                throw new IllegalStateException("the evaluator reads types that were not loaded");
            }
            return this;
        }

        /** These facts, for an evaluator that can look at any type. */
        public SourceFacts whole() {
            if (only.isPresent()) {
                throw new IllegalStateException("the evaluator reads the whole source, and only some types were loaded");
            }
            return this;
        }

        /** @throws IllegalStateException if only some types were read: whether the source has items is then not known */
        public CoverageSummary summary() {
            whole();
            List<CoverageEntryState> configured = coverage.stream().filter(CoverageEntryState::inConfiguredScope).toList();
            if (configured.isEmpty()
                    || !configured.stream().allMatch(e -> e.latestResult() == EntryResult.COMPLETE_ELIGIBLE)) {
                return CoverageSummary.ENTRIES_NOT_ALL_READ;
            }
            return objects.isEmpty() && relationships.isEmpty() ? CoverageSummary.ENTRIES_READ_NO_ITEMS
                    : CoverageSummary.ENTRIES_READ;
        }
    }

    /** The projection did not keep its paging contract: the load would be wrong, so there is none. */
    public static final class PagingContractException extends IllegalStateException {

        PagingContractException(String message) {
            super(message);
        }
    }

    /** What is read of the items of a source: every type, or only the named ones. Its coverage is always read whole. */
    public record Selection(Optional<ItemTypes> only) {

        public static final Selection EVERYTHING = new Selection(Optional.empty());

        public static Selection only(Set<String> objects, Set<String> relationships) {
            return new Selection(Optional.of(ItemTypes.of(objects, relationships)));
        }
    }

    /** A source that was not loaded, because of {@code limit}: its state, its coverage entries, and none of its items. */
    public record LeftOut(SourceState state, List<CoverageEntryState> coverage, Refusal limit) {
        public LeftOut {
            Objects.requireNonNull(state, "state");
            Objects.requireNonNull(limit, "limit");
            coverage = List.copyOf(coverage);
        }
    }

    public sealed interface Fit permits Fitted, Refused {
    }

    /** The sources that stay within the bounds, whole as they were selected, and by name the ones that were left out. */
    public record Fitted(Loaded loaded, Map<String, LeftOut> leftOut) implements Fit {
        public Fitted {
            Objects.requireNonNull(loaded, "loaded");
            leftOut = Collections.unmodifiableMap(new TreeMap<>(leftOut));
        }
    }

    private static final class Stop extends RuntimeException {

        private final transient Refused refused;

        Stop(Refused refused) {
            super(null, null, false, false);
            this.refused = refused;
        }
    }

    private final CurrentStateProjection projection;
    private final Bounds bounds;
    private final LongSupplier nanoTime;

    public SourceLoader(CurrentStateProjection projection, Bounds bounds) {
        this(projection, bounds, System::nanoTime);
    }

    SourceLoader(CurrentStateProjection projection, Bounds bounds, LongSupplier nanoTime) {
        this.projection = Objects.requireNonNull(projection, "projection");
        this.bounds = Objects.requireNonNull(bounds, "bounds");
        this.nanoTime = Objects.requireNonNull(nanoTime, "clock");
    }

    public Load load(Collection<String> sources) {
        return load(sources, session -> { });
    }

    /**
     * Loads {@code sources} and of each only the types that {@code reads} gives for it, or all of it where that gives none. The
     * coverage is read whole. The bounds count what is read, so a source can be within them for one question and not for another.
     */
    public Load loadOnly(Collection<String> sources, Function<SourceState, Optional<Reads>> reads) {
        return loadOnly(sources, reads, session -> { });
    }

    /**
     * Loads {@code sources} whole, and of the others only the objects of one type, without any relationship: for a reader
     * that needs nothing else of a large source. The bounds count what is kept.
     *
     * @param onlyType the object type to read, by source; none of them is also in {@code sources}
     */
    public Load load(Collection<String> sources, Map<String, String> onlyType) {
        Map<String, Selection> selected = everything(sources);
        onlyType.forEach((source, type) -> {
            if (selected.put(source, Selection.only(Set.of(type), Set.of())) != null) {
                throw new IllegalArgumentException("a source is loaded whole or in part, not both");
            }
        });
        return load(selected, session -> { });
    }

    /** Loads of each source only the objects of some types, without any relationship. The bounds count what is kept. */
    public Load loadTypes(Map<String, SortedSet<String>> types) {
        Map<String, Selection> selected = new TreeMap<>();
        types.forEach((source, only) -> selected.put(source, Selection.only(only, Set.of())));
        return load(selected, session -> { });
    }

    /**
     * Loads what stays within the bounds. If everything does, the answer is that of {@link #load}. If not, every source is
     * counted, and the largest ones are left out, one after the other, until the rest stays within the bounds: first by their
     * coverage entries, then by their items. Of two sources of the same size the one whose key comes first is left out. So
     * what is left out depends on the sizes only, never on the order of reading, and a small source is never left out for a
     * larger one. A source that alone takes longer than the deadline is left out too.
     *
     * @param needed the source that the others are judged with: it is left out only if it does not fit alone
     * @return {@link Refused} only for what is about the request: too many sources, or an unknown one
     */
    public Fit loadWhatFits(Map<String, Selection> sources, String needed) {
        Load all = load(sources, session -> { });
        if (all instanceof Loaded l) {
            return new Fitted(l, Map.of());
        }
        Refused refused = (Refused) all;
        if (refused.reason() == Refusal.TOO_MANY_SOURCES || refused.reason() == Refusal.UNKNOWN_SOURCE) {
            return refused;
        }
        try {
            return projection.read(session -> loadWhatFits(session, new TreeMap<>(sources), needed));
        } catch (Stop stop) {
            return stop.refused;
        }
    }

    /** What was found out about one source before anything of it is kept. */
    private record Measure(SourceState state, List<CoverageEntryState> coverage, int items, long nanos) {
    }

    private Fitted loadWhatFits(ProjectionSession session, Map<String, Selection> sources, String needed) {
        Map<String, Measure> measures = new TreeMap<>();
        Map<String, Refusal> out = new TreeMap<>();
        sources.forEach((source, selection) -> {
            SourceState state = session.source(source).orElseThrow(() -> refuse(Refusal.UNKNOWN_SOURCE, source));
            List<CoverageEntryState> coverage = session.coverage(source);
            long start = nanoTime.getAsLong();
            int items = 0;
            try {
                items = read(session, source, selection.only(), bounds.maxItems(), start, o -> { }, r -> { });
            } catch (Stop stop) {
                if (stop.refused.reason() == Refusal.TIME_LIMIT) {
                    out.put(source, Refusal.TIME_LIMIT);
                } else {
                    items = Integer.MAX_VALUE; // More than the bound: how many does not matter.
                }
            }
            measures.put(source, new Measure(state, coverage, items, nanoTime.getAsLong() - start));
        });
        leaveOut(measures, out, needed, m -> m.coverage().size(), bounds.maxCoverageEntries(), Refusal.TOO_MANY_COVERAGE_ENTRIES);
        leaveOut(measures, out, needed, Measure::items, bounds.maxItems(), Refusal.TOO_MANY_ITEMS);
        Map<String, SourceFacts> loaded = new TreeMap<>();
        measures.forEach((source, m) -> {
            if (!out.containsKey(source)) {
                List<ObjectState> objects = new ArrayList<>();
                List<RelationshipState> relationships = new ArrayList<>();
                try {
                    // The time that counting took is of the same source.
                    read(session, source, sources.get(source).only(), bounds.maxItems(), nanoTime.getAsLong() - m.nanos(), objects::add, relationships::add);
                    loaded.put(source, new SourceFacts(m.state(), objects, relationships, m.coverage(), sources.get(source).only(), Optional.empty()));
                } catch (Stop stop) {
                    out.put(source, stop.refused.reason());
                }
            }
        });
        Map<String, LeftOut> leftOut = new TreeMap<>();
        out.forEach((source, limit) -> leftOut.put(source, new LeftOut(measures.get(source).state(), measures.get(source).coverage(), limit)));
        return new Fitted(new Loaded(session.context(), loaded), leftOut);
    }

    private static void leaveOut(Map<String, Measure> measures, Map<String, Refusal> out, String needed, ToIntFunction<Measure> size, int bound,
            Refusal limit) {
        while (true) {
            Map<String, Integer> in = new TreeMap<>();
            measures.forEach((source, m) -> {
                if (!out.containsKey(source)) {
                    in.put(source, size.applyAsInt(m));
                }
            });
            if (in.values().stream().mapToLong(Integer::longValue).sum() <= bound) {
                return;
            }
            if (in.getOrDefault(needed, 0) <= bound) {
                in.remove(needed); // The others make room for it.
            }
            int largest = Collections.max(in.values());
            out.put(in.entrySet().stream().filter(e -> e.getValue() == largest).findFirst().orElseThrow().getKey(), limit);
        }
    }

    private static Map<String, Selection> everything(Collection<String> sources) {
        Map<String, Selection> selected = new TreeMap<>();
        sources.forEach(s -> selected.put(s, Selection.EVERYTHING));
        return selected;
    }

    /**
     * @param alongside reads something else from the same snapshot, after the sources were found and before their items. It
     *     has its own bounds; the time it takes counts for the deadline of the load
     */
    Load load(Collection<String> sources, Consumer<ProjectionSession> alongside) {
        return load(everything(sources), alongside);
    }

    private Load load(Map<String, Selection> sources, Consumer<ProjectionSession> alongside) {
        return load(sources.keySet(), s -> new Reading(sources.get(s.source()).only(), Optional.empty()), alongside);
    }

    Load loadOnly(Collection<String> sources, Function<SourceState, Optional<Reads>> reads, Consumer<ProjectionSession> alongside) {
        return load(sources, s -> {
            Optional<Reads> read = reads.apply(s);
            return new Reading(read.map(Reads::types), read.flatMap(Reads::reader).map(Supplier::get));
        }, alongside);
    }

    /** What is read of one source: everything, or some types; and who takes the items, if they are not kept. */
    private record Reading(Optional<ItemTypes> only, Optional<Reads.Reader> reader) {
    }

    private Load load(Collection<String> sources, Function<SourceState, Reading> readings, Consumer<ProjectionSession> alongside) {
        Set<String> keys = new TreeSet<>(sources);
        if (keys.isEmpty()) {
            throw new IllegalArgumentException("a load names at least one source");
        }
        if (keys.size() > bounds.maxSources()) {
            return new Refused(Refusal.TOO_MANY_SOURCES, null, bounds);
        }
        long start = nanoTime.getAsLong();
        try {
            Loaded loaded = projection.read(session -> load(session, keys, readings, start, alongside));
            checkTime(null, start);
            return loaded;
        } catch (Stop stop) {
            return stop.refused;
        }
    }

    private Loaded load(ProjectionSession session, Set<String> keys, Function<SourceState, Reading> readings, long start,
            Consumer<ProjectionSession> alongside) {
        // Every source is looked up first: an unknown one is refused before any item is read.
        Map<String, SourceState> states = new TreeMap<>();
        for (String key : keys) {
            Optional<SourceState> state = session.source(key);
            // Before the time: a refusal for the time is about a source that exists.
            states.put(key, state.orElseThrow(() -> refuse(Refusal.UNKNOWN_SOURCE, key)));
            checkTime(key, start);
        }
        alongside.accept(session);
        checkTime(null, start);
        Map<String, SourceFacts> result = new TreeMap<>();
        int left = bounds.maxItems();
        int coverageLeft = bounds.maxCoverageEntries();
        for (Map.Entry<String, SourceState> e : states.entrySet()) {
            String key = e.getKey();
            Reading reading = readings.apply(e.getValue());
            List<ObjectState> objects = new ArrayList<>();
            List<RelationshipState> relationships = new ArrayList<>();
            left -= read(session, key, reading.only(), left, start,
                    reading.reader().<Consumer<ObjectState>>map(r -> r::object).orElse(objects::add),
                    reading.reader().<Consumer<RelationshipState>>map(r -> r::relationship).orElse(relationships::add));
            List<CoverageEntryState> coverage = session.coverage(key);
            checkTime(key, start);
            coverageLeft -= coverage.size();
            if (coverageLeft < 0) {
                throw refuse(Refusal.TOO_MANY_COVERAGE_ENTRIES, key);
            }
            result.put(key, new SourceFacts(e.getValue(), objects, relationships, coverage, reading.only(), reading.reader()));
        }
        return new Loaded(session.context(), result);
    }

    /**
     * Reads the items of a source, of every type or of some.
     *
     * @param objects takes the objects one by one, as {@code relationships} the relationships
     * @return how many there are, at most {@code left}
     */
    private int read(ProjectionSession session, String source, Optional<ItemTypes> only, int left, long start, Consumer<ObjectState> objects,
            Consumer<RelationshipState> relationships) {
        int count = 0;
        // The order is by type and then by identifier, and no identifier comes before the empty one.
        for (Optional<String> type : types(only.map(ItemTypes::objects))) {
            count += this.<ObjectState, ObjectKey>drain(source, left - count, start, type.map(t -> new ObjectKey(t, "")),
                    o -> type.isEmpty() || o.type().equals(type.get()), (after, limit) -> session.objects(source, after, limit),
                    o -> new ObjectKey(o.type(), o.nativeId()), objects);
        }
        for (Optional<String> type : types(only.map(ItemTypes::relationships))) {
            count += this.<RelationshipState, RelationshipKey>drain(source, left - count, start,
                    type.map(t -> new RelationshipKey(t, "", "", "", "")), r -> type.isEmpty() || r.type().equals(type.get()),
                    (after, limit) -> session.relationships(source, after, limit),
                    r -> new RelationshipKey(r.type(), r.from().type(), r.from().nativeId(), r.to().type(), r.to().nativeId()), relationships);
        }
        return count;
    }

    /** Each type to read by itself, or once everything. */
    private static List<Optional<String>> types(Optional<SortedSet<String>> only) {
        return only.map(types -> types.stream().map(Optional::of).toList()).orElse(List.of(Optional.empty()));
    }

    private void checkTime(String source, long start) {
        if (nanoTime.getAsLong() - start > bounds.maxDuration().toNanos()) {
            throw refuse(Refusal.TIME_LIMIT, source);
        }
    }

    /**
     * Reads a list to its end: an <b>empty</b> page. A page shorter than asked is not the end, because the
     * session caps the page size without saying so. Every page must bring only keys never seen before;
     * together with the bound on items, this ends every load. The next page starts after the last key of this
     * one. The order is the database's, so it cannot be checked here; the session compares and sorts by it in
     * one statement, which is what leaves nothing out ({@code SourceLoaderIT} compares with a full read).
     *
     * @param first the position to start after
     * @param wanted false for the first item after the last one to read: the list ends there
     * @param into takes every item, page by page; if the load is refused, what it took is worth nothing
     * @return how many there are
     */
    private <T, K> int drain(String source, int left, long start, Optional<K> first, Predicate<T> wanted,
            BiFunction<Optional<K>, Integer, List<T>> page, Function<T, K> key, Consumer<T> into) {
        int count = 0;
        Set<K> seen = new HashSet<>();
        Optional<K> after = first;
        while (true) {
            // One more than what is left tells "exactly at the bound" from "above it".
            int limit = (int) Math.min(bounds.pageSize(), left - count + 1L);
            List<T> next = page.apply(after, limit);
            // Before looking at the page: an empty one that came late does not end the load successfully.
            checkTime(source, start);
            if (next.isEmpty()) {
                return count;
            }
            if (next.size() > limit) {
                throw new PagingContractException("a page of " + source + " has " + next.size() + " items, asked for " + limit);
            }
            for (T item : next) {
                if (!seen.add(key.apply(item))) {
                    throw new PagingContractException("a page of " + source + " repeats an item already read");
                }
            }
            List<T> kept = next.stream().takeWhile(wanted).toList();
            count += kept.size();
            if (count > left) {
                throw refuse(Refusal.TOO_MANY_ITEMS, source);
            }
            kept.forEach(into);
            if (kept.size() < next.size()) {
                return count;
            }
            after = Optional.of(key.apply(next.getLast()));
        }
    }

    private Stop refuse(Refusal reason, String source) {
        return new Stop(new Refused(reason, source, bounds));
    }
}
