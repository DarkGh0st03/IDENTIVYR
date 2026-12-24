package io.identivyr.app.core.access;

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
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.function.BiFunction;
import java.util.function.Consumer;
import java.util.function.Function;
import java.util.function.LongSupplier;

/**
 * Loads whole sources for an access evaluation (M2-1, ADR-045 §5): everything the projection says about
 * them, read in <b>one</b> projection session, or nothing.
 *
 * <p>The loader reads {@link CurrentStateProjection} only: no observation table, no second projection, no
 * interpretation of an item. Its answers cannot be confused with each other:
 *
 * <ul>
 *   <li>{@link Loaded}: every item of every requested source. {@link SourceFacts#summary()} describes its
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

    /** The requested sources, whole, from one snapshot at one evaluation time. */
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
    public record Refused(Refusal reason, String source, Bounds bounds) implements Load {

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

    /** One source as the projection gives it, in the projection's order. */
    public record SourceFacts(SourceState state, List<ObjectState> objects, List<RelationshipState> relationships,
            List<CoverageEntryState> coverage) {

        public SourceFacts {
            Objects.requireNonNull(state, "state");
            objects = List.copyOf(objects);
            relationships = List.copyOf(relationships);
            coverage = List.copyOf(coverage);
        }

        public CoverageSummary summary() {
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
     * @param alongside reads something else from the same snapshot, after the sources were found and before their items. It
     *     has its own bounds; the time it takes counts for the deadline of the load
     */
    Load load(Collection<String> sources, Consumer<ProjectionSession> alongside) {
        Set<String> keys = new TreeSet<>(sources);
        if (keys.isEmpty()) {
            throw new IllegalArgumentException("a load names at least one source");
        }
        if (keys.size() > bounds.maxSources()) {
            return new Refused(Refusal.TOO_MANY_SOURCES, null, bounds);
        }
        long start = nanoTime.getAsLong();
        try {
            Loaded loaded = projection.read(session -> load(session, keys, start, alongside));
            checkTime(null, start);
            return loaded;
        } catch (Stop stop) {
            return stop.refused;
        }
    }

    private Loaded load(ProjectionSession session, Set<String> keys, long start, Consumer<ProjectionSession> alongside) {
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
            List<ObjectState> objects = this.<ObjectState, ObjectKey>drain(key, left, start,
                    (after, limit) -> session.objects(key, after, limit),
                    o -> new ObjectKey(o.type(), o.nativeId()));
            left -= objects.size();
            List<RelationshipState> relationships = this.<RelationshipState, RelationshipKey>drain(key, left, start,
                    (after, limit) -> session.relationships(key, after, limit),
                    r -> new RelationshipKey(r.type(), r.from().type(), r.from().nativeId(), r.to().type(), r.to().nativeId()));
            left -= relationships.size();
            List<CoverageEntryState> coverage = session.coverage(key);
            checkTime(key, start);
            coverageLeft -= coverage.size();
            if (coverageLeft < 0) {
                throw refuse(Refusal.TOO_MANY_COVERAGE_ENTRIES, key);
            }
            result.put(key, new SourceFacts(e.getValue(), objects, relationships, coverage));
        }
        return new Loaded(session.context(), result);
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
     */
    private <T, K> List<T> drain(String source, int left, long start, BiFunction<Optional<K>, Integer, List<T>> page,
            Function<T, K> key) {
        List<T> items = new ArrayList<>();
        Set<K> seen = new HashSet<>();
        Optional<K> after = Optional.empty();
        while (true) {
            // One more than what is left tells "exactly at the bound" from "above it".
            int limit = (int) Math.min(bounds.pageSize(), left - items.size() + 1L);
            List<T> next = page.apply(after, limit);
            // Before looking at the page: an empty one that came late does not end the load successfully.
            checkTime(source, start);
            if (next.isEmpty()) {
                return items;
            }
            if (next.size() > limit) {
                throw new PagingContractException("a page of " + source + " has " + next.size() + " items, asked for " + limit);
            }
            for (T item : next) {
                if (!seen.add(key.apply(item))) {
                    throw new PagingContractException("a page of " + source + " repeats an item already read");
                }
            }
            items.addAll(next);
            if (items.size() > left) {
                throw refuse(Refusal.TOO_MANY_ITEMS, source);
            }
            after = Optional.of(key.apply(next.getLast()));
        }
    }

    private Stop refuse(Refusal reason, String source) {
        return new Stop(new Refused(reason, source, bounds));
    }
}
