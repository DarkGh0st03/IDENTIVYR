package io.identivyr.app.core.access;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatIllegalArgumentException;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.identivyr.app.core.access.SourceLoader.Bounds;
import io.identivyr.app.core.access.SourceLoader.CoverageSummary;
import io.identivyr.app.core.access.SourceLoader.Fitted;
import io.identivyr.app.core.access.SourceLoader.LeftOut;
import io.identivyr.app.core.access.SourceLoader.Load;
import io.identivyr.app.core.access.SourceLoader.Loaded;
import io.identivyr.app.core.access.SourceLoader.PagingContractException;
import io.identivyr.app.core.access.SourceLoader.Refusal;
import io.identivyr.app.core.access.SourceLoader.Refused;
import io.identivyr.app.core.access.SourceLoader.Selection;
import io.identivyr.observation.projection.CurrentStateProjection;
import io.identivyr.observation.projection.CurrentStateProjection.ObjectKey;
import io.identivyr.observation.projection.CurrentStateProjection.ProjectionSession;
import io.identivyr.observation.projection.CurrentStateProjection.RelationshipKey;
import io.identivyr.observation.projection.Projection.Applicability;
import io.identivyr.observation.projection.Projection.CoverageEntryState;
import io.identivyr.observation.projection.Projection.EndpointState;
import io.identivyr.observation.projection.Projection.EntryResult;
import io.identivyr.observation.projection.Projection.EvaluationContext;
import io.identivyr.observation.projection.Projection.Freshness;
import io.identivyr.observation.projection.Projection.FreshnessState;
import io.identivyr.observation.projection.Projection.ObjectState;
import io.identivyr.observation.projection.Projection.RelationshipState;
import io.identivyr.observation.projection.Projection.SourceState;
import io.identivyr.observation.projection.ProjectionEvidence.EntryKey;
import io.identivyr.observation.projection.ProjectionEvidence.Kind;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Random;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;
import java.util.stream.Collectors;
import java.util.stream.IntStream;
import java.util.stream.Stream;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/** The loader's own rules, over a projection held in memory (the real one: {@code SourceLoaderIT}). */
class SourceLoaderTest {

    /** A projection whose session returns at most {@code cap} items per page, as the real one does silently. */
    private static class Memory implements CurrentStateProjection, ProjectionSession {

        final Map<String, List<ObjectState>> objects = new TreeMap<>();
        final Map<String, List<RelationshipState>> relationships = new TreeMap<>();
        final List<CoverageEntryState> coverage = new ArrayList<>();
        final AtomicInteger sessions = new AtomicInteger();
        final AtomicInteger open = new AtomicInteger();
        final AtomicInteger pages = new AtomicInteger();
        final Map<String, Integer> objectsRead = new TreeMap<>();
        int cap = 500;

        Memory with(String source, int objectCount, int relationshipCount) {
            objects.put(source, IntStream.range(0, objectCount).mapToObj(i -> object(source, "o%05d".formatted(i))).toList());
            relationships.put(source, IntStream.range(0, relationshipCount)
                    .mapToObj(i -> relationship(source, "r%05d".formatted(i))).toList());
            return this;
        }

        @Override
        public <T> T read(Reader<T> reader) {
            sessions.incrementAndGet();
            open.incrementAndGet();
            try {
                return reader.read(this);
            } finally {
                open.decrementAndGet();
            }
        }

        @Override
        public EvaluationContext context() {
            return new EvaluationContext(Instant.EPOCH, "cfg", Map.of());
        }

        @Override
        public List<SourceState> sources() {
            throw new AssertionError("the loader asks only for the sources it was given");
        }

        @Override
        public Optional<SourceState> source(String source) {
            return objects.containsKey(source) ? Optional.of(state(source)) : Optional.empty();
        }

        @Override
        public List<CoverageEntryState> coverage(String source) {
            return coverage;
        }

        @Override
        public List<ObjectState> objects(String source, Optional<ObjectKey> after, int limit) {
            List<ObjectState> page = page(objects.get(source), after.map(k -> k.type() + "\0" + k.nativeId()), limit, o -> o.type() + "\0" + o.nativeId());
            objectsRead.merge(source, page.size(), Integer::sum);
            return page;
        }

        @Override
        public List<RelationshipState> relationships(String source, Optional<RelationshipKey> after, int limit) {
            return page(relationships.get(source), after.map(RelationshipKey::fromNativeId), limit, r -> r.from().nativeId());
        }

        private <T> List<T> page(List<T> all, Optional<String> after, int limit, java.util.function.Function<T, String> id) {
            pages.incrementAndGet();
            return all.stream().filter(x -> after.isEmpty() || id.apply(x).compareTo(after.get()) > 0)
                    .limit(Math.min(limit, cap)).toList();
        }
    }

    private static ObjectState object(String source, String id) {
        return object(source, "t", id);
    }

    private static ObjectState object(String source, String type, String id) {
        return new ObjectState(source, type, id, "p", Applicability.CONTEMPORARY, List.of(), "OBSERVED", null, null, null, null,
                null, null, null);
    }

    private static RelationshipState relationship(String source, String id) {
        return new RelationshipState(source, "t", new EndpointState("t", id, true, Applicability.CONTEMPORARY, "p", null),
                new EndpointState("t", "to", true, Applicability.CONTEMPORARY, "p", null), "p", Applicability.CONTEMPORARY,
                List.of(), "OBSERVED", null, null, null, null, null, null, null);
    }

    private static SourceState state(String source) {
        return new SourceState(source, true, null, null, List.of(), null, null, null, null, null, null, null, List.of(), 0,
                false, null, List.of(), null, List.of(), null, null, List.of(), null);
    }

    private static CoverageEntryState entry(boolean configured, EntryResult result) {
        return new CoverageEntryState(new EntryKey("p", Kind.OBJECT, "t" + configured + result), configured, true, result, null,
                null, null, null, null, new Freshness(FreshnessState.FRESH, null, null, null, Duration.ofHours(1)), List.of(),
                null);
    }

    private static Load load(Memory m, int maxItems, int pageSize, String... sources) {
        return new SourceLoader(m, new Bounds(3, maxItems, 50, pageSize, Duration.ofMinutes(1))).load(List.of(sources));
    }

    @Test
    @DisplayName("Every item is read, whatever the page size and the session's silent cap")
    void shortPagesAreNotTheEnd() {
        for (int pageSize : new int[] {1, 2, 7, 10, 1000}) {
            for (int cap : new int[] {1, 3, 10, 11, 500}) {
                Memory m = new Memory().with("s", 23, 31);
                m.cap = cap;
                Loaded loaded = (Loaded) load(m, 1000, pageSize, "s");
                assertThat(loaded.sources().get("s").objects()).as("page %s, cap %s", pageSize, cap)
                        .containsExactlyElementsOf(m.objects.get("s"));
                assertThat(loaded.sources().get("s").relationships()).containsExactlyElementsOf(m.relationships.get("s"));
            }
        }
    }

    @Test
    @DisplayName("At the bound the load succeeds; one above it is refused, in objects, relationships or another source")
    void boundOnItems() {
        assertThat(load(new Memory().with("s", 40, 60), 100, 7, "s")).isInstanceOf(Loaded.class);
        assertThat(load(new Memory().with("s", 100, 0), 100, 7, "s")).isInstanceOf(Loaded.class);
        assertThat(load(new Memory().with("s", 101, 0), 100, 7, "s")).isEqualTo(refused(Refusal.TOO_MANY_ITEMS, "s", 100, 7));
        assertThat(load(new Memory().with("s", 40, 61), 100, 7, "s")).isEqualTo(refused(Refusal.TOO_MANY_ITEMS, "s", 100, 7));
        assertThat(load(new Memory().with("a", 50, 50).with("b", 0, 0), 100, 7, "a", "b")).isInstanceOf(Loaded.class);
        assertThat(load(new Memory().with("a", 50, 50).with("b", 1, 0), 100, 7, "a", "b"))
                .isEqualTo(refused(Refusal.TOO_MANY_ITEMS, "b", 100, 7));
    }

    private static Refused refused(Refusal reason, String source, int maxItems, int pageSize) {
        return new Refused(reason, source, new Bounds(3, maxItems, 50, pageSize, Duration.ofMinutes(1)));
    }

    @Test
    @DisplayName("A load far above the bound stops there: it does not read the rest of the source")
    void refusalStopsReading() {
        Memory m = new Memory().with("s", 10_000, 0);
        load(m, 100, 10, "s");
        assertThat(m.pages.get()).isLessThanOrEqualTo(11);
    }

    @Test
    @DisplayName("An unknown source refuses the whole load before any item is read; it is not an empty source")
    void unknownSource() {
        Memory m = new Memory().with("known", 5, 5);
        assertThat(load(m, 100, 10, "known", "missing")).isEqualTo(refused(Refusal.UNKNOWN_SOURCE, "missing", 100, 10));
        assertThat(m.pages.get()).isZero();
    }

    @Test
    @DisplayName("Too many sources are refused without a session; no source at all is a caller's error")
    void boundOnSources() {
        Memory m = new Memory().with("s", 1, 1);
        assertThat(load(m, 100, 10, "a", "b", "c", "d")).isEqualTo(refused(Refusal.TOO_MANY_SOURCES, null, 100, 10));
        assertThat(m.sessions.get()).isZero();
        assertThatIllegalArgumentException().isThrownBy(() -> load(m, 100, 10));
    }

    @Test
    @DisplayName("Several sources, and a source named twice, are read once each in one session")
    void oneSession() {
        Memory m = new Memory().with("a", 3, 2).with("b", 4, 1);
        Loaded loaded = (Loaded) load(m, 100, 2, "b", "a", "b");
        assertThat(m.sessions.get()).isEqualTo(1);
        assertThat(loaded.sources().keySet()).containsExactly("a", "b");
        assertThat(loaded.sources().get("b").objects()).hasSize(4);
    }

    @Test
    @DisplayName("A source that does not exist is unknown, however late: a refusal for the time names a source that exists")
    void unknownBeforeTime() {
        AtomicLong clock = new AtomicLong();
        Bounds bounds = new Bounds(1, 1000, 50, 1, Duration.ofNanos(5));
        Load load = new SourceLoader(new Memory().with("s", 1, 0), bounds, () -> clock.getAndAdd(100)).load(List.of("canary"));
        assertThat(load).isEqualTo(new Refused(Refusal.UNKNOWN_SOURCE, "canary", bounds));
    }

    @Test
    @DisplayName("The time bound refuses the load; it does not cut it short")
    void boundOnTime() {
        AtomicLong clock = new AtomicLong();
        Bounds bounds = new Bounds(1, 1000, 50, 1, Duration.ofNanos(5));
        Load load = new SourceLoader(new Memory().with("s", 50, 0), bounds, clock::getAndIncrement).load(List.of("s"));
        assertThat(load).isEqualTo(new Refused(Refusal.TIME_LIMIT, "s", bounds));
    }

    /** A session whose calls take one tick each, except the slow one, on a clock that nothing else moves. */
    private static final class Slow extends Memory {

        final AtomicLong clock = new AtomicLong();
        final List<String> calls = new ArrayList<>();
        final int slowCall;

        Slow(int slowCall) {
            this.slowCall = slowCall;
        }

        private void call(String name) {
            calls.add(name);
            clock.addAndGet(calls.size() - 1 == slowCall ? 1000 : 1);
        }

        @Override
        public <T> T read(Reader<T> reader) {
            T result = super.read(reader);
            call("close");
            return result;
        }

        @Override
        public Optional<SourceState> source(String source) {
            call("source");
            return super.source(source);
        }

        @Override
        public List<CoverageEntryState> coverage(String source) {
            call("coverage");
            return super.coverage(source);
        }

        @Override
        public EvaluationContext context() {
            call("context");
            return super.context();
        }

        @Override
        public List<ObjectState> objects(String source, Optional<ObjectKey> after, int limit) {
            List<ObjectState> page = super.objects(source, after, limit);
            call(page.isEmpty() ? "last objects" : "objects");
            return page;
        }

        @Override
        public List<RelationshipState> relationships(String source, Optional<RelationshipKey> after, int limit) {
            List<RelationshipState> page = super.relationships(source, after, limit);
            call(page.isEmpty() ? "last relationships" : "relationships");
            return page;
        }
    }

    @Test
    @DisplayName("The deadline holds after every call, the last empty page, the coverage, the context and the closing included")
    void deadlineAfterEveryCall() {
        Bounds bounds = new Bounds(3, 1000, 50, 2, Duration.ofNanos(500));
        Slow none = new Slow(-1);
        none.with("a", 3, 2).with("b", 0, 1);
        assertThat(new SourceLoader(none, bounds, none.clock::get).load(List.of("a", "b"))).isInstanceOf(Loaded.class);
        assertThat(none.calls).contains("source", "objects", "last objects", "relationships", "last relationships", "coverage",
                "context", "close");
        for (int i = 0; i < none.calls.size(); i++) {
            Slow slow = new Slow(i);
            slow.with("a", 3, 2).with("b", 0, 1);
            Load load = new SourceLoader(slow, bounds, slow.clock::get).load(List.of("a", "b"));
            String at = "call " + i + ", " + none.calls.get(i);
            assertThat(load).as(at).isInstanceOf(Refused.class);
            assertThat(((Refused) load).reason()).as(at).isEqualTo(Refusal.TIME_LIMIT);
            assertThat(slow.open.get()).as("%s: the session is closed", at).isZero();
            if (!List.of("context", "close").contains(none.calls.get(i))) {
                assertThat(slow.calls).as("%s: nothing is read afterwards", at).hasSize(i + 1);
            }
        }
    }

    @Test
    @DisplayName("Exactly at the deadline is in time; the clock may start anywhere, also below zero")
    void deadlineBoundary() {
        for (long origin : new long[] {0, -3, Long.MAX_VALUE - 5}) {
            for (int over : new int[] {0, 1}) {
                Slow s = new Slow(-1);
                s.with("a", 0, 0);
                // source, two empty pages, coverage, context, close: six ticks.
                Bounds bounds = new Bounds(1, 10, 50, 2, Duration.ofNanos(6 - over));
                Load load = new SourceLoader(s, bounds, () -> origin + s.clock.get()).load(List.of("a"));
                assertThat(load).as("from %s, over by %s", origin, over)
                        .isInstanceOf(over == 0 ? Loaded.class : Refused.class);
            }
        }
    }

    @Test
    @DisplayName("Coverage entries are bounded over all sources: at the bound loaded, one above refused without data")
    void boundOnCoverage() {
        Memory m = new Memory().with("a", 1, 0).with("b", 1, 0);
        m.coverage.addAll(List.of(entry(true, EntryResult.COMPLETE_ELIGIBLE), entry(true, EntryResult.PARTIAL)));
        assertThat(new SourceLoader(m, new Bounds(2, 10, 4, 5, Duration.ofMinutes(1))).load(List.of("a", "b")))
                .isInstanceOf(Loaded.class);
        Bounds below = new Bounds(2, 10, 3, 5, Duration.ofMinutes(1));
        assertThat(new SourceLoader(m, below).load(List.of("a", "b")))
                .isEqualTo(new Refused(Refusal.TOO_MANY_COVERAGE_ENTRIES, "b", below));
        assertThat(m.open.get()).isZero();
    }

    @Test
    @DisplayName("A session that repeats items, does not advance or returns too many is an error, never a result")
    void brokenPaging() {
        Memory stuck = new Memory() {
            @Override
            public List<ObjectState> objects(String source, Optional<ObjectKey> after, int limit) {
                return super.objects(source, Optional.empty(), limit);
            }
        };
        assertThatThrownBy(() -> load(stuck.with("s", 5, 0), 100, 2, "s")).isInstanceOf(PagingContractException.class);
        Memory generous = new Memory() {
            @Override
            public List<ObjectState> objects(String source, Optional<ObjectKey> after, int limit) {
                return super.objects(source, after, limit + 1);
            }
        };
        assertThatThrownBy(() -> load(generous.with("s", 5, 0), 100, 2, "s")).isInstanceOf(PagingContractException.class);
    }

    @Test
    @DisplayName("A failure of the projection passes through: it is neither a refusal nor an empty source")
    void failurePassesThrough() {
        Memory broken = new Memory() {
            @Override
            public List<RelationshipState> relationships(String source, Optional<RelationshipKey> after, int limit) {
                throw new IllegalStateException("database");
            }
        };
        assertThatThrownBy(() -> load(broken.with("s", 5, 5), 100, 2, "s")).hasMessage("database");
        assertThat(broken.open.get()).as("the session is closed").isZero();
    }

    private static Map<String, Selection> everything(String... sources) {
        return Stream.of(sources).collect(Collectors.toMap(s -> s, s -> Selection.EVERYTHING));
    }

    private static Map<String, Refusal> limits(Fitted f) {
        return f.leftOut().entrySet().stream().collect(Collectors.toMap(Map.Entry::getKey, e -> e.getValue().limit()));
    }

    @Test
    @DisplayName("What fits: the largest sources are left out one by one until the rest is within the bound, whatever their names")
    void whatFits() {
        Random r = new Random(7);
        int left = 0;
        for (int round = 0; round < 400; round++) {
            Memory m = new Memory();
            List<String> bySize = new ArrayList<>();
            Map<String, Integer> sizes = new TreeMap<>();
            for (String s : List.of("a", "b", "c", "d", "e")) {
                int objects = r.nextInt(6);
                int relationships = r.nextInt(6);
                m.with(s, objects, relationships);
                sizes.put(s, objects + relationships);
                bySize.add(s);
            }
            bySize.sort(Comparator.comparing((String s) -> -sizes.get(s)).thenComparing(s -> s));
            int max = 1 + r.nextInt(30);
            String needed = List.of("a", "b", "c", "d", "e", "none").get(r.nextInt(6));
            if (sizes.getOrDefault(needed, 0) <= max && bySize.remove(needed)) {
                bySize.add(needed);
            }
            Set<String> out = new TreeSet<>();
            while (sizes.entrySet().stream().filter(e -> !out.contains(e.getKey())).mapToInt(Map.Entry::getValue).sum() > max) {
                out.add(bySize.get(out.size()));
            }
            left += out.size();
            Fitted f = (Fitted) new SourceLoader(m, new Bounds(5, max, 50, 1 + r.nextInt(4), Duration.ofMinutes(1)))
                    .loadWhatFits(everything("a", "b", "c", "d", "e"), needed);
            assertThat(limits(f)).as("round %s, %s within %s", round, sizes, max)
                    .isEqualTo(out.stream().collect(Collectors.toMap(s -> s, s -> Refusal.TOO_MANY_ITEMS)));
            assertThat(f.loaded().sources().keySet()).containsExactlyElementsOf(bySize.stream().filter(s -> !out.contains(s)).sorted().toList());
            f.loaded().sources().forEach((s, facts) -> {
                assertThat(facts.objects()).isEqualTo(m.objects.get(s));
                assertThat(facts.relationships()).isEqualTo(m.relationships.get(s));
            });
        }
        assertThat(left).isGreaterThan(200);
    }

    @Test
    @DisplayName("What fits: a source beyond the bound is not read further, and keeps its state and its coverage")
    void leftOut() {
        Memory m = new Memory().with("small", 3, 2).with("large", 5000, 0);
        m.coverage.add(entry(true, EntryResult.COMPLETE_ELIGIBLE));
        Fitted f = (Fitted) new SourceLoader(m, new Bounds(5, 100, 50, 10, Duration.ofMinutes(1))).loadWhatFits(everything("small", "large"), "none");
        assertThat(f.leftOut()).isEqualTo(Map.of("large", new LeftOut(state("large"), m.coverage, Refusal.TOO_MANY_ITEMS)));
        assertThat(m.objectsRead.get("large")).isLessThanOrEqualTo(2 * 101);
        assertThat(m.open.get()).isZero();
        Fitted all = (Fitted) new SourceLoader(m, new Bounds(5, 5005, 50, 500, Duration.ofMinutes(1))).loadWhatFits(everything("small", "large"), "none");
        assertThat(all.leftOut()).isEmpty();
        assertThat(all.loaded().sources().get("large").objects()).hasSize(5000);
    }

    @Test
    @DisplayName("What fits: a source that is slow is left out, and takes no time from the others")
    void slowSource() {
        AtomicLong clock = new AtomicLong();
        Memory m = new Memory() {
            @Override
            public List<ObjectState> objects(String source, Optional<ObjectKey> after, int limit) {
                clock.addAndGet(source.equals("slow") ? 40 : 1);
                return super.objects(source, after, limit);
            }
        }.with("a", 3, 2).with("slow", 30, 0).with("z", 3, 2);
        Bounds bounds = new Bounds(5, 100, 50, 10, Duration.ofNanos(100));
        Fitted f = (Fitted) new SourceLoader(m, bounds, clock::get).loadWhatFits(everything("a", "slow", "z"), "none");
        assertThat(limits(f)).isEqualTo(Map.of("slow", Refusal.TIME_LIMIT));
        assertThat(f.loaded().sources().keySet()).containsExactly("a", "z");
        // Counting and loading are of one source: together they have the time of one.
        Fitted twice = (Fitted) new SourceLoader(m, new Bounds(5, 100, 50, 10, Duration.ofNanos(162)), clock::get).loadWhatFits(everything("a", "slow", "z"), "none");
        assertThat(limits(twice)).isEqualTo(Map.of("slow", Refusal.TIME_LIMIT));
    }

    @Test
    @DisplayName("What fits: by coverage entries too; what is about the request is refused, and a failure stays a failure")
    void whatDoesNotFit() {
        Memory m = new Memory().with("a", 1, 0).with("b", 1, 0);
        m.coverage.addAll(List.of(entry(true, EntryResult.COMPLETE_ELIGIBLE), entry(true, EntryResult.PARTIAL)));
        Fitted f = (Fitted) new SourceLoader(m, new Bounds(2, 10, 3, 5, Duration.ofMinutes(1))).loadWhatFits(everything("a", "b"), "none");
        assertThat(limits(f)).isEqualTo(Map.of("a", Refusal.TOO_MANY_COVERAGE_ENTRIES));
        assertThat(f.leftOut().get("a").coverage()).as("all of them").hasSize(2);
        Bounds bounds = new Bounds(2, 10, 50, 5, Duration.ofMinutes(1));
        assertThat(new SourceLoader(m, bounds).loadWhatFits(everything("a", "b", "c"), "none")).isEqualTo(new Refused(Refusal.TOO_MANY_SOURCES, null, bounds));
        assertThat(new SourceLoader(m, bounds).loadWhatFits(everything("a", "c"), "none")).isEqualTo(new Refused(Refusal.UNKNOWN_SOURCE, "c", bounds));
        Memory broken = new Memory() {
            @Override
            public List<RelationshipState> relationships(String source, Optional<RelationshipKey> after, int limit) {
                throw new IllegalStateException("database");
            }
        };
        assertThatThrownBy(() -> new SourceLoader(broken.with("s", 2, 5), bounds).loadWhatFits(everything("s"), "none")).hasMessage("database");
    }

    @Test
    @DisplayName("What fits: only the selected types are read and counted, wherever they are among the others")
    void severalTypes() {
        for (int pageSize : new int[] {1, 2, 7, 1000}) {
            Memory m = new Memory().with("s", 0, 4);
            m.objects.put("s", List.of("a", "b", "c", "d").stream()
                    .flatMap(t -> IntStream.range(0, t.equals("c") ? 90 : 5).mapToObj(i -> object("s", t, "o" + i))).toList());
            Bounds bounds = new Bounds(3, 14, 50, pageSize, Duration.ofMinutes(1));
            Fitted f = (Fitted) new SourceLoader(m, bounds).loadWhatFits(Map.of("s", Selection.only(Set.of("a", "d", "none"), Set.of("t"))), "none");
            assertThat(f.leftOut()).as("page %s", pageSize).isEmpty();
            assertThat(f.loaded().sources().get("s").objects()).containsExactlyElementsOf(
                    m.objects.get("s").stream().filter(o -> Set.of("a", "d").contains(o.type())).toList());
            assertThat(f.loaded().sources().get("s").relationships()).hasSize(4);
            assertThat(((Fitted) new SourceLoader(m, bounds).loadWhatFits(Map.of("s", Selection.only(Set.of("a"), Set.of("u"))), "none")).loaded().sources()
                    .get("s").relationships()).isEmpty();
        }
    }

    @Test
    @DisplayName("Summary: only configured entries count, every one must support absence, and empty needs that too")
    void content() {
        assertThat(content(1, List.of(entry(true, EntryResult.COMPLETE_ELIGIBLE), entry(false, EntryResult.PARTIAL))))
                .isEqualTo(CoverageSummary.ENTRIES_READ);
        assertThat(content(0, List.of(entry(true, EntryResult.COMPLETE_ELIGIBLE)))).isEqualTo(CoverageSummary.ENTRIES_READ_NO_ITEMS);
        assertThat(content(0, List.of())).as("nothing configured").isEqualTo(CoverageSummary.ENTRIES_NOT_ALL_READ);
        assertThat(content(0, List.of(entry(false, EntryResult.COMPLETE_ELIGIBLE)))).isEqualTo(CoverageSummary.ENTRIES_NOT_ALL_READ);
        for (EntryResult r : EntryResult.values()) {
            if (r != EntryResult.COMPLETE_ELIGIBLE) {
                assertThat(content(0, List.of(entry(true, EntryResult.COMPLETE_ELIGIBLE), entry(true, r)))).as(r.name())
                        .isEqualTo(CoverageSummary.ENTRIES_NOT_ALL_READ);
            }
        }
    }

    private static CoverageSummary content(int objects, List<CoverageEntryState> coverage) {
        Memory m = new Memory().with("s", objects, 0);
        m.coverage.addAll(coverage);
        return ((Loaded) load(m, 100, 10, "s")).sources().get("s").summary();
    }

    @Test
    @DisplayName("Configuration: laboratory defaults, and values outside the ranges stop the core")
    void properties() {
        assertThat(new SourceLoadingProperties(null, null, null, null, null).bounds())
                .isEqualTo(new Bounds(10, 100_000, 10_000, 500, Duration.ofSeconds(60)));
        assertThatIllegalArgumentException().isThrownBy(() -> new SourceLoadingProperties(0, null, null, null, null));
        assertThatIllegalArgumentException().isThrownBy(() -> new SourceLoadingProperties(null, 1_000_001, null, null, null));
        assertThatIllegalArgumentException().isThrownBy(() -> new SourceLoadingProperties(null, null, null, 1001, null));
        assertThatIllegalArgumentException().isThrownBy(() -> new SourceLoadingProperties(null, null, 0, null, null));
        assertThatIllegalArgumentException().isThrownBy(() -> new SourceLoadingProperties(null, null, null, null, Duration.ofHours(1)));
    }
}
