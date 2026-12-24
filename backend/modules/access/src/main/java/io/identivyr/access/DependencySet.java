package io.identivyr.access;

import static io.identivyr.access.InvalidAccessResultException.require;

import io.identivyr.observation.projection.Projection.CoverageEntryState;
import io.identivyr.observation.projection.Projection.EntryResult;
import io.identivyr.observation.projection.Projection.EvidenceScope;
import io.identivyr.observation.projection.Projection.FreshnessState;
import io.identivyr.observation.projection.Projection.IdentityConfidence;
import io.identivyr.observation.projection.Projection.SourceState;
import io.identivyr.observation.projection.ProjectionEvidence.EntryKey;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Collections;
import java.util.EnumSet;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;

/**
 * The coverage entries an absence relies on, and what they allow it to say (ADR-044 §2.1). Every condition
 * is an allow-list: a state that is not listed, including one added to the projection later, allows nothing.
 * Entries that were asked for and not reported stay in the set, as {@code missing}.
 */
public record DependencySet(List<Entry> entries, Set<Missing> missing) {

    /** An entry as the projection gives it, with the identity confidence of its source. */
    public record Entry(String source, CoverageEntryState state, IdentityConfidence identity) {

        private static final Set<EntryResult> RESULTS = EnumSet.of(EntryResult.COMPLETE_ELIGIBLE);
        private static final Set<FreshnessState> AGES = EnumSet.of(FreshnessState.FRESH, FreshnessState.STALE);
        private static final Set<IdentityConfidence> SETTLED =
                EnumSet.of(IdentityConfidence.CONFIRMED, IdentityConfidence.NOT_APPLICABLE);
        private static final Set<IdentityConfidence> USABLE = EnumSet.of(IdentityConfidence.CONFIRMED,
                IdentityConfidence.NOT_APPLICABLE, IdentityConfidence.NOT_RECENTLY_CONFIRMED, IdentityConfidence.UNIDENTIFIED);

        public Entry {
            require(source != null && !source.isBlank(), "a dependency needs a source");
            Objects.requireNonNull(state, "coverage entry");
            Objects.requireNonNull(identity, "identity confidence");
        }

        public static Entry of(SourceState source, CoverageEntryState state) {
            return new Entry(source.source(), state, source.identityConfidence());
        }

        /** Conditions that forbid any conclusion from an absence in this entry. */
        private void blocking(Set<Reason> out) {
            add(out, !RESULTS.contains(state.latestResult()), "coverage-" + code(state.latestResult()));
            add(out, !state.inConfiguredScope(), "outside-configured-scope");
            add(out, !Boolean.TRUE.equals(state.requestedByLatestAttempt()), "not-requested-by-latest-attempt");
            FreshnessState age = state.freshness() == null ? null : state.freshness().state();
            add(out, age == null || !AGES.contains(age), "freshness-" + (age == null ? "missing" : code(age)));
            add(out, !USABLE.contains(identity), "identity-in-question");
            add(out, state.scope() == null, "consistency-scope-not-recorded");
        }

        /** Conditions that allow the conclusion, but not as a contemporary one. */
        private void qualifying(Set<Reason> out) {
            add(out, state.freshness().state() != FreshnessState.FRESH, "coverage-not-fresh");
            add(out, !SETTLED.contains(identity), "identity-not-recently-confirmed");
            add(out, state.findings().stream().anyMatch(f ->
                    f.reason() == io.identivyr.observation.projection.Projection.Reason.RUN_ORDER_AMBIGUOUS), "run-order-ambiguous");
        }

        private void add(Set<Reason> out, boolean when, String code) {
            if (when) {
                out.add(new Reason(code, name(source, state.entry())));
            }
        }

        private static String code(Enum<?> e) {
            return e.name().toLowerCase(java.util.Locale.ROOT).replace('_', '-');
        }
    }

    /** An entry that was asked for and that the projection does not report. */
    public record Missing(String source, EntryKey entry) implements Comparable<Missing> {

        public Missing {
            require(source != null && !source.isBlank(), "a dependency needs a source");
            Objects.requireNonNull(entry, "entry");
        }

        @Override
        public int compareTo(Missing o) {
            int c = source.compareTo(o.source);
            return c != 0 ? c : entry.compareTo(o.entry);
        }
    }

    private record Scope(String source, EvidenceScope scope) {
    }

    public DependencySet {
        Map<Missing, Entry> byKey = new TreeMap<>();
        for (Entry e : entries) {
            Entry other = byKey.putIfAbsent(new Missing(e.source(), e.state().entry()), e);
            require(other == null || other.equals(e), "two different states for one coverage entry");
        }
        missing = Collections.unmodifiableSet(new TreeSet<>(missing));
        require(missing.stream().noneMatch(byKey::containsKey), "a coverage entry is both reported and missing");
        entries = List.copyOf(byKey.values());
    }

    public static DependencySet of(Collection<Entry> entries) {
        return new DependencySet(List.copyOf(entries), Set.of());
    }

    /** Finds every requested entry in what was loaded; one that is not there is kept as missing. */
    public static DependencySet resolve(DependencyRequest request, Collection<Entry> loaded) {
        List<Entry> found = new ArrayList<>();
        Set<Missing> missing = new TreeSet<>();
        request.entries().forEach((source, keys) -> keys.forEach(key -> {
            List<Entry> hits = loaded.stream().filter(e -> e.source().equals(source) && e.state().entry().equals(key)).toList();
            if (hits.isEmpty()) {
                missing.add(new Missing(source, key));
            }
            found.addAll(hits);
        }));
        return new DependencySet(found, missing);
    }

    /** Why nothing can be concluded from an absence here; empty if something can. */
    public Set<Reason> blocking() {
        Set<Reason> out = new TreeSet<>();
        if (entries.isEmpty() && missing.isEmpty()) {
            out.add(Reason.of("no-dependency-entry"));
        }
        missing.forEach(m -> out.add(new Reason("coverage-not-reported", name(m.source(), m.entry()))));
        entries.forEach(e -> e.blocking(out));
        return Collections.unmodifiableSet(out);
    }

    /** Why the conclusion is not contemporary; empty if it is. Meaningful only when nothing blocks. */
    public Set<Reason> qualifying() {
        Set<Reason> out = new TreeSet<>();
        entries.forEach(e -> e.qualifying(out));
        Set<Scope> scopes = new HashSet<>();
        entries.forEach(e -> scopes.add(new Scope(e.source(), e.state().scope())));
        if (scopes.size() > 1) {
            out.add(Reason.of("cross-consistency-scope"));
        }
        return Collections.unmodifiableSet(out);
    }

    /**
     * Why something of these entries may exist and not be in what was loaded; empty if nothing can. What qualifies an absence
     * counts too: what appeared after the last reading is in no list, and nothing else would say so.
     */
    public Set<Reason> omissions() {
        Set<Reason> out = new TreeSet<>(blocking());
        for (Entry e : entries) {
            Set<Reason> own = new TreeSet<>();
            e.blocking(own);
            if (own.isEmpty()) {
                e.qualifying(out);
            }
        }
        return Collections.unmodifiableSet(out);
    }

    /** What the digest says about the set: the entries and the scope each was read in. */
    List<List<Object>> parts() {
        return entries.stream().map(e -> {
            EntryKey k = e.state().entry();
            List<Object> parts = new ArrayList<>(List.of(e.source(), k.kind(), k.type()));
            parts.add(k.partition());
            parts.add(e.state().scope() == null ? null : e.state().scope().runId());
            parts.add(e.state().scope() == null ? null : e.state().scope().key());
            return parts;
        }).toList();
    }

    private static String name(String source, EntryKey key) {
        return source + "/" + (key.partition() == null ? "(no partition)" : key.partition()) + "/" + key.type();
    }
}
