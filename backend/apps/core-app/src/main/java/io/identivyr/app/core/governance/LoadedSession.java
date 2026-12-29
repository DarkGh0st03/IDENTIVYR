package io.identivyr.app.core.governance;

import io.identivyr.app.core.access.SourceLoader.SourceFacts;
import io.identivyr.observation.projection.CurrentStateProjection.ObjectKey;
import io.identivyr.observation.projection.CurrentStateProjection.ProjectionSession;
import io.identivyr.observation.projection.CurrentStateProjection.RelationshipKey;
import io.identivyr.observation.projection.Projection.CoverageEntryState;
import io.identivyr.observation.projection.Projection.EvaluationContext;
import io.identivyr.observation.projection.Projection.ObjectState;
import io.identivyr.observation.projection.Projection.RelationshipState;
import io.identivyr.observation.projection.Projection.SourceState;
import java.util.HashMap;
import java.util.IdentityHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.function.Function;

/**
 * What a session of the projection said, after it was closed: every source by its state, and the items of the ones that were
 * loaded, in the order of the projection. The others have none here. It is read from the first page to the last, and
 * refuses anything else: it cannot tell the order of the database.
 */
final class LoadedSession implements ProjectionSession {

    private final EvaluationContext context;
    private final List<SourceState> all;
    private final Map<String, SourceFacts> loaded;
    /** Where the last page of a list ended. */
    private final Map<List<?>, Integer> read = new IdentityHashMap<>();

    LoadedSession(EvaluationContext context, List<SourceState> all, Map<String, SourceFacts> loaded) {
        this.context = context;
        this.all = List.copyOf(all);
        this.loaded = new HashMap<>(loaded);
    }

    @Override
    public EvaluationContext context() {
        return context;
    }

    @Override
    public List<SourceState> sources() {
        return all;
    }

    @Override
    public Optional<SourceState> source(String source) {
        return all.stream().filter(s -> s.source().equals(source)).findFirst();
    }

    @Override
    public List<CoverageEntryState> coverage(String source) {
        return loaded.containsKey(source) ? loaded.get(source).coverage() : List.of();
    }

    @Override
    public List<ObjectState> objects(String source, Optional<ObjectKey> after, int limit) {
        return loaded.containsKey(source) ? page(loaded.get(source).objects(), after, limit, o -> new ObjectKey(o.type(), o.nativeId())) : List.of();
    }

    @Override
    public List<RelationshipState> relationships(String source, Optional<RelationshipKey> after, int limit) {
        return loaded.containsKey(source) ? page(loaded.get(source).relationships(), after, limit,
                r -> new RelationshipKey(r.type(), r.from().type(), r.from().nativeId(), r.to().type(), r.to().nativeId())) : List.of();
    }

    private <T, K> List<T> page(List<T> items, Optional<K> after, int limit, Function<T, K> key) {
        int from = after.isEmpty() ? 0 : read.getOrDefault(items, 0);
        if (after.isPresent() && (from == 0 || !Objects.equals(key.apply(items.get(from - 1)), after.get()))) {
            throw new IllegalStateException("a loaded source is read page after page");
        }
        int to = Math.min(items.size(), from + limit);
        read.put(items, to);
        return items.subList(from, to);
    }
}
