package io.identivyr.access;

import static io.identivyr.access.InvalidAccessResultException.require;

import io.identivyr.observation.projection.ProjectionEvidence.EntryKey;
import java.util.Collections;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;

/**
 * The coverage entries, by source, on which an answer to a query depends. It names partitions and types from
 * the start, so that a filtered read can replace the whole-source load later without changing an evaluator.
 */
public record DependencyRequest(Map<String, Set<EntryKey>> entries) {

    public DependencyRequest {
        Map<String, Set<EntryKey>> copy = new TreeMap<>();
        entries.forEach((source, keys) -> {
            require(source != null && !source.isBlank(), "a dependency needs a source");
            require(!keys.isEmpty(), "a source of a request needs at least one entry");
            copy.put(source, Collections.unmodifiableSet(new TreeSet<>(keys)));
        });
        entries = Collections.unmodifiableMap(copy);
    }

    public Set<String> sources() {
        return entries.keySet();
    }
}
