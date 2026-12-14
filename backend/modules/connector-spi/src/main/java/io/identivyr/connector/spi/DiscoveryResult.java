package io.identivyr.connector.spi;

import io.identivyr.observation.ConsistencyClass;
import io.identivyr.observation.Coverage;
import io.identivyr.observation.Cursor;
import io.identivyr.observation.Problem;
import io.identivyr.observation.RunCompletion;
import java.util.List;
import java.util.Optional;

/**
 * What a discovery achieved: coverage per partition and type of the declared boundary, each with its
 * consistency; classified problems; the cursor for the next incremental run (only from connectors
 * that support incremental discovery); the source's version marker; and the identity the source
 * reported for itself (for Kubernetes, the {@code kube-system} namespace UID), if it has one.
 */
public record DiscoveryResult(List<Coverage> coverage, List<Problem> problems, Optional<Cursor> nextCursor,
        Optional<String> sourceVersion, Optional<String> sourceIdentity) {

    public DiscoveryResult {
        if (coverage == null || problems == null || nextCursor == null || sourceVersion == null || sourceIdentity == null) {
            throw new IllegalArgumentException("every discovery result field is required");
        }
        coverage = List.copyOf(coverage);
        problems = List.copyOf(problems);
    }

    /** The run's consistency: the weakest of the entries that observed anything. */
    public ConsistencyClass consistency() {
        return RunCompletion.consistencyOf(coverage);
    }
}
