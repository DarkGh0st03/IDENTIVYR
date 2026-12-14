package io.identivyr.observation;

import java.time.Instant;
import java.util.HashSet;
import java.util.List;
import java.util.Optional;
import java.util.regex.Pattern;

/**
 * Closes a run. The core publishes the run's observations atomically when it accepts a completion
 * whose outcome is complete or partial, and only if every announced batch has arrived.
 *
 * @param run the run
 * @param outcome must equal {@link RunOutcome#of} the coverage
 * @param consistency the weakest consistency of the entries that observed anything (complete or
 *     partial), {@link ConsistencyClass#FUZZY} if none did; derived, never asserted independently
 * @param batchCount number of batches delivered, numbered {@code 0..batchCount-1}
 * @param objectCount total object observations across those batches
 * @param relationshipCount total relationship observations across those batches
 * @param coverage one entry per partition and type of the run's boundary
 * @param problems classified problems, at most {@value #MAX_PROBLEMS}
 * @param nextCursor where the next incremental run starts; only after a complete run
 * @param sourceVersion the source's own version marker, if any (file digests, a USN bracket)
 * @param sourceIdentity the identity the source itself reported for the instance observed (for
 *     Kubernetes, the UID of the {@code kube-system} namespace: a recreated cluster has another), if
 *     the source has one; runs are equivalent only with equal source identities
 * @param finishedAt when the connector finished reading
 */
public record RunCompletion(RunId run, RunOutcome outcome, ConsistencyClass consistency, int batchCount,
        long objectCount, long relationshipCount, List<Coverage> coverage, List<Problem> problems,
        Optional<Cursor> nextCursor, Optional<String> sourceVersion, Optional<String> sourceIdentity,
        Instant finishedAt) {

    public static final int MAX_PROBLEMS = 100;
    static final Pattern SOURCE_VERSION = Pattern.compile("[0-9A-Za-z][0-9A-Za-z.:,;=/+_-]{0,511}");
    public static final Pattern SOURCE_IDENTITY = Pattern.compile("[0-9A-Za-z][0-9A-Za-z.:_-]{0,127}");

    public RunCompletion {
        Checks.present(run, "run id");
        Checks.present(outcome, "outcome");
        Checks.present(consistency, "consistency class");
        Checks.count(batchCount, "batch count");
        Checks.count(objectCount, "object count");
        Checks.count(relationshipCount, "relationship count");
        Checks.present(coverage, "coverage");
        Checks.present(problems, "problems");
        Checks.present(nextCursor, "next cursor");
        Checks.present(sourceVersion, "source version");
        Checks.present(sourceIdentity, "source identity");
        Checks.present(finishedAt, "finished at");
        sourceVersion.ifPresent(v -> Checks.match(v, SOURCE_VERSION, "source version"));
        sourceIdentity.ifPresent(v -> Checks.match(v, SOURCE_IDENTITY, "source identity"));
        coverage = List.copyOf(coverage);
        problems = List.copyOf(problems);
        if (coverage.isEmpty()) {
            throw new InvalidObservationException("coverage must report at least one entry");
        }
        Checks.atMost(coverage, CoverageBoundary.MAX_ENTRIES, "coverage");
        Checks.atMost(problems, MAX_PROBLEMS, "problems");
        if (new HashSet<>(coverage.stream().map(Coverage::entry).toList()).size() != coverage.size()) {
            throw new InvalidObservationException("coverage reports a partition and type more than once");
        }
        if (outcome != RunOutcome.of(coverage)) {
            throw new InvalidObservationException("outcome does not follow from the coverage");
        }
        if (consistency != consistencyOf(coverage)) {
            throw new InvalidObservationException("consistency does not follow from the coverage");
        }
        if (outcome != RunOutcome.COMPLETE && nextCursor.isPresent()) {
            throw new InvalidObservationException("only a complete run may advance the cursor");
        }
        long observed = coverage.stream().mapToLong(Coverage::observed).sum();
        if (observed != objectCount + relationshipCount) {
            throw new InvalidObservationException("coverage counts do not add up to the delivered observations");
        }
    }

    /** The weakest consistency of the entries that observed anything; FUZZY if none did. */
    public static ConsistencyClass consistencyOf(List<Coverage> coverage) {
        return ConsistencyClass.weakest(coverage.stream()
                .filter(c -> c.status() == CoverageStatus.COMPLETE || c.status() == CoverageStatus.PARTIAL)
                .map(Coverage::consistency)
                .toList());
    }
}
