package io.identivyr.app.readplane.connector;

import io.identivyr.connector.spi.ConnectorException;
import io.identivyr.connector.spi.ObservationSink;
import io.identivyr.observation.ConsistencyClass;
import io.identivyr.observation.Coverage;
import io.identivyr.observation.CoverageBoundary;
import io.identivyr.observation.CoverageStatus;
import io.identivyr.observation.ErrorClass;
import io.identivyr.observation.Facts;
import io.identivyr.observation.ObjectObservation;
import io.identivyr.observation.ObservationId;
import io.identivyr.observation.ObservedType;
import io.identivyr.observation.Partition;
import io.identivyr.observation.Problem;
import io.identivyr.observation.RelationshipObservation;
import io.identivyr.observation.RelationshipType;
import io.identivyr.observation.RunCompletion;
import io.identivyr.observation.SourceLocator;
import io.identivyr.observation.SourceObjectRef;
import io.identivyr.observation.Uncertainty;
import java.time.Clock;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Collection;
import java.util.EnumSet;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * What one discovery will emit, and what each coverage entry (partition and type) can claim
 * (M1.3; the same rules as the Kubernetes connector's plan, ADR-039 §2).
 *
 * <p>A connector reads first and plans every observation; then {@link #emit} delivers them, and
 * {@link #coverage} reports each entry of the boundary: FAILED if it was not read (or never touched),
 * PARTIAL if a record was rejected, a limit was reached or the deadline stopped emission, COMPLETE
 * otherwise, each with the consistency the entry can honestly claim. Observations of an entry that
 * ends {@link ConsistencyClass#FUZZY} carry {@link Uncertainty#CONCURRENT_CHANGE_POSSIBLE}: the
 * uncertainty is added at emission, after the connector has decided the consistency (for a
 * directory, only once the change marker has been read again after the scan).
 */
public final class CoveragePlan {

    /** What one coverage entry can claim. */
    private static final class EntryState {
        boolean failed;
        boolean partial;
        ConsistencyClass consistency;
        long rejected;
        long planned;
        long emitted;

        EntryState(ConsistencyClass initial) {
            consistency = initial;
        }
    }

    private record Pending(CoverageBoundary.Entry entry, SourceObjectRef object, Facts facts, RelationshipType type,
            SourceObjectRef from, SourceObjectRef to, SourceLocator locator, Set<Uncertainty> uncertainties) {
    }

    private final Clock clock;
    private final Instant observedAt;
    private final ConsistencyClass initial;
    private final List<Pending> pending = new ArrayList<>();
    private final Map<CoverageBoundary.Entry, EntryState> entries = new HashMap<>();
    private final List<Problem> problems = new ArrayList<>();

    /** A plan whose entries start at {@code initial}, the strongest consistency the read can have. */
    public CoveragePlan(Clock clock, ConsistencyClass initial) {
        this.clock = clock;
        this.observedAt = clock.instant();
        this.initial = initial;
    }

    private EntryState state(Partition p, ObservedType t) {
        return entries.computeIfAbsent(new CoverageBoundary.Entry(p, t), e -> new EntryState(initial));
    }

    /** Marks entries as read (so far complete). An entry never touched is reported FAILED. */
    public void touch(Partition p, Collection<? extends ObservedType> types) {
        types.forEach(t -> state(p, t));
    }

    /** The entries were not read: they are reported FAILED, and nothing planned for them is emitted. */
    public void fail(Partition p, Collection<? extends ObservedType> types) {
        types.forEach(t -> state(p, t).failed = true);
    }

    /** The entry was read, but not wholly (a limit, an unresolvable part). */
    public void partial(Partition p, ObservedType t) {
        state(p, t).partial = true;
    }

    /** The entry can claim at most {@code consistency}. */
    public void weaken(Partition p, ObservedType t, ConsistencyClass consistency) {
        EntryState s = state(p, t);
        s.consistency = s.consistency.weakest(consistency);
    }

    /** Every entry touched so far can claim at most {@code consistency}. */
    public void weakenAll(ConsistencyClass consistency) {
        entries.values().forEach(s -> s.consistency = s.consistency.weakest(consistency));
    }

    /** A record of the entry was rejected whole: the entry is partial; the problem says why and where. */
    public void reject(Partition p, ObservedType t, Problem problem) {
        EntryState s = state(p, t);
        s.rejected++;
        s.partial = true;
        problems.add(problem);
    }

    public void problem(Problem problem) {
        problems.add(problem);
    }

    public void problem(ErrorClass errorClass, String code) {
        problems.add(Problem.general(errorClass, code));
    }

    public void object(Partition p, SourceObjectRef object, Facts facts, SourceLocator at, Set<Uncertainty> u) {
        CoverageBoundary.Entry entry = new CoverageBoundary.Entry(p, object.type());
        state(p, object.type()).planned++;
        pending.add(new Pending(entry, object, facts, null, null, null, at, u));
    }

    public void relationship(Partition p, RelationshipType type, SourceObjectRef from, SourceObjectRef to,
            SourceLocator at, Set<Uncertainty> u) {
        CoverageBoundary.Entry entry = new CoverageBoundary.Entry(p, type);
        state(p, type).planned++;
        pending.add(new Pending(entry, null, null, type, from, to, at, u));
    }

    /** Emits the planned observations of entries that did not fail, until the deadline. */
    public void emit(Instant deadline, ObservationSink sink) throws ConnectorException {
        for (Pending e : pending) {
            EntryState s = entries.get(e.entry());
            if (s.failed) {
                continue;
            }
            if (!clock.instant().isBefore(deadline)) {
                problems.add(Problem.general(ErrorClass.TIMEOUT, "discovery.deadline-reached"));
                return;
            }
            Set<Uncertainty> u = e.uncertainties().isEmpty() ? EnumSet.noneOf(Uncertainty.class) : EnumSet.copyOf(e.uncertainties());
            if (s.consistency == ConsistencyClass.FUZZY) {
                u.add(Uncertainty.CONCURRENT_CHANGE_POSSIBLE);
            }
            if (e.object() != null) {
                sink.object(new ObjectObservation(ObservationId.random(), e.object(), e.facts(), e.locator(), observedAt, u,
                        e.entry().partition()));
            } else {
                sink.relationship(new RelationshipObservation(ObservationId.random(), e.type(), e.from(), e.to(), e.locator(),
                        observedAt, u, e.entry().partition()));
            }
            s.emitted++;
        }
    }

    /** One coverage entry per entry of the boundary, in its order. */
    public List<Coverage> coverage(CoverageBoundary boundary) {
        List<Coverage> out = new ArrayList<>();
        for (CoverageBoundary.Entry entry : boundary.entries()) {
            EntryState s = entries.get(entry);
            if (s == null || s.failed) {
                out.add(new Coverage(entry.partition(), entry.type(), CoverageStatus.FAILED, ConsistencyClass.FUZZY, 0, 0));
            } else if (s.partial || s.emitted < s.planned) {
                out.add(new Coverage(entry.partition(), entry.type(), CoverageStatus.PARTIAL, s.consistency, s.emitted, s.rejected));
            } else {
                out.add(new Coverage(entry.partition(), entry.type(), CoverageStatus.COMPLETE, s.consistency, s.emitted, 0));
            }
        }
        return out;
    }

    /** The problems, at most {@link RunCompletion#MAX_PROBLEMS}; the last one counts the rest under {@code moreCode}. */
    public List<Problem> problems(String moreCode) {
        if (problems.size() <= RunCompletion.MAX_PROBLEMS) {
            return List.copyOf(problems);
        }
        List<Problem> capped = new ArrayList<>(problems.subList(0, RunCompletion.MAX_PROBLEMS - 1));
        capped.add(new Problem(ErrorClass.INVALID_SOURCE_DATA, moreCode, java.util.Optional.empty(),
                problems.size() - capped.size()));
        return capped;
    }

    /** The planned observation count of an entry (for tests and limits). */
    public long planned(Partition p, ObservedType t) {
        EntryState s = entries.get(new CoverageBoundary.Entry(p, t));
        return s == null ? 0 : s.planned;
    }
}
