package io.identivyr.app.core.governance;

import io.identivyr.access.EvaluationRefusedException;
import io.identivyr.access.directory.DirectoryMembershipEvaluator;
import io.identivyr.app.core.access.SourceLoader;
import io.identivyr.app.core.access.SourceLoader.Bounds;
import io.identivyr.app.core.access.SourceLoader.Loaded;
import io.identivyr.app.core.access.SourceLoader.Refused;
import io.identivyr.app.core.access.SourceLoader.SourceFacts;
import io.identivyr.governance.Declarations;
import io.identivyr.governance.Evaluation;
import io.identivyr.governance.GovernanceRules;
import io.identivyr.identity.IdentityConfiguration;
import io.identivyr.identity.IdentityCorrelation;
import io.identivyr.identity.Results.CorrelationResult;
import io.identivyr.observation.projection.CurrentStateProjection;
import io.identivyr.observation.projection.CurrentStateProjection.ProjectionSession;
import io.identivyr.observation.projection.Projection.SourceState;
import java.util.Comparator;
import java.util.List;
import java.util.Objects;
import java.util.Optional;
import java.util.SortedSet;
import java.util.TreeSet;
import java.util.UUID;

/**
 * Evaluates the governance rules on real evidence (M3-B): the projection, the correlation and the facts of one and the
 * same session. It reads and returns; it stores nothing.
 */
public final class GovernanceEvaluator {

    /** Nothing was evaluated, and nothing may be concluded. {@code code} is stable. */
    public static final class RefusedException extends RuntimeException {

        private final String code;

        RefusedException(String code) {
            super(code, null, false, false);
            this.code = code;
        }

        public String code() {
            return code;
        }
    }

    /**
     * A run of a declared source that is not decided: {@code OPEN}, still being delivered, or {@code COMPLETING}, received
     * and not published yet (ADR-047). The evaluation used nothing of it.
     */
    public record RunInProgress(String source, UUID runId, String status) {
    }

    /** What was declared, its evaluation, which correlation rules it relied on, and what was on its way when it was made. */
    public record Evaluated(Declarations declarations, Evaluation evaluation, String identityConfigurationDigest, List<RunInProgress> inProgress) {
        public Evaluated {
            inProgress = List.copyOf(inProgress);
        }
    }

    private final CurrentStateProjection projection;
    private final IdentityConfiguration identity;
    private final Bounds bounds;
    private final int membershipSteps;

    public GovernanceEvaluator(CurrentStateProjection projection, IdentityConfiguration identity, Bounds bounds) {
        this(projection, identity, bounds, DirectoryMembershipEvaluator.DEFAULT_MAX_STEPS);
    }

    /** @param membershipSteps how many memberships one question of G04 may look at */
    public GovernanceEvaluator(CurrentStateProjection projection, IdentityConfiguration identity, Bounds bounds, int membershipSteps) {
        this.projection = Objects.requireNonNull(projection, "projection");
        this.identity = Objects.requireNonNull(identity, "identity configuration");
        this.bounds = Objects.requireNonNull(bounds, "bounds");
        this.membershipSteps = membershipSteps;
    }

    /**
     * @throws RefusedException if the declarations do not fit this installation, or a bound was exceeded
     * @throws io.identivyr.identity.EvaluationRefusedException if the correlation refused
     */
    public Evaluated evaluate(Declarations declared) {
        if (!identity.authoritativeSource().equals(Optional.of(declared.people()))) {
            throw new RefusedException("people-source-is-not-the-authoritative-source");
        }
        return projection.read(session -> evaluate(session, declared));
    }

    private Evaluated evaluate(ProjectionSession session, Declarations declared) {
        SortedSet<String> sources = new TreeSet<>(List.of(declared.people()));
        sources.addAll(declared.directories());
        sources.addAll(declared.clusters());
        check(session, declared.people(), "hr-csv");
        declared.directories().forEach(d -> check(session, d, "active-directory"));
        declared.clusters().forEach(c -> check(session, c, "kubernetes"));
        CorrelationResult correlation = IdentityCorrelation.evaluate(session, identity);
        return switch (new SourceLoader(same(session), bounds).load(sources)) {
            case Loaded l -> new Evaluated(declared, rules(declared, l, correlation),
                    correlation.context().identityConfigurationDigest(), inProgress(l));
            case Refused r -> throw new RefusedException("bound:" + r.reason().name().toLowerCase(java.util.Locale.ROOT).replace('_', '-'));
        };
    }

    private Evaluation rules(Declarations declared, Loaded loaded, CorrelationResult correlation) {
        try {
            return GovernanceRules.evaluate(declared, ObservedFacts.of(declared, loaded, correlation),
                    Optional.of(new DirectoryMemberships(loaded, membershipSteps)));
        } catch (EvaluationRefusedException e) {
            // Stopped at a bound of the membership evaluator: no answer, so no evaluation.
            throw new RefusedException("bound:" + e.bound());
        }
    }

    private static List<RunInProgress> inProgress(Loaded loaded) {
        return loaded.sources().values().stream().map(SourceFacts::state).filter(s -> s.openRun() != null)
                .map(s -> new RunInProgress(s.source(), s.openRun().run().runId(), s.openRun().run().status()))
                .sorted(Comparator.comparing(RunInProgress::source)).toList();
    }

    /** A source of another kind would have none of the expected objects, and could look clean. */
    private static void check(ProjectionSession session, String source, String connectorType) {
        Optional<SourceState> state = session.source(source);
        if (state.isEmpty()) {
            throw new RefusedException("declared-source-unknown");
        }
        if (!connectorType.equals(state.get().connectorType())) {
            throw new RefusedException("declared-source-of-another-kind");
        }
    }

    /** The loader opens its own session; here it must read the one the correlation read. */
    private static CurrentStateProjection same(ProjectionSession session) {
        return new CurrentStateProjection() {
            @Override
            public <T> T read(Reader<T> reader) {
                return reader.read(session);
            }
        };
    }
}
