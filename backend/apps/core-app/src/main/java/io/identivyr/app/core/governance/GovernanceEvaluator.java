package io.identivyr.app.core.governance;

import io.identivyr.access.directory.DirectoryMembershipEvaluator;
import io.identivyr.app.core.access.SourceLoader;
import io.identivyr.app.core.access.SourceLoader.Bounds;
import io.identivyr.app.core.access.SourceLoader.Fitted;
import io.identivyr.app.core.access.SourceLoader.Loaded;
import io.identivyr.app.core.access.SourceLoader.Refused;
import io.identivyr.app.core.access.SourceLoader.Selection;
import io.identivyr.app.core.access.SourceLoader.SourceFacts;
import io.identivyr.governance.Declarations;
import io.identivyr.governance.Evaluation;
import io.identivyr.governance.GovernanceRules;
import io.identivyr.identity.IdentityConfiguration;
import io.identivyr.identity.IdentityCorrelation;
import io.identivyr.identity.Results.PrincipalResult;
import io.identivyr.observation.projection.CurrentStateProjection;
import io.identivyr.observation.projection.CurrentStateProjection.ProjectionSession;
import io.identivyr.observation.projection.Projection.SourceState;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.SortedMap;
import java.util.SortedSet;
import java.util.TreeMap;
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

    /**
     * What was declared, its evaluation, which correlation rules it relied on, and what was on its way when it was made.
     *
     * @param overBound the sources of which something was not judged because a bound was exceeded, each with the bounds. The
     *     evaluation says so itself: a control that is not evaluable, and findings that could not be verified
     */
    public record Evaluated(Declarations declarations, Evaluation evaluation, String identityConfigurationDigest, List<RunInProgress> inProgress,
            SortedMap<String, SortedSet<String>> overBound) {
        public Evaluated {
            inProgress = List.copyOf(inProgress);
            overBound = Collections.unmodifiableSortedMap(new TreeMap<>(overBound));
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

    /** What one session said: the declared sources, and every source the correlation may ask for. */
    private record Evidence(Fitted declared, List<SourceState> all) {
    }

    /**
     * A source beyond a bound does not stop the others: what depends on it is not evaluable, and the evaluation says so.
     * The rules run after the session was closed, because the database ends one that is silent for long.
     *
     * @throws RefusedException if the declarations do not fit this installation, or name more sources than the bound
     * @throws io.identivyr.identity.EvaluationRefusedException if the correlation is not configured as the sources are
     */
    public Evaluated evaluate(Declarations declared) {
        checkPeople(declared);
        Evidence evidence = projection.read(session -> {
            checkSources(session, declared);
            return switch (new SourceLoader(same(session), bounds).loadWhatFits(selections(declared), declared.people())) {
                case Fitted f -> new Evidence(f, session.sources());
                case Refused r -> throw refused(r);
            };
        });
        Loaded loaded = evidence.declared().loaded();
        SortedMap<String, SortedSet<String>> overBound = new TreeMap<>();
        evidence.declared().leftOut().forEach((source, out) -> overBound.put(source, new TreeSet<>(Set.of(ObservedFacts.limit(out.limit())))));
        List<PrincipalResult> correlated = new ArrayList<>();
        Map<String, String> uncorrelated = correlate(declared, evidence, correlated);
        uncorrelated.forEach((source, limit) -> overBound.computeIfAbsent(source, k -> new TreeSet<>()).add(limit));
        DirectoryMemberships memberships = new DirectoryMemberships(loaded, membershipSteps);
        Evaluation evaluation = GovernanceRules.evaluate(declared,
                ObservedFacts.of(declared, evidence.declared(), correlated, uncorrelated), Optional.of(memberships));
        memberships.unanswered().forEach((source, limits) -> overBound.computeIfAbsent(source, k -> new TreeSet<>()).addAll(limits));
        List<SourceState> states = new ArrayList<>(loaded.sources().values().stream().map(SourceFacts::state).toList());
        evidence.declared().leftOut().values().forEach(out -> states.add(out.state()));
        return new Evaluated(declared, evaluation, identity.digest(), inProgress(states), overBound);
    }

    /**
     * Correlates the accounts of one directory at a time with the people. What an account is associated with depends on its
     * own directory and on the people only, so the answers are those of one correlation of everything, and each directory
     * has the bounds for itself.
     *
     * @return the directories that exceeded one, with its name
     */
    private Map<String, String> correlate(Declarations declared, Evidence evidence, List<PrincipalResult> correlated) {
        Loaded loaded = evidence.declared().loaded();
        checkConfiguration(loaded, evidence.all());
        Map<String, String> refused = new TreeMap<>();
        SourceFacts people = loaded.sources().get(declared.people());
        for (String directory : declared.directories()) {
            SourceFacts accounts = loaded.sources().get(directory);
            if (accounts == null) {
                continue;
            }
            if (people == null) {
                refused.put(directory, "people-left-out");
                continue;
            }
            try {
                IdentityCorrelation.evaluate(new LoadedSession(loaded.context(), evidence.all(),
                                Map.of(declared.people(), people, directory, accounts)), identity).principals().stream()
                        .filter(p -> p.ref().type().equals(Declarations.USER)).forEach(correlated::add);
            } catch (io.identivyr.identity.EvaluationRefusedException e) {
                if (!e.boundExceeded()) {
                    throw e;
                }
                refused.put(directory, e.code().substring("bound:".length()));
            }
        }
        return refused;
    }

    /** Refuses a configuration that does not fit the sources, whatever was loaded: without items only that can go wrong. */
    private void checkConfiguration(Loaded loaded, List<SourceState> all) {
        try {
            IdentityCorrelation.evaluate(new LoadedSession(loaded.context(), all, Map.of()), identity);
        } catch (io.identivyr.identity.EvaluationRefusedException e) {
            if (!e.boundExceeded() || e.code().equals("bound:max-sources")) {
                throw e;
            }
        }
    }

    /** Of a cluster, what the rules use ({@link ObservedFacts}). */
    private static Map<String, Selection> selections(Declarations declared) {
        Map<String, Selection> out = new TreeMap<>(Map.of(declared.people(), Selection.EVERYTHING));
        declared.directories().forEach(d -> out.put(d, Selection.EVERYTHING));
        declared.clusters().forEach(c -> out.put(c, Selection.only(
                Set.of(Declarations.SERVICE_ACCOUNT, Declarations.ROLE_BINDING, ObservedFacts.BINDING_SUBJECT), Set.of(ObservedFacts.HAS_SUBJECT))));
        return out;
    }

    private void checkPeople(Declarations declared) {
        if (!identity.authoritativeSource().equals(Optional.of(declared.people()))) {
            throw new RefusedException("people-source-is-not-the-authoritative-source");
        }
    }

    private static void checkSources(ProjectionSession session, Declarations declared) {
        check(session, declared.people(), "hr-csv");
        declared.directories().forEach(d -> check(session, d, "active-directory"));
        declared.clusters().forEach(c -> check(session, c, "kubernetes"));
    }

    private static RefusedException refused(Refused r) {
        return new RefusedException("bound:" + ObservedFacts.limit(r.reason()));
    }

    private static List<RunInProgress> inProgress(List<SourceState> declared) {
        return declared.stream().filter(s -> s.openRun() != null)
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
