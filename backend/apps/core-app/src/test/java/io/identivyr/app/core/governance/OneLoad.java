package io.identivyr.app.core.governance;

import io.identivyr.app.core.access.SourceLoader;
import io.identivyr.app.core.access.SourceLoader.Bounds;
import io.identivyr.app.core.access.SourceLoader.Fitted;
import io.identivyr.app.core.access.SourceLoader.Loaded;
import io.identivyr.governance.Declarations;
import io.identivyr.governance.Evaluation;
import io.identivyr.governance.GovernanceRules;
import io.identivyr.identity.IdentityConfiguration;
import io.identivyr.identity.IdentityCorrelation;
import io.identivyr.identity.Results.PrincipalResult;
import io.identivyr.observation.projection.CurrentStateProjection;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.SortedMap;
import java.util.SortedSet;
import java.util.TreeSet;

/** The rules on one load of every declared source, whole, and on one correlation of everything: what the answers are measured by. */
public final class OneLoad {

    private OneLoad() {
    }

    /** @param unanswered the directories with questions that exceeded a limit, and the limits */
    public record Limited(Evaluation evaluation, SortedMap<String, SortedSet<String>> unanswered) {
    }

    /** Only while nothing is published: the two reads must see the same. */
    public static Evaluation evaluate(CurrentStateProjection projection, IdentityConfiguration identity, Bounds bounds, Declarations declared) {
        return limited(projection, identity, bounds, declared, Long.MAX_VALUE).evaluation();
    }

    /** With so many steps for all the questions about the members of one directory. */
    public static Limited limited(CurrentStateProjection projection, IdentityConfiguration identity, Bounds bounds, Declarations declared,
            long totalSteps) {
        Set<String> sources = new TreeSet<>(declared.directories());
        sources.addAll(declared.clusters());
        sources.add(declared.people());
        List<PrincipalResult> correlated = projection.read(session -> IdentityCorrelation.evaluate(session, identity)).principals();
        Loaded loaded = (Loaded) new SourceLoader(projection, bounds).load(sources);
        DirectoryMemberships memberships = new DirectoryMemberships(loaded, 1_000_000, totalSteps);
        Evaluation e = GovernanceRules.evaluate(declared, ObservedFacts.of(declared, new Fitted(loaded, Map.of()), correlated, Map.of()),
                Optional.of(memberships));
        return new Limited(e, memberships.unanswered());
    }
}
