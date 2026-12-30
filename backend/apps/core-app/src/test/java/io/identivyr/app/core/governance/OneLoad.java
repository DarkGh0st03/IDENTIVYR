package io.identivyr.app.core.governance;

import io.identivyr.governance.Declarations;
import io.identivyr.governance.Evaluation;
import io.identivyr.governance.GovernanceRules;
import java.util.Optional;
import java.util.SortedMap;
import java.util.SortedSet;

/** The rules on one load of every declared source, whole, and on one correlation of everything: what the answers are measured by. */
public final class OneLoad {

    private OneLoad() {
    }

    /** @param unanswered the directories with questions that exceeded a limit, and the limits */
    public record Limited(Evaluation evaluation, SortedMap<String, SortedSet<String>> unanswered) {
    }

    /** With so many steps for all the questions about the members of one directory. */
    public static Limited limited(GovernanceEvaluator evaluator, Declarations declared, long totalSteps) {
        return evaluator.read(declared, true, (loaded, correlation) -> {
            DirectoryMemberships memberships = new DirectoryMemberships(loaded, 1_000_000, totalSteps);
            Evaluation e = GovernanceRules.evaluate(declared, ObservedFacts.of(declared, loaded, correlation), Optional.of(memberships));
            return new Limited(e, memberships.unanswered());
        });
    }

    public static Evaluation evaluate(GovernanceEvaluator evaluator, Declarations declared) {
        return evaluator.read(declared, true, (loaded, correlation) -> GovernanceRules.evaluate(declared, ObservedFacts.of(declared, loaded, correlation),
                Optional.of(new DirectoryMemberships(loaded, 1_000_000))));
    }
}
