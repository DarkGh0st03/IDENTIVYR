package io.identivyr.access.kubernetes;

import io.identivyr.access.kubernetes.GoldenCases.Answer;
import io.identivyr.access.kubernetes.GoldenCases.Case;
import io.identivyr.access.kubernetes.GoldenCases.Kind;
import java.util.ArrayList;
import java.util.EnumMap;
import java.util.List;
import java.util.Map;
import java.util.function.Function;

/**
 * The accounting of a comparison with SubjectAccessReview. Agreement is counted over decided in-domain cases
 * only; everything else is reported beside it and never added to it.
 */
record Agreement(Map<Verdict, List<String>> verdicts) {

    enum Verdict {
        AGREE(false),
        /** The oracle allows and the evaluator says there is no access: the worst error. */
        FALSE_DENIED(true),
        FALSE_CONFIRMED(true),
        /** UNKNOWN where UNKNOWN is the expected answer. */
        UNKNOWN(false),
        /** UNKNOWN where the case can be decided: sound, but less than was asked. */
        UNDECIDED(true),
        /** An answer where only UNKNOWN is right, whether or not the oracle happens to say the same. */
        DECIDED_WITHOUT_EVIDENCE(true),
        ORACLE_ARTEFACT(false),
        /** UNKNOWN, as it must be. */
        OUT_OF_DOMAIN(false);

        final boolean failure;

        Verdict(boolean failure) {
            this.failure = failure;
        }
    }

    static Agreement compare(List<Case> cases, Function<Case, Answer> evaluator) {
        Map<Verdict, List<String>> out = new EnumMap<>(Verdict.class);
        for (Case c : cases) {
            out.computeIfAbsent(verdict(c, evaluator.apply(c)), v -> new ArrayList<>()).add(c.id());
        }
        return new Agreement(out);
    }

    static Verdict verdict(Case c, Answer answer) {
        if (c.kind() == Kind.ORACLE_ARTEFACT) {
            return Verdict.ORACLE_ARTEFACT;
        }
        if (answer == Answer.UNKNOWN) {
            return c.kind() == Kind.OUT_OF_DOMAIN ? Verdict.OUT_OF_DOMAIN
                    : c.expected() == Answer.UNKNOWN ? Verdict.UNKNOWN : Verdict.UNDECIDED;
        }
        if (c.expected() == Answer.UNKNOWN) {
            return Verdict.DECIDED_WITHOUT_EVIDENCE;
        }
        return (answer == Answer.CONFIRMED) == c.oracleAllows() ? Verdict.AGREE
                : c.oracleAllows() ? Verdict.FALSE_DENIED : Verdict.FALSE_CONFIRMED;
    }

    int count(Verdict v) {
        return verdicts.getOrDefault(v, List.of()).size();
    }

    List<String> failures() {
        return verdicts.entrySet().stream().filter(e -> e.getKey().failure).flatMap(e -> e.getValue().stream().map(id -> e.getKey() + " " + id))
                .toList();
    }
}
