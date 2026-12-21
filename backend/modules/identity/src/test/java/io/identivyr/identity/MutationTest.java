package io.identivyr.identity;

import static org.assertj.core.api.Assertions.assertThat;

import io.identivyr.identity.Vocabulary.CorrelationOutcome;
import io.identivyr.observation.projection.Projection.Applicability;
import java.util.ArrayList;
import java.util.List;
import java.util.function.Predicate;
import org.junit.jupiter.api.Test;

/**
 * ST15 mutation tests (ADR-043 §11): plausible wrong rules, written here as test-local variants
 * (production code has no switch), must each violate at least one expectation of the matrix, while the
 * production rules violate none. This shows the expectations would catch a tie-breaker or a claimant that
 * is silently ignored.
 */
class MutationTest {

    private static final Applicability C = Applicability.CONTEMPORARY;
    private static final Applicability U = Applicability.UNCERTAIN;
    private static final Applicability K = Applicability.UNKNOWN;
    private static final Applicability H = Applicability.HISTORICAL_ONLY;
    private static final Applicability N = Applicability.NOT_OBSERVED_IN_COMPLETE_RUN;

    /** One claimant situation: the claimants' applicabilities (the first is the one decided) and the expected outcome. */
    record Expectation(String matrixCase, List<Applicability> claimants, CorrelationOutcome expected) {
    }

    static final List<Expectation> MATRIX = List.of(
            new Expectation("C-01", List.of(C), CorrelationOutcome.CONFIRMED),
            new Expectation("C-04 second", List.of(C, C), CorrelationOutcome.AMBIGUOUS),
            new Expectation("C-04 first", List.of(C, C), CorrelationOutcome.AMBIGUOUS),
            new Expectation("C-41", List.of(C, C, C), CorrelationOutcome.AMBIGUOUS),
            new Expectation("C-23 new", List.of(C, N), CorrelationOutcome.CONFIRMED),
            new Expectation("C-23 old", List.of(N, C), CorrelationOutcome.CONFIRMED),
            new Expectation("C-42 retired", List.of(N, N, C), CorrelationOutcome.AMBIGUOUS),
            new Expectation("C-43 fuzzy", List.of(U, C), CorrelationOutcome.AMBIGUOUS),
            new Expectation("C-43 clear", List.of(C, U), CorrelationOutcome.AMBIGUOUS),
            new Expectation("unknown blocks", List.of(C, K), CorrelationOutcome.AMBIGUOUS),
            new Expectation("C-44 in scope", List.of(C, H), CorrelationOutcome.AMBIGUOUS),
            new Expectation("C-31 retired alone", List.of(N), CorrelationOutcome.CONFIRMED));

    /** A rule under test: decides the first claimant of the list. */
    interface Decider {
        CorrelationOutcome decide(List<Applicability> claimants);
    }

    static Decider withBlocking(Predicate<Applicability> blocking) {
        return claimants -> {
            int b = (int) claimants.stream().filter(blocking).count();
            int r = claimants.size() - b;
            return CorrelationRules.decideClaim(blocking.test(claimants.getFirst()), true, b, r).outcome();
        };
    }

    static final Decider PRODUCTION = withBlocking(CorrelationRules::blocking);

    static List<String> violations(Decider d) {
        List<String> out = new ArrayList<>();
        for (Expectation e : MATRIX) {
            CorrelationOutcome actual = d.decide(e.claimants());
            if (actual != e.expected()) {
                out.add(e.matrixCase() + ": " + actual);
            }
        }
        return out;
    }

    @Test
    void productionRulesSatisfyEveryExpectation() {
        assertThat(violations(PRODUCTION)).isEmpty();
    }

    @Test
    void firstClaimantWinsIsCaught() {
        Decider firstWins = claimants -> CorrelationOutcome.CONFIRMED; // the decided claimant is always first
        assertThat(violations(firstWins)).isNotEmpty();
    }

    @Test
    void lastClaimantWinsIsCaught() {
        Decider lastWins = claimants -> claimants.size() == 1 ? CorrelationOutcome.CONFIRMED : CorrelationOutcome.AMBIGUOUS;
        assertThat(violations(lastWins)).contains("C-23 new: AMBIGUOUS");
    }

    @Test
    void retiredClaimantsBlockingIsCaught() {
        assertThat(violations(withBlocking(a -> true))).isNotEmpty();
    }

    @Test
    void uncertainClaimantsIgnoredIsCaught() {
        assertThat(violations(withBlocking(a -> a == C || a == K || a == H))).contains("C-43 clear: CONFIRMED");
    }

    @Test
    void narrowedClaimantsIgnoredIsCaught() {
        assertThat(violations(withBlocking(a -> a != N && a != H))).contains("C-44 in scope: CONFIRMED");
    }

    @Test
    void unknownClaimantsIgnoredIsCaught() {
        assertThat(violations(withBlocking(a -> a != N && a != K))).contains("unknown blocks: CONFIRMED");
    }

    @Test
    void firstValueWinsForContradictingIdentifiersIsCaught() {
        // The production rule for |V| > 1 is AMBIGUOUS; a first-value-wins variant would confirm C-05.
        CorrelationRulesTest rules = new CorrelationRulesTest();
        var d = CorrelationRulesTest.run(TestStates.standard(), TestStates.employees("e1004", "e1005"),
                List.of(TestStates.user("u", C, "employee_id", "e1004", "employee_number", "e1005")));
        CorrelationOutcome production = CorrelationRulesTest.association(d, "u").outcome();
        CorrelationOutcome firstValueWins = CorrelationOutcome.CONFIRMED;
        assertThat(production).isEqualTo(CorrelationOutcome.AMBIGUOUS).isNotEqualTo(firstValueWins);
        assertThat(rules).isNotNull();
    }
}
