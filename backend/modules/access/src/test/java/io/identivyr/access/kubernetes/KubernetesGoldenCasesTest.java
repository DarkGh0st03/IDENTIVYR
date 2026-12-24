package io.identivyr.access.kubernetes;

import static org.assertj.core.api.Assertions.assertThat;

import io.identivyr.access.kubernetes.Agreement.Verdict;
import io.identivyr.access.kubernetes.GoldenCases.Answer;
import io.identivyr.access.kubernetes.GoldenCases.Case;
import io.identivyr.access.kubernetes.GoldenCases.Kind;
import io.identivyr.access.kubernetes.MatchingRules.Mistake;
import java.util.List;
import java.util.stream.IntStream;
import java.util.stream.Stream;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

/**
 * The golden cases of M2-4, and the comparison the evaluator goes through ({@link KubernetesRbacEvaluatorTest}). What is
 * tested here is that the cases are complete, that their classes are kept apart, and that they can detect a mistake.
 */
class KubernetesGoldenCasesTest {

    private static final List<Case> CASES = GoldenCases.all();
    private static final List<Case> FIRST = CASES.stream().filter(c -> c.id().startsWith("K")).toList();

    private static Agreement compare(List<Case> cases, Mistake... mistakes) {
        return Agreement.compare(cases, new MatchingRules(GoldenCases.rbac(), mistakes)::answer);
    }

    @Test
    @DisplayName("K01 to K35 are all here, with the classification of the first spike corrected and not improved")
    void theCasesOfTheFirstSpike() {
        assertThat(FIRST).extracting(Case::id).containsExactlyElementsOf(IntStream.rangeClosed(1, 35).mapToObj("K%02d"::formatted).toList());
        assertThat(FIRST.stream().filter(c -> c.kind() != Kind.IN_DOMAIN || c.expected() == Answer.UNKNOWN).map(c -> c.id() + " " + c.kind()
                + " " + c.expected())).containsExactly("K19 ORACLE_ARTEFACT CONFIRMED", "K22 IN_DOMAIN UNKNOWN", "K23 ORACLE_ARTEFACT UNKNOWN", "K29 IN_DOMAIN UNKNOWN",
                        "K32 ORACLE_ARTEFACT CONFIRMED", "K35 OUT_OF_DOMAIN UNKNOWN");
        assertThat(compare(FIRST).verdicts()).containsOnlyKeys(Verdict.AGREE, Verdict.UNKNOWN, Verdict.ORACLE_ARTEFACT, Verdict.OUT_OF_DOMAIN);
        assertThat(compare(FIRST).count(Verdict.AGREE)).isEqualTo(29);
    }

    @Test
    @DisplayName("The rules as documented agree with the cluster on every case that can be decided")
    void theRulesAsDocumented() {
        Agreement all = compare(CASES);
        assertThat(all.failures()).isEmpty();
        assertThat(all.count(Verdict.AGREE)).isEqualTo(73);
        assertThat(Stream.of(Verdict.UNKNOWN, Verdict.ORACLE_ARTEFACT, Verdict.OUT_OF_DOMAIN).map(all::count)).containsExactly(9, 7, 2);
    }

    @Test
    @DisplayName("Out of domain is never DENIED, not even when the oracle says no")
    void outOfDomain() {
        for (Case c : CASES.stream().filter(c -> c.kind() == Kind.OUT_OF_DOMAIN).toList()) {
            assertThat(c.expected()).as("%s", c).isEqualTo(Answer.UNKNOWN);
            assertThat(Agreement.verdict(c, Answer.DENIED).failure).as("%s", c).isTrue();
            assertThat(Agreement.verdict(c, Answer.CONFIRMED).failure).as("%s", c).isTrue();
        }
        assertThat(CASES).filteredOn(c -> c.kind() == Kind.OUT_OF_DOMAIN).extracting(Case::id, Case::oracleAllows)
                .containsExactly(org.assertj.core.groups.Tuple.tuple("K35", false), org.assertj.core.groups.Tuple.tuple("E26", true));
    }

    @ParameterizedTest
    @EnumSource(Mistake.class)
    @DisplayName("Each mistake in the rules is detected by a case")
    void theCasesDetectEachMistake(Mistake mistake) {
        assertThat(compare(CASES, mistake).failures()).as("%s passes: a case is missing", mistake).isNotEmpty();
    }

    @Test
    @DisplayName("Why the first 35 cases are not enough")
    void whatTheFirstSpikeMissed() {
        assertThat(Stream.of(Mistake.values()).filter(m -> compare(FIRST, m).failures().isEmpty())).hasSize(24)
                .contains(Mistake.SUBRESOURCE_GRANTS_RESOURCE, Mistake.RESOURCE_GRANTS_SUBRESOURCES, Mistake.API_GROUP_IGNORED);
    }

    @Test
    @DisplayName("An evaluator that never decides, always confirms or always denies does not pass")
    void degenerateEvaluators() {
        for (Answer always : Answer.values()) {
            assertThat(Agreement.compare(CASES, c -> always).failures()).as("always %s", always).hasSizeGreaterThan(20);
        }
        assertThat(Agreement.compare(CASES, c -> Answer.UNKNOWN).count(Verdict.AGREE)).isZero();
    }
}
