package io.identivyr.access.postgresql;

import static org.assertj.core.api.Assertions.assertThat;

import io.identivyr.access.AccessResult;
import io.identivyr.access.AccessResult.Outcome;
import io.identivyr.access.Reason;
import io.identivyr.access.postgresql.GoldenCases.Case;
import java.util.List;
import java.util.Map;
import java.util.stream.Collectors;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.MethodSource;

/** Every golden case about one privilege, answered from what the real connector observed. */
class PostgresqlGoldenCasesTest {

    private static final PostgresqlFacts FACTS = GoldenCases.world().facts();

    static List<Case> cases() {
        return GoldenCases.all();
    }

    @ParameterizedTest
    @MethodSource("cases")
    @DisplayName("The evaluator says what the server said")
    void agrees(Case c) {
        AccessResult r = PgWorld.ask(FACTS, c.role(), c.request());
        assertThat(r.outcome()).as("%s", r.reasons()).isEqualTo(c.allowed() ? Outcome.CONFIRMED : Outcome.DENIED);
    }

    @Test
    @DisplayName("They are the 57 cases of the preparation, with 30 privileges held and 27 not")
    void complete() {
        assertThat(cases()).extracting(Case::id).doesNotHaveDuplicates().hasSize(57).allMatch(i -> i.matches("P[0-9]{2}"));
        assertThat(cases().stream().collect(Collectors.partitioningBy(Case::allowed, Collectors.counting()))).isEqualTo(Map.of(true, 30L, false, 27L));
    }

    @Test
    @DisplayName("A DENIED names the ways that are left open")
    void limits() {
        assertThat(codes("P08")).as("may switch to the role").contains("identity-switch-available", "indirect-paths-not-modelled");
        assertThat(codes("P11")).as("may grant the role to itself").contains("role-change-available").doesNotContain("identity-switch-available");
        assertThat(codes("P19")).as("owns the table").contains("owner-can-grant");
        assertThat(codes("P39")).as("holds it on some columns").contains("granted-on-columns");
        assertThat(codes("P02")).containsExactlyInAnyOrder("indirect-paths-not-modelled", "cross-consistency-scope");
    }

    private static List<String> codes(String id) {
        Case c = cases().stream().filter(x -> x.id().equals(id)).findFirst().orElseThrow();
        return PgWorld.ask(FACTS, c.role(), c.request()).reasons().stream().map(Reason::code).toList();
    }
}
