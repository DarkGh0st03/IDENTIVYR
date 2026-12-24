package io.identivyr.access.directory;

import static org.assertj.core.api.Assertions.assertThat;

import io.identivyr.access.AccessResult.Outcome;
import io.identivyr.access.directory.GoldenDirectory.Case;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.MethodSource;

/** The 35 cases of the preparation, one of them corrected, and what a Samba domain controller answered for the same directory. */
class GoldenCasesTest {

    /**
     * Expected NOT_MEMBER, because "no global group leads there". But a server lets the scope of a group change while it is
     * somebody's primary group (observed on Samba afterwards, ADR-050 §5), so nothing is known about one that nobody read.
     */
    private static final Map<String, Outcome> CORRECTED = Map.of("D27", Outcome.UNKNOWN);

    static List<Case> cases() {
        return GoldenDirectory.cases();
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("cases")
    void answersAsExpected(Case c) {
        assertThat(GoldenDirectory.world(c.bracketed(), c.states()).ask(GoldenDirectory.type(c.principal()), c.principal(), c.group()).outcome())
                .isEqualTo(CORRECTED.getOrDefault(c.id(), c.expected()));
    }

    @Test
    @DisplayName("All 35 cases are there, as they were written: 17 members, 7 non-members, 11 that cannot be determined")
    void complete() {
        assertThat(cases()).extracting(Case::id).hasSize(35).doesNotHaveDuplicates();
        assertThat(List.of(Outcome.CONFIRMED, Outcome.DENIED, Outcome.UNKNOWN)).extracting(o -> cases().stream().filter(c -> c.expected() == o).count())
                .containsExactly(17L, 7L, 11L);
    }

    /**
     * tokenGroups is the closure over security groups. So the comparison is made on the same directory without its
     * distribution groups; what they add is the difference between membership and token, counted here and not hidden.
     */
    @Test
    @DisplayName("Without the distribution groups, the closure of every account equals the saved tokenGroups of Samba")
    void tokenGroups() {
        DirectoryWorld whole = GoldenDirectory.world(true, Map.of());
        DirectoryWorld securityOnly = whole.copy();
        List<String> groups = GoldenDirectory.lines("group", GoldenDirectory.LINES).stream().map(g -> g[1]).toList();
        List<String> distribution = GoldenDirectory.lines("group", GoldenDirectory.LINES).stream().filter(g -> g[4].equals("false")).map(g -> g[1]).toList();
        distribution.forEach(d -> {
            securityOnly.objects.remove("ad.group " + d);
            securityOnly.relationships.keySet().removeIf(k -> k.endsWith(">" + d) || k.startsWith("ad.member-of " + d + ">"));
        });
        int compared = 0;
        Set<String> onlyThroughDistribution = new TreeSet<>();
        for (Map.Entry<String, Set<String>> token : GoldenDirectory.tokens().entrySet()) {
            for (String g : groups) {
                boolean member = whole.ask(GoldenDirectory.type(token.getKey()), token.getKey(), g).outcome() == Outcome.CONFIRMED;
                if (!distribution.contains(g)) {
                    assertThat(securityOnly.ask(GoldenDirectory.type(token.getKey()), token.getKey(), g).outcome()).as("%s in %s", token.getKey(), g)
                            .isEqualTo(token.getValue().contains(g) ? Outcome.CONFIRMED : Outcome.DENIED);
                    compared++;
                }
                if (member != token.getValue().contains(g)) {
                    onlyThroughDistribution.add(token.getKey() + ">" + g);
                }
            }
        }
        assertThat(compared).isEqualTo(9 * 16);
        assertThat(onlyThroughDistribution).containsExactly("maildist>afterdist", "maildist>dist");
    }
}
