package io.identivyr.access.directory;

import static org.assertj.core.api.Assertions.assertThat;

import io.identivyr.access.AccessResult;
import io.identivyr.access.AccessResult.Confirmed;
import io.identivyr.access.AccessResult.Outcome;
import io.identivyr.access.EntityRef;
import io.identivyr.access.Reason;
import io.identivyr.access.Witness.Step;
import io.identivyr.access.Work;
import io.identivyr.access.directory.DirectoryReach.Answer;
import io.identivyr.access.directory.DirectoryReach.Cause;
import io.identivyr.access.directory.DirectoryReach.Line;
import io.identivyr.access.directory.GeneratedDirectoriesTest.Directory;
import io.identivyr.access.directory.GeneratedDirectoriesTest.Loss;
import io.identivyr.observation.projection.Projection.EntryResult;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Random;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.function.BiFunction;
import java.util.stream.Collectors;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/**
 * The list of the groups of a principal against the question about one group, in both directions, for every principal and every group
 * of generated directories (docs/08-engineering/fr-049-reach.md). The criterion: the same outcome, and for a member the same currency,
 * reasons and derivation; for what is not known every reason, on the line or among the causes; and each cause counts exactly the
 * groups whose question names it.
 */
class DirectoryReachPropertiesTest {

    private static final long SEED = GeneratedDirectoriesTest.SEED + 49;

    private final Map<String, Integer> seen = new TreeMap<>();
    private String first;

    static Answer list(DirectoryFacts facts, EntityRef who) {
        return new DirectoryReach().of(who, facts, DirectoryWorld.CONTEXT, Work.atMost(20_000_000));
    }

    private int violations(BiFunction<DirectoryWorld, EntityRef, Answer> lister, Loss loss, boolean wholeRun, int directories) {
        Random r = new Random(SEED + (wholeRun ? 1 : 0));
        int v = 0;
        for (int i = 0; i < directories; i++) {
            Directory d = GeneratedDirectoriesTest.directory(r, 8 + r.nextInt(14), 8, 6 + r.nextInt(24), 4, .06);
            DirectoryWorld w = GeneratedDirectoriesTest.observe(r, d, 4, loss, wholeRun);
            if (w.coverage.isEmpty()) {
                continue;
            }
            if (r.nextInt(4) == 0) { // One that nothing else names has two types, or an old connector read it.
                w.relationships.keySet().stream().skip(r.nextInt(1 + w.relationships.size())).findFirst().ifPresent(k -> w.observedBy("0.1.0", k));
                w.account("ad.user", d.groups().lastKey(), "ou=0");
            }
            DirectoryFacts facts = w.facts();
            List<EntityRef> groups = facts.principals().stream().filter(p -> p.type().equals("ad.group")).toList();
            for (EntityRef who : List.copyOf(facts.principals())) {
                if (DirectoryReach.supports(who)) {
                    v += compare(w, facts, groups, who, lister.apply(w, who));
                }
            }
        }
        return v;
    }

    private int compare(DirectoryWorld w, DirectoryFacts facts, List<EntityRef> groups, EntityRef who, Answer a) {
        int v = 0;
        Map<EntityRef, Line> lines = a.lines().stream().collect(Collectors.toMap(Line::group, l -> l));
        Map<Reason, Integer> named = new TreeMap<>();
        int undecided = 0;
        for (EntityRef g : groups) {
            AccessResult q = w.evaluator().evaluate(DirectoryMembershipEvaluator.query(who, g), facts, DirectoryMembershipEvaluator.provenance(DirectoryWorld.CONTEXT, DirectoryWorld.SOURCE));
            Line l = lines.get(g);
            seen.merge(q.outcome() + (l == null ? " not on a line" : " on a line, " + l.how()), 1, Integer::sum);
            boolean open = a.undecidedGroups().contains(g);
            boolean same = switch (q.outcome()) {
                case CONFIRMED -> l != null && l.confirmed() && !open && Objects.equals(l.currency(), q.currency().orElseThrow()) && l.reasons().equals(q.reasons())
                        && way((Confirmed) q).equals(l.through());
                case DENIED -> l == null && !open;
                default -> {
                    Set<Reason> said = new TreeSet<>(l == null ? Set.of() : l.reasons());
                    a.causes().forEach(c -> said.add(c.reason()));
                    yield open && (l == null || !l.confirmed()) && said.containsAll(q.reasons());
                }
            };
            if (q.outcome() == Outcome.UNKNOWN) {
                undecided++;
                q.reasons().stream().filter(x -> l == null || !l.reasons().contains(x) || a.causes().stream().anyMatch(c -> c.reason().equals(x))).forEach(x -> named.merge(x, 1, Integer::sum));
            }
            if (!same) {
                v++;
                first = first == null ? who + " in " + g + ": the question says " + q.outcome() + q.reasons() + ", the list " + l + " open=" + open + a.causes() : first;
            }
        }
        Map<Reason, Integer> counted = a.causes().stream().collect(Collectors.toMap(Cause::reason, Cause::groups, Integer::sum, TreeMap::new));
        if (!counted.equals(named) || undecided != a.undecided()) {
            v++;
            first = first == null ? who + ": the causes count " + counted + " and " + a.undecided() + ", the questions " + named + " and " + undecided : first;
        }
        return v;
    }

    private static List<EntityRef> way(Confirmed c) {
        List<EntityRef> out = new ArrayList<>(c.witness().steps().stream().map(Step::to).toList());
        out.removeLast();
        return out;
    }

    @Test
    @DisplayName("The list says of every group what the question about it answers")
    void sameAsTheQuestion() {
        assertThat(violations((w, who) -> list(w.facts(), who), Loss.USUAL, false, 400)).as(() -> first).isZero();
        assertThat(violations((w, who) -> list(w.facts(), who), Loss.USUAL, true, 100)).as(() -> first).isZero();
        assertThat(violations((w, who) -> list(w.facts(), who), Loss.NONE, false, 100)).as(() -> first).isZero();
        assertThat(seen.keySet()).contains("CONFIRMED on a line, DIRECT", "CONFIRMED on a line, PRIMARY_GROUP", "CONFIRMED on a line, NESTED",
                "UNKNOWN on a line, NESTED", "UNKNOWN not on a line", "DENIED not on a line");
    }

    @Test
    @DisplayName("The comparison finds a list that takes what was not read as absent")
    void aWrongListIsFound() {
        assertThat(violations((w, who) -> {
            DirectoryWorld c = w.copy();
            List.copyOf(c.coverage.keySet()).forEach(k -> c.cover(k, EntryResult.COMPLETE_ELIGIBLE));
            return list(c.facts(), who);
        }, Loss.USUAL, false, 60)).isPositive();
    }
}
