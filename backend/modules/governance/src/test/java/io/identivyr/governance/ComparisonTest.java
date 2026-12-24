package io.identivyr.governance;

import static io.identivyr.governance.World.VIEW;
import static io.identivyr.governance.World.binding;
import static io.identivyr.governance.World.sa;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatIllegalArgumentException;

import io.identivyr.governance.Comparison.Change;
import io.identivyr.governance.Comparison.Open;
import io.identivyr.governance.Facts.Binding;
import io.identivyr.governance.Facts.Link;
import io.identivyr.governance.Observed.Age;
import io.identivyr.governance.Observed.Standing;
import java.time.Instant;
import java.util.List;
import java.util.function.Consumer;
import org.junit.jupiter.api.Test;

class ComparisonTest {

    private static final Instant BEFORE = World.NOW.minusSeconds(3600);

    @Test
    void aFindingClosesOnlyOnPositiveEvidence() {
        after(w -> { }, Change.UNCHANGED);
        after(w -> w.bindings.set(0, binding("rb", VIEW, sa("x"), sa("y"))), Change.CHANGED);
        after(w -> w.approve("rb", VIEW, sa("x")), Change.CLOSED_COMPLIANT);
        after(w -> observe(w, Standing.NOT_OBSERVED), Change.CLOSED_ABSENT);
        after(w -> {
            observe(w, Standing.NOT_OBSERVED);
            w.spoil("k8s", "k8s.role-binding", true, "coverage-partial");
        }, Change.NOT_VERIFIABLE);
        after(w -> {
            observe(w, Standing.NOT_OBSERVED);
            w.spoil("k8s", "k8s.role-binding", false, "coverage-not-fresh");
        }, Change.NOT_VERIFIABLE);
        after(w -> observe(w, Standing.UNKNOWN), Change.NOT_VERIFIABLE);
        after(w -> observe(w, Standing.QUALIFIED), Change.NOT_VERIFIABLE);
        after(w -> observe(w, Standing.OUT_OF_SCOPE), Change.NOT_VERIFIABLE);
        // Not mentioned at all: whoever filled the facts lost it. That is no evidence.
        after(w -> w.bindings.clear(), Change.NOT_VERIFIABLE);
    }

    @Test
    void anAccountThatNoLongerNamesItsHolderKeepsItsFinding() {
        World w = new World();
        w.accounts.add(World.account("u", true, World.definitive(World.E2)));
        List<Open> open = open(w.evaluate());
        w.accounts.set(0, World.account("u", true, World.without(Link.NO_IDENTIFIER)));
        w.owner(World.user("u"), "", "login-u", "E1");
        assertThat(Comparison.compare(BEFORE, open, w.evaluate())).extracting(Comparison.Transition::change).containsExactly(Change.NOT_VERIFIABLE);
    }

    @Test
    void aBlindControlClosesWhenItSeesAgain() {
        World w = new World();
        w.spoil("k8s", "k8s.role-binding", true, "coverage-failed");
        List<Open> open = open(w.evaluate());
        assertThat(open).hasSize(1);
        assertThat(Comparison.compare(BEFORE, open, new World().evaluate())).extracting(Comparison.Transition::change)
                .containsExactly(Change.CLOSED_COMPLIANT);
    }

    @Test
    void newAndOldFindingsAreListedOnceInKeyOrder() {
        World w = world();
        List<Open> open = open(w.evaluate());
        for (int i = 0; i < 9; i++) {
            w.bindings.add(binding("new" + i, VIEW, sa("x")));
        }
        List<Comparison.Transition> t = Comparison.compare(World.NOW, open, w.evaluate());
        assertThat(t).hasSize(10).isSortedAccordingTo(java.util.Comparator.comparing(Comparison.Transition::key));
        assertThat(t).filteredOn(x -> x.change() == Change.NEW).hasSize(9);
    }

    @Test
    void anImpossiblePastIsRefused() {
        Evaluation now = world().evaluate();
        List<Open> open = open(now);
        assertThatIllegalArgumentException().isThrownBy(() -> Comparison.compare(World.NOW.plusNanos(1), open, now));
        assertThatIllegalArgumentException().isThrownBy(() -> Comparison.compare(BEFORE, List.of(open.getFirst(), open.getFirst()), now));
    }

    private static World world() {
        World w = new World();
        w.bindings.add(binding("rb", VIEW, sa("x")));
        return w;
    }

    private static void observe(World w, Standing standing) {
        Binding b = w.bindings.getFirst();
        w.bindings.set(0, new Binding(b.ref(), b.namespace(), b.name(), b.roleRef(), b.subjectCount(), b.subjects(),
                World.observed("namespace:a", standing, Age.STALE)));
    }

    private static List<Open> open(Evaluation e) {
        return e.findings().stream().map(Open::of).toList();
    }

    private static void after(Consumer<World> change, Change expected) {
        World w = world();
        List<Open> open = open(w.evaluate());
        assertThat(open).hasSize(1);
        change.accept(w);
        assertThat(Comparison.compare(BEFORE, open, w.evaluate())).filteredOn(t -> t.key().equals(open.getFirst().key()))
                .extracting(Comparison.Transition::change).containsExactly(expected);
    }
}
