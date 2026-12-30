package io.identivyr.access.inverse;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.identivyr.access.AccessEvaluator;
import io.identivyr.access.AccessQuery;
import io.identivyr.access.AccessQuery.Action;
import io.identivyr.access.AccessQuery.Resource;
import io.identivyr.access.AccessResult;
import io.identivyr.access.AccessResult.Confirmed;
import io.identivyr.access.AccessResult.Denied;
import io.identivyr.access.AccessResult.Layer;
import io.identivyr.access.AccessResult.Potential;
import io.identivyr.access.AccessResult.Unknown;
import io.identivyr.access.Condition;
import io.identivyr.access.DependencyRequest;
import io.identivyr.access.DependencySet;
import io.identivyr.access.EntityRef;
import io.identivyr.access.EvaluationProvenance;
import io.identivyr.access.EvaluationRefusedException;
import io.identivyr.access.Reason;
import io.identivyr.access.Witness;
import io.identivyr.access.Witness.Step;
import io.identivyr.access.Witness.StepKind;
import io.identivyr.access.Work;
import io.identivyr.access.inverse.InverseAnswer.Line;
import io.identivyr.observation.projection.Projection.Applicability;
import io.identivyr.observation.projection.Projection.CoverageEntryState;
import io.identivyr.observation.projection.Projection.EntryResult;
import io.identivyr.observation.projection.Projection.EvidenceScope;
import io.identivyr.observation.projection.Projection.Freshness;
import io.identivyr.observation.projection.Projection.FreshnessState;
import io.identivyr.observation.projection.Projection.IdentityConfidence;
import io.identivyr.observation.projection.ProjectionEvidence.EntryKey;
import io.identivyr.observation.projection.ProjectionEvidence.Kind;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.Random;
import java.util.Set;
import java.util.UUID;
import java.util.stream.IntStream;
import java.util.stream.Stream;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/** The part of an inverse question that no domain changes. In this one the first letter of a name is its answer. */
class InverseEvaluatorTest {

    private static final EvaluationProvenance CONTEXT = new EvaluationProvenance(Instant.EPOCH, "cfg", Map.of("s", "e1"), "test", "1",
            Map.of("d", "v"), Map.of());
    private static final Action USE = new Action("use");
    private static final Resource IT = new Resource(ref("it"));

    private static EntityRef ref(String name) {
        return new EntityRef("s", "user", name);
    }

    private static Candidate who(String name, Reason... notes) {
        return Candidate.of(ref(name), CONTEXT, notes);
    }

    /** c: confirmed, p: potential, d: denied, o: denied on old evidence, w: denied with a limit, r: refused, any other: unknown. The facts are not used. */
    private static final class Letters implements AccessEvaluator<Object> {
        final List<String> asked = new ArrayList<>();
        final List<Object> facts = new ArrayList<>();

        @Override
        public Layer layer() {
            return Layer.L1;
        }

        @Override
        public DependencyRequest dependencies(AccessQuery query) {
            throw new UnsupportedOperationException();
        }

        @Override
        public AccessResult evaluate(AccessQuery q, Object given, EvaluationProvenance p, Work work) {
            String name = q.subject().ref().nativeId();
            for (int i = 0; i < (name.endsWith("-long") ? 5 : 1); i++) {
                work.step();
            }
            asked.add(name);
            facts.add(given);
            Witness w = new Witness(q, List.of(Step.observed(StepKind.DECLARATION, "is", q.subject().ref(), q.resource().ref(),
                    Applicability.CONTEMPORARY, Set.of(), new UUID(1, 1), new UUID(1, 2))));
            CoverageEntryState read = new CoverageEntryState(new EntryKey("p", Kind.OBJECT, "t"), true, true, EntryResult.COMPLETE_ELIGIBLE, null, null, null,
                    null, null, new Freshness(FreshnessState.FRESH, null, null, null, Duration.ofHours(1)), List.of(), new EvidenceScope(new UUID(1, 1), "run"));
            DependencySet all = DependencySet.of(List.of(new DependencySet.Entry("s", read, IdentityConfidence.CONFIRMED)));
            return switch (name.charAt(0)) {
                case 'c' -> new Confirmed(q, Layer.L1, w, p);
                case 'p' -> new Potential(q, Layer.L1, w, Set.of(Condition.of("if", "x")), p);
                case 'd' -> new Denied(q, Layer.L1, all, p);
                case 'o' -> new Denied(q, Layer.L1, DependencySet.of(List.of(new DependencySet.Entry("s", read, IdentityConfidence.NOT_RECENTLY_CONFIRMED))), p);
                case 'w' -> new Denied(q, Layer.L1, all, Set.of(new Reason("limit", "1"), new Reason("limit", "2")), p);
                case 'r' -> throw new EvaluationRefusedException("steps");
                default -> new Unknown(q, Layer.L1, Set.of(new Reason("why", "user/" + name), Reason.of("z")), Set.of(), p);
            };
        }
    }

    private record Catalog(Collection<Candidate> candidates, Collection<Candidate> unlisted, Set<Reason> gaps) implements SubjectCatalog<Object> {

        @Override
        public Collection<Candidate> candidates(Object facts) {
            return candidates;
        }

        @Override
        public Collection<Candidate> unlisted(Object facts) {
            return unlisted;
        }

        @Override
        public Set<Reason> gaps(Object facts) {
            return gaps;
        }
    }

    private static InverseAnswer ask(Letters e, Collection<Candidate> candidates, Collection<Candidate> unlisted, Reason... gaps) {
        return new InverseEvaluator<>(e, new Catalog(candidates, unlisted, Set.of(gaps))).whoCan(USE, IT, "facts");
    }

    private static List<String> names(List<Line> lines) {
        return lines.stream().map(l -> l.subject().nativeId()).toList();
    }

    @Test
    @DisplayName("Everybody is asked once, over the same facts, and is in one group; the denied are counted with what they leave open")
    void groups() {
        Letters e = new Letters();
        List<Candidate> all = new ArrayList<>(Stream.of("c2", "u1", "p1", "d1", "w1", "c1", "w2", "u2").map(n -> who(n)).toList());
        InverseAnswer a = ask(e, all, List.of());
        assertThat(names(a.confirmed())).containsExactly("c1", "c2");
        assertThat(names(a.potential())).containsExactly("p1");
        assertThat(names(a.unknown())).containsExactly("u1", "u2");
        assertThat(a.denied()).isEqualTo(3);
        assertThat(a.deniedReasons()).isEqualTo(Map.of("limit", 2));
        assertThat(a.candidates()).isEqualTo(8);
        assertThat(a.layer()).isEqualTo(Layer.L1);
        assertThat(a.enumerable()).isTrue();
        assertThat(e.asked).hasSize(8).doesNotHaveDuplicates();
        assertThat(e.facts).containsOnly("facts");
        assertThat(InverseChecks.lines(a)).allSatisfy(l -> {
            assertThat(l.result().query()).isEqualTo(new AccessQuery(new AccessQuery.Subject(l.subject()), USE, IT));
            assertThat(l.result().provenance()).isEqualTo(CONTEXT);
        });
        for (int i = 0; i < 20; i++) {
            Collections.shuffle(all, new Random(i));
            assertThat(ask(new Letters(), all, List.of())).as("the order of arrival changes nothing").isEqualTo(a);
        }
    }

    @Test
    @DisplayName("25,000 candidates are answered; 25,001 refuse the question before anybody is asked for")
    void bound() {
        List<Candidate> all = IntStream.range(0, 25_000).mapToObj(i -> who("d" + i)).toList();
        assertThat(ask(new Letters(), all, List.of(who("u"))).candidates()).isEqualTo(25_000);
        // The same subject again is not another candidate.
        List<Candidate> twice = new ArrayList<>(all);
        twice.addAll(all);
        assertThat(ask(new Letters(), twice, List.of()).candidates()).isEqualTo(25_000);
        List<Candidate> more = new ArrayList<>(all);
        more.add(who("c"));
        Letters e = new Letters();
        assertThatThrownBy(() -> ask(e, more, List.of())).isInstanceOfSatisfying(EvaluationRefusedException.class,
                x -> assertThat(x.bound()).isEqualTo("inverse-max-candidates"));
        assertThat(e.asked).isEmpty();
        assertThatThrownBy(() -> new InverseEvaluator<>(e, new Catalog(all, List.of(), Set.of()), 0, 1)).isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    @DisplayName("One refused candidate refuses the question, also if it is only the unlisted one")
    void refused() {
        assertThatThrownBy(() -> ask(new Letters(), List.of(who("c1"), who("r1"), who("d1")), List.of()))
                .isInstanceOfSatisfying(EvaluationRefusedException.class, x -> assertThat(x.bound()).isEqualTo("steps"));
        assertThatThrownBy(() -> ask(new Letters(), List.of(who("c1")), List.of(who("r1")))).isInstanceOf(EvaluationRefusedException.class);
    }

    @Test
    @DisplayName("A subject the evaluator cannot be asked for stays in the list as UNKNOWN")
    void notEvaluable() {
        Letters e = new Letters();
        InverseAnswer a = ask(e, List.of(Candidate.notEvaluable(ref("c1"), CONTEXT, Reason.of("no-such-name"))), List.of());
        assertThat(a.unknown()).singleElement().satisfies(l -> {
            assertThat(l.subject()).isEqualTo(ref("c1"));
            assertThat(l.result().reasons()).containsExactly(Reason.of("no-such-name"));
        });
        assertThat(e.asked).isEmpty();
    }

    @Test
    @DisplayName("The line is about the subject, whoever the evaluator was asked for, and carries what is known about it")
    void askedAs() {
        Letters e = new Letters();
        InverseAnswer a = ask(e, List.of(Candidate.askedAs(ref("group"), ref("c-member"), CONTEXT), who("u1", Reason.of("a")), who("u1", Reason.of("b"))), List.of());
        assertThat(names(a.confirmed())).containsExactly("group");
        assertThat(e.asked).containsExactly("c-member", "u1");
        assertThat(a.unknown()).singleElement().satisfies(l -> assertThat(l.notes()).containsExactly(Reason.of("a"), Reason.of("b")));
        assertThatThrownBy(() -> ask(new Letters(), List.of(who("u1"), Candidate.askedAs(ref("u1"), ref("c1"), CONTEXT)), List.of()))
                .isInstanceOf(IllegalArgumentException.class).hasMessageContaining("two different questions");
    }

    @Test
    @DisplayName("The list is complete only if nothing is missing and every kind of unlisted subject is denied")
    void notEnumerable() {
        assertThat(ask(new Letters(), List.of(), List.of(who("d"), who("w"))).notEnumerable()).isEmpty();
        InverseAnswer gap = ask(new Letters(), List.of(), List.of(who("d")), new Reason("coverage-partial", "s/p/t"));
        assertThat(gap.notEnumerable()).containsExactly(new Reason("coverage-partial", "s/p/t"));
        assertThat(gap.enumerable()).isFalse();
        // The invented name is not shown as if somebody had it.
        assertThat(ask(new Letters(), List.of(), List.of(who("d"), who("x-invented"))).notEnumerable()).containsExactly(new Reason("why", "user/unlisted"), Reason.of("z"));
        assertThat(ask(new Letters(), List.of(), List.of(who("o"))).notEnumerable()).as("a denial on evidence that is not current").containsExactly(
                new Reason("identity-not-recently-confirmed", "s/p/t"));
        for (String n : List.of("c", "p")) {
            assertThat(ask(new Letters(), List.of(), List.of(who(n))).notEnumerable()).containsExactly(new Reason("access-of-unlisted-subjects", "user/unlisted"));
        }
        assertThat(ask(new Letters(), List.of(), List.of(who("c"))).candidates()).as("an unlisted subject is not in the list").isZero();
    }

    @Test
    @DisplayName("When the work is spent, whoever was not evaluated to the end is named and not denied; the rest and the notice stay as they are")
    void workLimit() {
        List<Candidate> all = List.of(who("u3-long"), who("d2"), who("c1"), who("d4"), Candidate.notEvaluable(ref("x5"), CONTEXT, Reason.of("no-such-name")));
        // One step for the unlisted subject, one for c1, one for d2, one for d4; five for the last one that is asked for.
        assertThat(withWork(9, all, who("u-new")).notEvaluated()).isEmpty();
        assertThat(withWork(9, all, who("u-new"))).isEqualTo(ask(new Letters(), all, List.of(who("u-new"))));
        InverseAnswer interrupted = withWork(8, all, who("u-new"));
        assertThat(interrupted.notEvaluated()).as("four steps of five are no answer").containsExactly(ref("u3-long"));
        assertThat(interrupted.denied()).isEqualTo(2);
        assertThat(interrupted.candidates()).isEqualTo(5);
        assertThat(interrupted.enumerable()).isFalse();
        assertThat(interrupted.notEnumerable()).containsExactly(new Reason("why", "user/unlisted"), Reason.of("work-limit-reached"), Reason.of("z"));
        assertThat(names(interrupted.unknown())).as("this one needs no evaluation").containsExactly("x5");
        InverseAnswer early = withWork(2, all, who("u-new"));
        assertThat(names(early.confirmed())).containsExactly("c1");
        assertThat(early.denied()).isZero();
        assertThat(early.notEvaluated()).containsExactly(ref("d2"), ref("d4"), ref("u3-long"));
        assertThat(withWork(3, List.of(), who("d-long")).notEnumerable()).as("the unlisted subject was not evaluated").containsExactly(Reason.of("work-limit-reached"));
        assertThatThrownBy(() -> new InverseEvaluator<>(new Letters(), new Catalog(all, List.of(), Set.of()), 1_000, 0)).isInstanceOf(IllegalArgumentException.class);
        Work work = Work.atMost(3);
        assertThatThrownBy(() -> work.steps(5)).isInstanceOf(Work.ExhaustedException.class);
        assertThatThrownBy(work::step).as("spent once, spent for good").isInstanceOf(Work.ExhaustedException.class);
        assertThatThrownBy(() -> Work.atMost(0)).isInstanceOf(IllegalArgumentException.class);
    }

    private static InverseAnswer withWork(long work, List<Candidate> candidates, Candidate unlisted) {
        return new InverseEvaluator<>(new Letters(), new Catalog(candidates, List.of(unlisted), Set.of()), 1_000, work).whoCan(USE, IT, "facts");
    }

    @Test
    @DisplayName("An answer that contradicts itself cannot be built")
    void invariants() {
        AccessResult confirmed = new Letters().evaluate(new AccessQuery(new AccessQuery.Subject(ref("c")), USE, IT), "", CONTEXT);
        Line line = new Line(ref("c"), Set.of(), confirmed);
        assertThat(answer(List.of(line), List.of(), IT, 0).candidates()).isEqualTo(1);
        assertThatThrownBy(() -> answer(List.of(), List.of(line), IT, 0)).hasMessageContaining("wrong group");
        assertThatThrownBy(() -> answer(List.of(line), List.of(), new Resource(ref("other")), 0)).hasMessageContaining("another question");
        assertThatThrownBy(() -> new InverseAnswer(new Action("own"), IT, Layer.L1, List.of(line), List.of(), List.of(), 0, Map.of(), List.of(), Set.of()))
                .hasMessageContaining("another question");
        assertThatThrownBy(() -> answer(List.of(line, line), List.of(), IT, 0)).hasMessageContaining("one line");
        assertThatThrownBy(() -> answer(List.of(), List.of(), IT, -1)).hasMessageContaining("negative");
        assertThatThrownBy(() -> new InverseAnswer(USE, IT, Layer.L1, List.of(line), List.of(), List.of(), 0, Map.of(), List.of(ref("c")), Set.of(Reason.of("x"))))
                .hasMessageContaining("one line");
        assertThatThrownBy(() -> new InverseAnswer(USE, IT, Layer.L1, List.of(line), List.of(), List.of(), 0, Map.of(), List.of(ref("d")), Set.of()))
                .hasMessageContaining("says so");
    }

    private static InverseAnswer answer(List<Line> confirmed, List<Line> unknown, Resource resource, int denied) {
        return new InverseAnswer(USE, resource, Layer.L1, confirmed, List.of(), unknown, denied, Map.of(), List.of(), Set.of());
    }
}
