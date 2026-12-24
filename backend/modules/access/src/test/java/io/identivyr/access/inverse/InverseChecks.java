package io.identivyr.access.inverse;

import static org.assertj.core.api.Assertions.assertThat;

import io.identivyr.access.AccessResult;
import io.identivyr.access.AccessResult.Outcome;
import io.identivyr.access.EntityRef;
import io.identivyr.access.Reason;
import io.identivyr.access.Work;
import io.identivyr.access.inverse.InverseAnswer.Line;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import java.util.function.Consumer;
import java.util.function.Function;
import java.util.function.LongFunction;
import java.util.stream.Stream;

/** What the tests of every domain ask of an inverse answer. It knows nothing of catalogs. */
public final class InverseChecks {

    private InverseChecks() {
    }

    /** @param forward the subjects the test itself found in the observation, each with the answer to its own forward question */
    public static void equalsForward(InverseAnswer a, Map<EntityRef, AccessResult> forward) {
        Map<EntityRef, String> expected = digests(forward.entrySet().stream().filter(e -> e.getValue().outcome() != Outcome.DENIED).toList(),
                Map.Entry::getKey, Map.Entry::getValue);
        assertThat(digests(lines(a), Line::subject, Line::result)).isEqualTo(expected);
        assertThat(a.candidates()).isEqualTo(forward.size());
        assertThat(a.denied()).isEqualTo((int) forward.values().stream().filter(r -> r.outcome() == Outcome.DENIED).count());
        a.confirmed().forEach(l -> assertThat(l.result().outcome()).isEqualTo(Outcome.CONFIRMED));
        a.unknown().forEach(l -> assertThat(l.result().outcome()).isEqualTo(Outcome.UNKNOWN));
    }

    /** How many steps something takes. */
    public static long work(Consumer<Work> evaluation) {
        long all = 1_000_000;
        Work work = Work.atMost(all);
        evaluation.accept(work);
        long left = 0;
        while (true) {
            try {
                work.step();
                left++;
            } catch (Work.ExhaustedException spent) {
                return all - left;
            }
        }
    }

    /**
     * The same question with less and less work: whoever is still answered has the same answer, and all the others are named.
     *
     * @return how many of these answers were not complete
     */
    public static int stopped(InverseAnswer whole, LongFunction<InverseAnswer> withWork) {
        Map<EntityRef, String> expected = digests(lines(whole), Line::subject, Line::result);
        int stopped = 0;
        for (long work : new long[] {1, 3, 10, 30, 100, 300, 1_000, 1_000_000}) {
            InverseAnswer a = withWork.apply(work);
            Map<EntityRef, String> left = new HashMap<>(expected);
            a.notEvaluated().forEach(left::remove);
            assertThat(digests(lines(a), Line::subject, Line::result)).as("%s steps", work).isEqualTo(left);
            long lines = a.notEvaluated().stream().filter(expected::containsKey).count();
            assertThat(a.denied()).as("nobody is denied without an evaluation").isEqualTo(whole.denied() - (int) (a.notEvaluated().size() - lines));
            assertThat(a.candidates()).isEqualTo(whole.candidates());
            boolean limited = a.notEnumerable().contains(Reason.of("work-limit-reached"));
            assertThat(limited || a.notEvaluated().isEmpty()).isTrue();
            assertThat(limited || a.equals(whole)).isTrue();
            stopped += limited ? 1 : 0;
        }
        assertThat(withWork.apply(1_000_000)).isEqualTo(whole);
        return stopped;
    }

    private static <T> Map<EntityRef, String> digests(List<T> items, Function<T, EntityRef> who, Function<T, AccessResult> what) {
        Map<EntityRef, String> out = new TreeMap<>(InverseAnswer.ORDER);
        items.forEach(i -> out.put(who.apply(i), what.apply(i).outcome() + " " + what.apply(i).contentDigest()));
        return out;
    }

    public static List<Line> lines(InverseAnswer a) {
        return Stream.of(a.confirmed(), a.potential(), a.unknown()).flatMap(List::stream).toList();
    }

    public static boolean names(List<Line> lines, EntityRef subject) {
        return lines.stream().anyMatch(l -> l.subject().equals(subject));
    }
}
