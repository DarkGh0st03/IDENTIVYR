package io.identivyr.access.inverse;

import io.identivyr.access.AccessQuery.Action;
import io.identivyr.access.AccessQuery.Resource;
import io.identivyr.access.AccessResult;
import io.identivyr.access.AccessResult.Layer;
import io.identivyr.access.AccessResult.Outcome;
import io.identivyr.access.EntityRef;
import io.identivyr.access.Reason;
import java.util.Collections;
import java.util.Comparator;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.stream.Stream;

/**
 * Who has an access, as far as the facts say. Everybody who was asked for is in it: by name if the access is there, is possible
 * or cannot be determined, and in a number if it is denied. Whoever was not evaluated because the work was spent is named
 * apart, and the answer is then never complete.
 *
 * @param denied        how many subjects do not have the access
 * @param deniedReasons on how many of those answers each reason is: what a denial leaves open would otherwise be lost
 * @param notEvaluated  who was not evaluated to the end: nothing is known about them, least of all a denial
 * @param notEnumerable why a subject that is not in the lists of answers may have the access; empty if none can. Never to be left out when
 *                      the lists are shown
 */
public record InverseAnswer(Action action, Resource resource, Layer layer, List<Line> confirmed, List<Line> potential,
        List<Line> unknown, int denied, Map<String, Integer> deniedReasons, List<EntityRef> notEvaluated,
        Set<Reason> notEnumerable) {

    /** The code under which {@link #notEnumerable()} is reported. */
    public static final String SUBJECT_SET_NOT_ENUMERABLE = "subject-set-not-enumerable";

    static final Comparator<EntityRef> ORDER = Comparator.comparing(EntityRef::source).thenComparing(EntityRef::type)
            .thenComparing(EntityRef::nativeId);

    /** One subject. {@code result} is the answer of the forward evaluator as it is, with its evidence and its reasons. */
    public record Line(EntityRef subject, Set<Reason> notes, AccessResult result) {

        public Line {
            Objects.requireNonNull(subject, "subject");
            Objects.requireNonNull(result, "result");
            notes = Collections.unmodifiableSet(new TreeSet<>(notes));
        }
    }

    public InverseAnswer {
        Objects.requireNonNull(action, "action");
        Objects.requireNonNull(resource, "resource");
        Objects.requireNonNull(layer, "layer");
        confirmed = lines(confirmed, Outcome.CONFIRMED, action, resource);
        potential = lines(potential, Outcome.POTENTIAL, action, resource);
        unknown = lines(unknown, Outcome.UNKNOWN, action, resource);
        deniedReasons = Collections.unmodifiableMap(new TreeMap<>(deniedReasons));
        notEnumerable = Collections.unmodifiableSet(new TreeSet<>(notEnumerable));
        notEvaluated = notEvaluated.stream().sorted(ORDER).toList();
        long distinct = Stream.concat(Stream.of(confirmed, potential, unknown).flatMap(List::stream).map(Line::subject), notEvaluated.stream())
                .distinct().count();
        if (distinct != confirmed.size() + potential.size() + unknown.size() + notEvaluated.size()) {
            throw new IllegalArgumentException("a subject has one line");
        }
        if (!notEvaluated.isEmpty() && notEnumerable.isEmpty()) {
            throw new IllegalArgumentException("an answer that leaves somebody out says so");
        }
        if (denied < 0) {
            throw new IllegalArgumentException("a number of subjects is not negative");
        }
    }

    private static List<Line> lines(List<Line> lines, Outcome outcome, Action action, Resource resource) {
        if (lines.stream().anyMatch(l -> l.result().outcome() != outcome || !l.result().query().action().equals(action)
                || !l.result().query().resource().equals(resource))) {
            throw new IllegalArgumentException("a line of another question, or in the wrong group");
        }
        return lines.stream().sorted(Comparator.comparing(Line::subject, ORDER)).toList();
    }

    /** How many subjects were asked for, evaluated or not. */
    public int candidates() {
        return confirmed.size() + potential.size() + unknown.size() + denied + notEvaluated.size();
    }

    /** Whether nobody but the subjects in the lists of answers can have the access. */
    public boolean enumerable() {
        return notEnumerable.isEmpty();
    }
}
