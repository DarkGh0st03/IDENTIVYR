package io.identivyr.access.inverse;

import io.identivyr.access.EntityRef;
import io.identivyr.access.EvaluationProvenance;
import io.identivyr.access.Reason;
import java.util.Collections;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.TreeSet;

/**
 * One subject of an inverse question.
 *
 * @param subject       who the line of the answer is about
 * @param asked         the subject given to the evaluator. Another one than {@code subject} only where the evaluator has no subject
 *                      of that type: a group of Kubernetes is asked for as a user who is in that group and in nothing else
 * @param provenance    the evaluator, its domain and the assumptions of this subject
 * @param notes         what the catalog knows about the subject and an access does not say
 * @param notEvaluable  why the evaluator cannot be asked: the answer is then UNKNOWN, and the subject stays in the list
 */
public record Candidate(EntityRef subject, EntityRef asked, EvaluationProvenance provenance, Set<Reason> notes,
        Optional<Reason> notEvaluable) {

    public Candidate {
        Objects.requireNonNull(subject, "subject");
        Objects.requireNonNull(asked, "asked");
        Objects.requireNonNull(provenance, "provenance");
        Objects.requireNonNull(notEvaluable, "not evaluable");
        notes = Collections.unmodifiableSet(new TreeSet<>(notes));
    }

    public static Candidate of(EntityRef subject, EvaluationProvenance provenance, Reason... notes) {
        return new Candidate(subject, subject, provenance, Set.of(notes), Optional.empty());
    }

    public static Candidate askedAs(EntityRef subject, EntityRef asked, EvaluationProvenance provenance) {
        return new Candidate(subject, asked, provenance, Set.of(), Optional.empty());
    }

    public static Candidate notEvaluable(EntityRef subject, EvaluationProvenance provenance, Reason why) {
        return new Candidate(subject, subject, provenance, Set.of(), Optional.of(why));
    }

    /** The same subject, named in two places. */
    Candidate merge(Candidate other) {
        if (!asked.equals(other.asked) || !provenance.equals(other.provenance) || !notEvaluable.equals(other.notEvaluable)) {
            throw new IllegalArgumentException("one subject, two different questions");
        }
        Set<Reason> all = new TreeSet<>(notes);
        all.addAll(other.notes);
        return new Candidate(subject, asked, provenance, all, notEvaluable);
    }
}
