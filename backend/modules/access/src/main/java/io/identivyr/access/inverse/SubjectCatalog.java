package io.identivyr.access.inverse;

import io.identivyr.access.Reason;
import java.util.Collection;
import java.util.Set;

/**
 * Who an inverse question is asked for in one domain. It selects nobody by a rule of access: a subject that is left out
 * is a subject that the answer keeps silent about.
 *
 * @param <F> the facts of the domain, as its evaluator takes them
 */
public interface SubjectCatalog<F> {

    /** Every subject that the facts name, whatever is known about it. One that comes twice is one candidate, with the notes of both. */
    Collection<Candidate> candidates(F facts);

    /**
     * Subjects that nobody observed, one for each kind that could exist: asked for like the others, they tell whether
     * somebody who is not in the list could have the access. None, if a complete list of the subjects leaves nobody out.
     */
    Collection<Candidate> unlisted(F facts);

    /** Why the facts may not name every subject there is: entries that were not read, or not lately, and subjects that cannot be read. */
    Set<Reason> gaps(F facts);
}
