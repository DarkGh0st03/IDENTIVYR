package io.identivyr.app.core.access;

import io.identivyr.access.AccessResult;
import io.identivyr.access.AccessResult.Denied;
import io.identivyr.access.AccessResult.Outcome;
import io.identivyr.access.Reason;
import io.identivyr.access.postgresql.RowAccess;
import java.time.Instant;
import java.util.Collections;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;

/**
 * What the evaluators said about the rows of a relation (M2-7, FR-046).
 *
 * @param causes why the outcome is DENIED, and empty for any other: see {@link #of}
 */
public record RowAnswer(RowAccess rows, Set<Reason> causes) implements ForwardAnswer {

    /** On a DENIED about a relation: it may be held on every column, and then the statement works without it. */
    private static final Set<String> ON_COLUMNS = Set.of("granted-on-columns", "columns-not-observed");

    public RowAnswer {
        causes = Collections.unmodifiableSet(new TreeSet<>(causes));
        if (causes.isEmpty() == (rows.outcome() == Outcome.DENIED)) {
            throw new IllegalArgumentException("a DENIED, and nothing else, has a cause");
        }
    }

    /**
     * The causes of the evaluator without those that deny nothing. It names every privilege that is not held on the relation, also one that may be
     * held on every column: this leaves its layer undecided, so it is no cause.
     */
    static RowAnswer of(RowAccess rows) {
        Set<Reason> causes = new TreeSet<>(rows.causes());
        rows.privileges().stream().filter(RowAnswer::perhapsOnColumns).forEach(p -> causes.remove(new Reason("privilege-not-held", p.query().action().name())));
        return new RowAnswer(rows, causes);
    }

    private static boolean perhapsOnColumns(AccessResult privilege) {
        return privilege instanceof Denied d && d.limits().stream().map(Reason::code).anyMatch(ON_COLUMNS::contains);
    }

    @Override
    public Outcome outcome() {
        return rows.outcome();
    }

    /** The same for the three layers: a composition of different evaluations does not exist. */
    @Override
    public Instant evaluatedAt() {
        return rows.layers().l1().provenance().evaluatedAt();
    }

    @Override
    public Map<String, Object> document(AccessQuestion question) {
        return AccessDocuments.rows(question, this);
    }
}
