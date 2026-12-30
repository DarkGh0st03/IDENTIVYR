package io.identivyr.access.inverse;

import io.identivyr.access.AccessEvaluator;
import io.identivyr.access.AccessQuery;
import io.identivyr.access.AccessQuery.Action;
import io.identivyr.access.AccessQuery.Resource;
import io.identivyr.access.AccessQuery.Subject;
import io.identivyr.access.AccessResult;
import io.identivyr.access.AccessResult.Denied;
import io.identivyr.access.AccessResult.Outcome;
import io.identivyr.access.AccessResult.Unknown;
import io.identivyr.access.EntityRef;
import io.identivyr.access.EvaluationRefusedException;
import io.identivyr.access.Reason;
import io.identivyr.access.Work;
import io.identivyr.access.inverse.InverseAnswer.Line;
import java.util.ArrayList;
import java.util.EnumMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;

/**
 * "Which subjects have this access to this resource?" (M2-9, ADR-055 part A): the forward question for every candidate, over
 * the same facts. The rules of access are those of the evaluator alone.
 *
 * <p>There is no list that is shortened in silence. More candidates than the bound, or one of them that the evaluator refuses,
 * refuse the whole question with an {@link EvaluationRefusedException}: a list that is missing somebody looks like one that
 * is not. When the work for the whole question is spent, whoever was not evaluated to the end is named as such, is never
 * counted as denied, and the answer says that it is not complete.
 */
public final class InverseEvaluator<F> {

    /** OD-14 (ADR-055 part A). */
    public static final int MAX_CANDIDATES = 25_000;
    static final String TOO_MANY = "inverse-max-candidates";
    /** Steps of all candidates together (ADR-055 A5). A laboratory value: about three seconds. */
    public static final long MAX_WORK = 20_000_000;
    static final String WORK_LIMIT = "work-limit-reached";
    /** Stands in the reasons for the invented identifier of a subject that nobody observed. */
    static final String UNLISTED = "unlisted";

    private final AccessEvaluator<F> evaluator;
    private final SubjectCatalog<F> catalog;
    private final int maxCandidates;
    private final long maxWork;

    public InverseEvaluator(AccessEvaluator<F> evaluator, SubjectCatalog<F> catalog) {
        this(evaluator, catalog, MAX_CANDIDATES, MAX_WORK);
    }

    public InverseEvaluator(AccessEvaluator<F> evaluator, SubjectCatalog<F> catalog, int maxCandidates, long maxWork) {
        if (maxCandidates < 1 || maxWork < 1) {
            throw new IllegalArgumentException("the bound of an inverse question must be positive");
        }
        this.evaluator = evaluator;
        this.catalog = catalog;
        this.maxCandidates = maxCandidates;
        this.maxWork = maxWork;
    }

    public InverseAnswer whoCan(Action action, Resource resource, F facts) {
        Map<EntityRef, Candidate> candidates = new TreeMap<>(InverseAnswer.ORDER);
        for (Candidate c : catalog.candidates(facts)) {
            candidates.merge(c.subject(), c, Candidate::merge);
            if (candidates.size() > maxCandidates) {
                throw new EvaluationRefusedException(TOO_MANY);
            }
        }
        Work work = Work.atMost(maxWork);
        // First, so that the reasons of the notice do not depend on how far the work goes.
        Set<Reason> notEnumerable = notEnumerable(action, resource, facts, work);
        List<EntityRef> notEvaluated = new ArrayList<>();
        Map<Outcome, List<Line>> lines = new EnumMap<>(Outcome.class);
        int denied = 0;
        Map<String, Integer> deniedReasons = new TreeMap<>();
        for (Candidate c : candidates.values()) {
            AccessResult r;
            try {
                r = ask(c, action, resource, facts, work);
            } catch (Work.ExhaustedException e) {
                notEvaluated.add(c.subject());
                notEnumerable.add(Reason.of(WORK_LIMIT));
                continue;
            }
            if (r.outcome() != Outcome.DENIED) {
                lines.computeIfAbsent(r.outcome(), k -> new ArrayList<>()).add(new Line(c.subject(), c.notes(), r));
            } else {
                // Only counted: of a large source these are nearly all.
                denied++;
                r.reasons().stream().map(Reason::code).distinct().forEach(code -> deniedReasons.merge(code, 1, Integer::sum));
            }
        }
        return new InverseAnswer(action, resource, evaluator.layer(), lines.getOrDefault(Outcome.CONFIRMED, List.of()),
                lines.getOrDefault(Outcome.POTENTIAL, List.of()), lines.getOrDefault(Outcome.UNKNOWN, List.of()),
                denied, deniedReasons, notEvaluated, notEnumerable);
    }

    /** Only a DENIED on current evidence for every kind of unlisted subject, and a complete list of the others, leave nobody out. */
    private Set<Reason> notEnumerable(Action action, Resource resource, F facts, Work work) {
        Set<Reason> out = new TreeSet<>(catalog.gaps(facts));
        for (Candidate c : catalog.unlisted(facts)) {
            AccessResult r;
            try {
                r = ask(c, action, resource, facts, work);
            } catch (Work.ExhaustedException e) {
                out.add(Reason.of(WORK_LIMIT));
                continue;
            }
            if (r.outcome() == Outcome.UNKNOWN) {
                r.reasons().forEach(x -> out.add(new Reason(x.code(), x.detail().replace(c.asked().nativeId(), UNLISTED))));
            } else if (r instanceof Denied d) {
                out.addAll(d.coverage().qualifying());
            } else {
                out.add(new Reason("access-of-unlisted-subjects", c.subject().type() + "/" + UNLISTED));
            }
        }
        return out;
    }

    private AccessResult ask(Candidate c, Action action, Resource resource, F facts, Work work) {
        AccessQuery query = new AccessQuery(new Subject(c.asked()), action, resource);
        return c.notEvaluable().isPresent()
                ? new Unknown(query, evaluator.layer(), Set.of(c.notEvaluable().get()), Set.of(), c.provenance())
                : evaluator.evaluate(query, facts, c.provenance(), work);
    }
}
