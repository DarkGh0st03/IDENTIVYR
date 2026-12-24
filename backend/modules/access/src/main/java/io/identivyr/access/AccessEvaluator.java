package io.identivyr.access;

import io.identivyr.access.AccessResult.Layer;

/**
 * An evaluator of one domain and one layer: a pure function of the query, the facts and the context. It
 * reads nothing by itself. The first one is
 * {@link io.identivyr.access.kubernetes.KubernetesRbacEvaluator} (M2-4).
 *
 * <p>What an evaluator has to demonstrate, because no type can: that every step of a witness is a fact of the
 * projection or a documented rule; that the last step covers the resource <b>and</b> the action asked for; that
 * {@link #dependencies} names every entry in which a grant could be; that it reports each hypothesis it uses as an
 * assumption step; and that it answers UNKNOWN for a request outside its domain.
 *
 * @param <F> the facts it reads, all from one projection session
 */
public interface AccessEvaluator<F> {

    Layer layer();

    /** The coverage entries an answer to the query can depend on. */
    DependencyRequest dependencies(AccessQuery query);

    /**
     * @throws EvaluationRefusedException if a bound is exceeded; it is never reported as UNKNOWN
     */
    default AccessResult evaluate(AccessQuery query, F facts, EvaluationProvenance provenance) {
        return evaluate(query, facts, provenance, Work.unlimited());
    }

    /**
     * The same answer, as long as the work is enough. Every step that counts for the evaluator's own bound is taken from it.
     *
     * @throws EvaluationRefusedException if a bound of the evaluator is exceeded
     * @throws Work.ExhaustedException    if the work is spent before there is an answer
     */
    AccessResult evaluate(AccessQuery query, F facts, EvaluationProvenance provenance, Work work);
}
