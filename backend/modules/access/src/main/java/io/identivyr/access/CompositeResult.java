package io.identivyr.access;

import static io.identivyr.access.InvalidAccessResultException.require;

import io.identivyr.access.AccessResult.Currency;
import io.identivyr.access.AccessResult.Layer;
import io.identivyr.access.AccessResult.Outcome;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.TreeSet;

/**
 * The composition of L1, L2 and L3 of one query: all three are required for access. The results of the
 * layers stay readable. A layer that was not evaluated is passed as UNKNOWN; it cannot be left out.
 */
public record CompositeResult(AccessResult l1, AccessResult l2, AccessResult l3) {

    public CompositeResult {
        require(l1.layer() == Layer.L1 && l2.layer() == Layer.L2 && l3.layer() == Layer.L3,
                "composition needs L1, L2 and L3, in this order");
        require(l1.query().equals(l2.query()) && l2.query().equals(l3.query()), "layers of different queries cannot be composed");
        // Every pair: what one layer does not use would hide a disagreement of the other two.
        compatible(l1.provenance(), l2.provenance());
        compatible(l2.provenance(), l3.provenance());
        compatible(l1.provenance(), l3.provenance());
    }

    /**
     * The contract of a composition. Each layer has its own evaluator, with its own version and its own domain.
     *
     * <ul>
     *   <li>One evaluation: the same time and configuration, and the same epoch of every source two layers share.
     *   <li>One question: <b>the same assumptions, with the same values</b>. They belong to the query, so every
     *       evaluator receives all of them, those it does not use included. A layer that was not told of a hypothesis
     *       has answered about the subject as it is, and not about the hypothesis.
     *   <li>One target: what two evaluators both take as given about it must agree. A key only one of them has is fine.
     *   <li>One evaluator serving two layers has one version. Different evaluators need not have the same one.
     * </ul>
     */
    private static void compatible(EvaluationProvenance p, EvaluationProvenance q) {
        require(p.evaluatedAt().equals(q.evaluatedAt()) && p.configurationDigest().equals(q.configurationDigest())
                && agree(p.epochs(), q.epochs()), "layers of different evaluations cannot be composed");
        require(p.assumptions().equals(q.assumptions()), "layers under different assumptions cannot be composed");
        require(agree(p.domain(), q.domain()), "layers that take different things as given cannot be composed");
        require(!p.evaluator().equals(q.evaluator()) || p.evaluatorVersion().equals(q.evaluatorVersion()),
                "two versions of one evaluator cannot be composed");
    }

    private static boolean agree(Map<String, String> a, Map<String, String> b) {
        return a.entrySet().stream().allMatch(e -> b.getOrDefault(e.getKey(), e.getValue()).equals(e.getValue()));
    }

    public List<AccessResult> layers() {
        return List.of(l1, l2, l3);
    }

    public Outcome outcome() {
        for (Outcome o : List.of(Outcome.DENIED, Outcome.UNKNOWN, Outcome.POTENTIAL)) {
            if (layers().stream().anyMatch(r -> r.outcome() == o)) {
                return o;
            }
        }
        return Outcome.CONFIRMED;
    }

    /** One contemporary DENIED is enough to deny; any other conclusion is as weak as its weakest layer. */
    public Optional<Currency> currency() {
        Optional<Currency> now = Optional.of(Currency.CONTEMPORARY);
        return switch (outcome()) {
            case UNKNOWN -> Optional.empty();
            case DENIED -> layers().stream().anyMatch(r -> r.outcome() == Outcome.DENIED && r.definitive())
                    ? now : Optional.of(Currency.UNCERTAIN);
            case CONFIRMED, POTENTIAL -> layers().stream().allMatch(r -> r.currency().equals(now))
                    ? now : Optional.of(Currency.UNCERTAIN);
        };
    }

    /**
     * The hypotheses the composed conclusion depends on: those of the layers that deny, or of every layer. All
     * layers have the same ones, so no layer can deny without them while another denies under them.
     */
    public Set<String> conditionalOn() {
        Outcome o = outcome();
        if (o == Outcome.UNKNOWN) {
            return Set.of();
        }
        List<AccessResult> deciding = layers().stream().filter(r -> o != Outcome.DENIED || r.outcome() == o).toList();
        Set<String> out = new TreeSet<>();
        deciding.forEach(r -> out.addAll(r.conditionalOn()));
        return Collections.unmodifiableSet(out);
    }

    public boolean definitive() {
        return (outcome() == Outcome.CONFIRMED || outcome() == Outcome.DENIED)
                && currency().equals(Optional.of(Currency.CONTEMPORARY));
    }
}
