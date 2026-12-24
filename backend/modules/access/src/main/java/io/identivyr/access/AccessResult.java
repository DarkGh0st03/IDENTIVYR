package io.identivyr.access;

import static io.identivyr.access.InvalidAccessResultException.require;

import java.util.Collection;
import java.util.Collections;
import java.util.List;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.TreeSet;

/**
 * The answer to one query at one layer (M2-2, ADR-044). One record per outcome, so that a forbidden
 * combination has no representation: nobody passes a currency, it is always derived from the evidence the
 * result carries, and an UNKNOWN has none. Outcome, currency, layer, evidence, reasons, open conditions and
 * provenance are separate, and nothing is a score.
 *
 * <p>An absence of access can be stated only through {@link #noPath}, or by a {@link Denied} built on the
 * same rule. An evaluation that exceeds a bound is an {@link EvaluationRefusedException}, never a result.
 */
public sealed interface AccessResult {

    enum Outcome { CONFIRMED, DENIED, POTENTIAL, UNKNOWN }

    /** Of a decided outcome: whether it holds for the observation interval, or with qualifications. */
    enum Currency { CONTEMPORARY, UNCERTAIN }

    enum Layer {
        /** The authorization data of the target. */
        L1,
        /** Restrictions on the data or object, beyond the authorization. */
        L2,
        /** Whether the subject can reach the target at all, for example log in. */
        L3,
        /** Conditions outside the target. Not part of a {@link CompositeResult}. */
        L4
    }

    AccessQuery query();

    Layer layer();

    EvaluationProvenance provenance();

    Outcome outcome();

    /** Empty for UNKNOWN, and only for it. */
    Optional<Currency> currency();

    /** Why a decided outcome is not contemporary, or why nothing could be decided. Ordered. */
    Set<Reason> reasons();

    /**
     * The hypotheses of the query that the conclusion depends on, by key: if not empty, the answer is about the
     * hypothesis and not about the subject as it is. Their values are in the {@link #provenance()}. A derivation
     * depends on those it uses; an absence depends on all of them, because every one was excluded as a source of
     * access under them. UNKNOWN concludes nothing, so it depends on none.
     */
    Set<String> conditionalOn();

    /** The only predicate a consumer may use as an established fact, always together with the layer. */
    default boolean definitive() {
        return (outcome() == Outcome.CONFIRMED || outcome() == Outcome.DENIED)
                && currency().equals(Optional.of(Currency.CONTEMPORARY));
    }

    /**
     * What is concluded: query, layer, outcome, currency, and the hypotheses it depends on with their values. The
     * same conclusion from other evidence keeps it; "denied" and "denied if the user is in g" differ.
     */
    default String semanticDigest() {
        return new Canonical("idv-access-semantic/1").rows(List.of(query().parts())).value(layer()).value(outcome())
                .value(currency().orElse(null)).rows(conditionalOn().stream()
                        .map(k -> List.of(k, provenance().assumptions().get(k))).toList()).hex();
    }

    /** What is concluded and on which evidence, without the evaluation context. */
    String contentDigest();

    /** The evaluation context alone. */
    default String contextDigest() {
        return provenance().digest();
    }

    private Canonical content() {
        return new Canonical("idv-access-content/1").value(semanticDigest())
                .rows(reasons().stream().map(Reason::parts).toList());
    }

    private static void common(AccessQuery query, Layer layer, EvaluationProvenance provenance) {
        Objects.requireNonNull(query, "query");
        Objects.requireNonNull(layer, "layer");
        Objects.requireNonNull(provenance, "provenance");
    }

    private static void derivation(AccessQuery query, Witness witness, EvaluationProvenance provenance) {
        require(witness.query().equals(query), "a derivation of another query is no evidence for this one");
        require(provenance.epochs().keySet().containsAll(witness.sources()),
                "a derivation uses a source that its provenance does not name");
        require(provenance.assumptions().keySet().containsAll(witness.assumptions()),
                "a derivation uses an assumption that its context does not declare");
    }

    private static <T extends Comparable<T>> Set<T> sorted(Collection<T> items) {
        return Collections.unmodifiableSet(new TreeSet<>(items));
    }

    /** The access is derived by observed facts and named rules. */
    record Confirmed(AccessQuery query, Layer layer, Witness witness, EvaluationProvenance provenance) implements AccessResult {

        public Confirmed {
            common(query, layer, provenance);
            Objects.requireNonNull(witness, "witness");
            derivation(query, witness, provenance);
        }

        @Override
        public Outcome outcome() {
            return Outcome.CONFIRMED;
        }

        @Override
        public Optional<Currency> currency() {
            return Optional.of(witness.currency());
        }

        @Override
        public Set<Reason> reasons() {
            return witness.qualifications();
        }

        @Override
        public Set<String> conditionalOn() {
            return witness.assumptions();
        }

        @Override
        public String contentDigest() {
            return ((AccessResult) this).content().rows(witness.parts()).hex();
        }
    }

    /** The subject could obtain the access by the enabling steps, if the open preconditions hold. */
    record Potential(AccessQuery query, Layer layer, Witness enabling, Set<Condition> openPreconditions,
            EvaluationProvenance provenance) implements AccessResult {

        public Potential {
            common(query, layer, provenance);
            Objects.requireNonNull(enabling, "enabling steps");
            derivation(query, enabling, provenance);
            openPreconditions = sorted(openPreconditions);
            require(!openPreconditions.isEmpty(), "POTENTIAL needs an open precondition");
        }

        @Override
        public Outcome outcome() {
            return Outcome.POTENTIAL;
        }

        @Override
        public Optional<Currency> currency() {
            return Optional.of(enabling.currency());
        }

        @Override
        public Set<Reason> reasons() {
            return enabling.qualifications();
        }

        @Override
        public Set<String> conditionalOn() {
            return enabling.assumptions();
        }

        @Override
        public String contentDigest() {
            return ((AccessResult) this).content().rows(enabling.parts())
                    .rows(openPreconditions.stream().map(Condition::parts).toList()).hex();
        }
    }

    /**
     * No derivation exists, and the coverage it would have been in supports saying so. {@code limits} are what the
     * evaluator knows that the absence does not exclude, for example a path it does not model (ADR-049 §6). They
     * are reasons of the result, so they can only weaken it: a DENIED with a limit is never contemporary.
     */
    record Denied(AccessQuery query, Layer layer, DependencySet coverage, Set<Reason> limits, EvaluationProvenance provenance)
            implements AccessResult {

        public Denied(AccessQuery query, Layer layer, DependencySet coverage, EvaluationProvenance provenance) {
            this(query, layer, coverage, Set.of(), provenance);
        }

        public Denied {
            common(query, layer, provenance);
            Objects.requireNonNull(coverage, "coverage");
            limits = sorted(limits);
            require(coverage.blocking().isEmpty(), "DENIED is not supported: " + coverage.blocking());
            require(coverage.entries().stream().anyMatch(e -> e.source().equals(query.resource().ref().source())),
                    "DENIED relies on no coverage of the resource's source");
            require(provenance.epochs().keySet().containsAll(coverage.entries().stream().map(DependencySet.Entry::source).toList()),
                    "DENIED relies on a source that its provenance does not name");
        }

        @Override
        public Outcome outcome() {
            return Outcome.DENIED;
        }

        @Override
        public Optional<Currency> currency() {
            return Optional.of(reasons().isEmpty() ? Currency.CONTEMPORARY : Currency.UNCERTAIN);
        }

        @Override
        public Set<Reason> reasons() {
            Set<Reason> out = new TreeSet<>(coverage.qualifying());
            out.addAll(limits);
            conditionalOn().forEach(k -> out.add(new Reason("assumption", k)));
            return Collections.unmodifiableSet(out);
        }

        @Override
        public Set<String> conditionalOn() {
            return provenance.assumptions().keySet();
        }

        @Override
        public String contentDigest() {
            return ((AccessResult) this).content().rows(coverage.parts()).hex();
        }
    }

    /** Nothing was decided. {@code residual} names the unobserved conditions that would decide, if known. */
    record Unknown(AccessQuery query, Layer layer, Set<Reason> reasons, Set<Condition> residual,
            EvaluationProvenance provenance) implements AccessResult {

        public Unknown {
            common(query, layer, provenance);
            reasons = sorted(reasons);
            residual = sorted(residual);
            require(!reasons.isEmpty(), "UNKNOWN needs a reason");
        }

        @Override
        public Outcome outcome() {
            return Outcome.UNKNOWN;
        }

        @Override
        public Optional<Currency> currency() {
            return Optional.empty();
        }

        @Override
        public Set<String> conditionalOn() {
            return Set.of();
        }

        @Override
        public String contentDigest() {
            return ((AccessResult) this).content().rows(residual.stream().map(Condition::parts).toList()).hex();
        }
    }

    /**
     * No derivation was found, not even from facts that are only possible: DENIED if the coverage supports
     * it, otherwise UNKNOWN with every cause. It is never a DENIED with a weaker currency instead of UNKNOWN.
     */
    static AccessResult noPath(AccessQuery query, Layer layer, DependencySet coverage, EvaluationProvenance provenance) {
        return noPath(query, layer, coverage, Set.of(), provenance);
    }

    /** The same, with the limits a DENIED has to carry. They never turn an UNKNOWN into a DENIED. */
    static AccessResult noPath(AccessQuery query, Layer layer, DependencySet coverage, Set<Reason> limits,
            EvaluationProvenance provenance) {
        Set<Reason> blocking = coverage.blocking();
        return blocking.isEmpty() ? new Denied(query, layer, coverage, limits, provenance)
                : new Unknown(query, layer, blocking, Set.of(), provenance);
    }
}
