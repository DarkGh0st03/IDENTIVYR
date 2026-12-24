package io.identivyr.access;

import static io.identivyr.access.InvalidAccessResultException.require;

import io.identivyr.observation.projection.Projection.EvaluationContext;
import java.time.Instant;
import java.util.Collection;
import java.util.Collections;
import java.util.Map;
import java.util.Objects;
import java.util.TreeMap;

/**
 * What an evaluation depended on besides the facts: the projection's evaluation time and configuration, the
 * epoch of every source used, the evaluator and its version, and two kinds of things nobody observed:
 *
 * <ul>
 *   <li>{@code domain}: what the evaluator takes as given about the target for <b>every</b> query, for example
 *       which authorizers it runs. It says for which targets the answer is meant;
 *   <li>{@code assumptions}: hypotheses of <b>this</b> query, for example "suppose the user is in group g". They
 *       are part of the question. An answer that depends on one is about the hypothesis and is never
 *       {@linkplain AccessResult#definitive() definitive}.
 * </ul>
 *
 * The context digest covers all of it and nothing of the conclusion.
 */
public record EvaluationProvenance(Instant evaluatedAt, String configurationDigest, Map<String, String> epochs,
        String evaluator, String evaluatorVersion, Map<String, String> domain, Map<String, String> assumptions) {

    public EvaluationProvenance {
        Objects.requireNonNull(evaluatedAt, "evaluated at");
        require(configurationDigest != null && !configurationDigest.isBlank(), "provenance needs the configuration digest");
        require(evaluator != null && !evaluator.isBlank(), "provenance needs the evaluator");
        require(evaluatorVersion != null && !evaluatorVersion.isBlank(), "provenance needs the evaluator's version");
        epochs = Collections.unmodifiableMap(new TreeMap<>(epochs));
        require(!epochs.isEmpty(), "provenance needs the epoch of every source used");
        domain = Collections.unmodifiableMap(new TreeMap<>(domain));
        assumptions = Collections.unmodifiableMap(new TreeMap<>(assumptions));
        require(java.util.stream.Stream.of(epochs, domain, assumptions).flatMap(m -> m.entrySet().stream())
                .noneMatch(e -> e.getKey().isBlank() || e.getValue() == null), "provenance has an entry without a name or a value");
    }

    /** From the context of the projection session that gave the facts, for the sources used. */
    public static EvaluationProvenance of(EvaluationContext context, Collection<String> sources, String evaluator,
            String evaluatorVersion, Map<String, String> domain, Map<String, String> assumptions) {
        Map<String, String> epochs = new TreeMap<>();
        for (String s : sources) {
            String epoch = context.epochs().get(s);
            require(epoch != null, "the projection context has no epoch for a source used");
            epochs.put(s, epoch);
        }
        return new EvaluationProvenance(context.evaluatedAt(), context.configurationDigest(), epochs, evaluator,
                evaluatorVersion, domain, assumptions);
    }

    public String digest() {
        return new Canonical("idv-access-context/1").value(evaluatedAt).value(configurationDigest).map(epochs).value(evaluator)
                .value(evaluatorVersion).map(domain).map(assumptions).hex();
    }
}
