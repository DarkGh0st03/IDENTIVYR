package io.identivyr.app.core.access;

import io.identivyr.access.EvaluationProvenance;
import io.identivyr.access.Reads;
import io.identivyr.access.kubernetes.KubernetesReach;
import io.identivyr.app.core.access.SourceLoader.Loaded;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;

/**
 * "What does this subject reach?" (FR-049, ADR-056 §12), read and well formed.
 *
 * @param evaluator answers it from the loaded source
 */
public record ReachQuestion(AccessDomain domain, String source, String connectorType, Optional<Reads> reads,
        Map<String, Object> normalised, Evaluator evaluator) implements AskedQuestion {

    /** {@code maxWork}: how many steps the whole question may take; what it does not suffice for is named in the answer. */
    @FunctionalInterface
    public interface Evaluator {

        ListAnswer answer(Loaded loaded, long maxWork);
    }

    /** Of an account in Kubernetes: {@code access-reach-evaluation/1}. The other domains have their own. */
    public record Answer(KubernetesReach.Answer reach, EvaluationProvenance provenance) implements ListAnswer {

        public Answer {
            Objects.requireNonNull(reach, "reach");
            Objects.requireNonNull(provenance, "provenance");
        }

        @Override
        public boolean complete() {
            return reach.complete();
        }

        @Override
        public boolean workLimit() {
            return !reach.notEvaluated().count().isEmpty();
        }

        @Override
        public Map<String, Object> document(AskedQuestion question) {
            return AccessDocuments.reach(question, this);
        }
    }

    public ReachQuestion {
        Objects.requireNonNull(domain, "domain");
        Objects.requireNonNull(source, "source");
        Objects.requireNonNull(connectorType, "connector type");
        Objects.requireNonNull(reads, "reads");
        Objects.requireNonNull(evaluator, "evaluator");
        normalised = Collections.unmodifiableMap(new LinkedHashMap<>(normalised));
    }

    /** @param within the part of the source that is asked about, or {@code null} for all of it that is read */
    static ReachQuestion of(AccessDomain domain, String source, Optional<Reads> reads, Map<String, Object> subject, String within, Evaluator evaluator) {
        Map<String, Object> normalised = new LinkedHashMap<>();
        normalised.put("format", QuestionReader.REACH_FORMAT);
        normalised.put("domain", domain.name());
        normalised.put("source", source);
        normalised.put("subject", subject);
        normalised.put("within", within);
        return new ReachQuestion(domain, source, domain.connectorType(), reads, normalised, evaluator);
    }
}
