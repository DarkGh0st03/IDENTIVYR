package io.identivyr.app.core.access;

import io.identivyr.access.EvaluationProvenance;
import io.identivyr.access.Reads;
import io.identivyr.access.inverse.InverseAnswer;
import io.identivyr.app.core.access.SourceLoader.Loaded;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;

/**
 * "Who has this access?" (M2-9, ADR-055 part A), read and well formed.
 *
 * @param evaluator answers it from the loaded source
 */
public record InverseQuestion(AccessDomain domain, String source, String connectorType, Optional<Reads> reads,
        Map<String, Object> normalised, Evaluator evaluator) implements AskedQuestion {

    /** {@code maxWork}: how many steps the evaluations of all subjects may take together (ADR-055 A5). */
    @FunctionalInterface
    public interface Evaluator {

        Answer answer(Loaded loaded, long maxWork);
    }

    /** @param provenance of the evaluator without any hypothesis; each line of the list has its own as well */
    public record Answer(InverseAnswer subjects, EvaluationProvenance provenance) {

        public Answer {
            Objects.requireNonNull(subjects, "subjects");
            Objects.requireNonNull(provenance, "provenance");
        }
    }

    public InverseQuestion {
        Objects.requireNonNull(domain, "domain");
        Objects.requireNonNull(source, "source");
        Objects.requireNonNull(connectorType, "connector type");
        Objects.requireNonNull(reads, "reads");
        Objects.requireNonNull(evaluator, "evaluator");
        normalised = Collections.unmodifiableMap(new LinkedHashMap<>(normalised));
    }

    static InverseQuestion of(AccessDomain domain, String source, Optional<Reads> reads, Map<String, Object> request, Evaluator evaluator) {
        Map<String, Object> normalised = new LinkedHashMap<>();
        normalised.put("format", QuestionReader.INVERSE_FORMAT);
        normalised.put("domain", domain.name());
        normalised.put("source", source);
        normalised.put("request", request);
        return new InverseQuestion(domain, source, domain.connectorType(), reads, normalised, evaluator);
    }
}
