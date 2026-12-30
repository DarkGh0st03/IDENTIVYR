package io.identivyr.app.core.access;

import io.identivyr.access.Reads;
import io.identivyr.app.core.access.SourceLoader.Loaded;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;

/**
 * "Whom could this identity become, by steps of its own one after the other?" (FR-048, ADR-056), read and well formed.
 *
 * @param evaluator answers it from the loaded source
 */
public record StepsQuestion(AccessDomain domain, String source, String connectorType, Optional<Reads> reads,
        Map<String, Object> normalised, Evaluator evaluator) implements AskedQuestion {

    /** {@code maxWork}: how many steps of work the whole question may take; if they do not suffice the answer says so. */
    @FunctionalInterface
    public interface Evaluator {

        ListAnswer answer(Loaded loaded, long maxWork);
    }

    public StepsQuestion {
        Objects.requireNonNull(domain, "domain");
        Objects.requireNonNull(source, "source");
        Objects.requireNonNull(connectorType, "connector type");
        Objects.requireNonNull(reads, "reads");
        Objects.requireNonNull(evaluator, "evaluator");
        normalised = Collections.unmodifiableMap(new LinkedHashMap<>(normalised));
    }

    static StepsQuestion of(AccessDomain domain, String source, Optional<Reads> reads, Map<String, Object> subject, Evaluator evaluator) {
        Map<String, Object> normalised = new LinkedHashMap<>();
        normalised.put("format", QuestionReader.STEPS_FORMAT);
        normalised.put("domain", domain.name());
        normalised.put("source", source);
        normalised.put("subject", subject);
        return new StepsQuestion(domain, source, domain.connectorType(), reads, normalised, evaluator);
    }
}
