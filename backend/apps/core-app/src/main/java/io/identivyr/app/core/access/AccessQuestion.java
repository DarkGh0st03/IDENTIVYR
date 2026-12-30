package io.identivyr.app.core.access;

import io.identivyr.access.AccessEvaluator;
import io.identivyr.access.AccessQuery;
import io.identivyr.access.AccessResult;
import io.identivyr.access.AccessResult.Outcome;
import io.identivyr.access.EvaluationProvenance;
import io.identivyr.access.Reads;
import io.identivyr.access.Work;
import io.identivyr.access.EntityRef;
import io.identivyr.app.core.access.SourceLoader.Loaded;
import io.identivyr.identity.Results.Association;
import io.identivyr.identity.Results.CorrelationResult;
import java.time.Instant;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.function.BiFunction;

/**
 * One question that was read and is well formed, not yet answered.
 *
 * @param domain the evaluator's domain, as the capabilities name it
 * @param connectorType the kind of source the domain can be asked about
 * @param reads what the evaluator reads of the source; empty if it can look at any item
 * @param normalised the question as it was understood, every field present, in a fixed order
 * @param aboutPerson whether the answer needs the identities, read in the same snapshot as the source
 * @param evaluator answers it from the loaded source
 */
public record AccessQuestion(AccessDomain domain, String source, String connectorType, Optional<Reads> reads, Map<String, Object> normalised,
        boolean aboutPerson, Evaluator evaluator) implements AskedQuestion {

    /** Answers from the loaded source; {@code identities} is {@code null} unless the question is about a person. */
    @FunctionalInterface
    public interface Evaluator {

        /** @param maxWork steps of everything that is evaluated for this question; beyond them there is no answer */
        ForwardAnswer answer(Loaded loaded, CorrelationResult identities, long maxWork);
    }

    /**
     * What the evaluator said.
     *
     * @param person for a question about a person the account it was said of; otherwise {@code null}
     * @param direct for a POTENTIAL what is known of the access without the step, DENIED or UNKNOWN; otherwise {@code null}
     */
    public record Answer(AccessResult result, PersonAccount person, AccessResult direct) implements ForwardAnswer {

        public Answer {
            Objects.requireNonNull(result, "result");
            if ((result.outcome() == Outcome.POTENTIAL) != (direct != null)) {
                throw new IllegalArgumentException("a POTENTIAL, and nothing else, says what is known of the direct access");
            }
            if (direct != null && (direct.outcome() != Outcome.DENIED && direct.outcome() != Outcome.UNKNOWN || !direct.query().equals(result.query()))) {
                throw new IllegalArgumentException("the direct access of a POTENTIAL is that of the same question, and is DENIED or UNKNOWN");
            }
        }

        @Override
        public Outcome outcome() {
            return result.outcome();
        }

        @Override
        public Instant evaluatedAt() {
            return result.provenance().evaluatedAt();
        }

        @Override
        public Map<String, Object> document(AccessQuestion question) {
            return AccessDocuments.evaluation(question, this);
        }

        /**
         * The answer of an evaluator of potential access. A POTENTIAL hides what the direct answer was (ADR-055 B3), so the direct evaluator
         * is asked again, about the same facts: it gives the answer it gave before.
         *
         * @param work shared by both: the first evaluates one identity after another, so its own bound of each is none for the question
         */
        static <F> Answer of(AccessQuery query, F facts, AccessEvaluator<F> evaluator, EvaluationProvenance provenance, AccessEvaluator<F> direct,
                EvaluationProvenance ofDirect, Work work) {
            AccessResult r = evaluator.evaluate(query, facts, provenance, work);
            return new Answer(r, null, r.outcome() == Outcome.POTENTIAL ? direct.evaluate(query, facts, ofDirect, work) : null);
        }
    }

    /**
     * The account by which a question about a person was answered (OD-11).
     *
     * @param association the definitive current association, with its basis and qualifications (ADR-043 §6)
     * @param contextDigest the context of the identity evaluation
     */
    public record PersonAccount(String identityId, EntityRef account, Association association, String contextDigest) {
    }

    /** A question that names its subject in the source itself. */
    public AccessQuestion(AccessDomain domain, String source, String connectorType, Optional<Reads> reads, Map<String, Object> normalised,
            BiFunction<Loaded, Work, ForwardAnswer> evaluator) {
        this(domain, source, connectorType, reads, normalised, false, (loaded, identities, maxWork) -> evaluator.apply(loaded, Work.atMost(maxWork)));
    }

    public AccessQuestion {
        Objects.requireNonNull(domain, "domain");
        Objects.requireNonNull(source, "source");
        Objects.requireNonNull(connectorType, "connector type");
        Objects.requireNonNull(reads, "reads");
        Objects.requireNonNull(evaluator, "evaluator");
        normalised = Collections.unmodifiableMap(new LinkedHashMap<>(normalised));
    }
}
