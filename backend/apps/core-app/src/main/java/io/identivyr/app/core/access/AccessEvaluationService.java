package io.identivyr.app.core.access;

import io.identivyr.access.AccessResult.Outcome;
import io.identivyr.access.EvaluationRefusedException;
import io.identivyr.access.Work;
import io.identivyr.access.inverse.InverseEvaluator;
import io.identivyr.app.core.access.AccessRefusal.Kind;
import io.identivyr.app.core.access.SourceLoader.Load;
import io.identivyr.app.core.access.SourceLoader.Loaded;
import io.identivyr.app.core.access.SourceLoader.PagingContractException;
import io.identivyr.app.core.access.SourceLoader.Refusal;
import io.identivyr.app.core.access.SourceLoader.Refused;
import io.identivyr.app.core.identity.IdentityService;
import io.identivyr.app.core.identity.IdentityService.CapacityExhaustedException;
import io.identivyr.app.core.projection.JdbcCurrentStateProjection.ProjectionUnavailableException;
import io.identivyr.identity.Results.CorrelationResult;
import io.identivyr.observation.projection.CurrentStateProjection;
import io.identivyr.observation.projection.Projection.SourceState;
import io.identivyr.platform.security.metrics.Metrics;
import io.identivyr.platform.security.metrics.Metrics.Label;
import java.time.Duration;
import java.util.Arrays;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.Function;
import java.util.function.Supplier;
import java.util.stream.Stream;

/**
 * Answers one question from one read-only projection session (M2-11, ADR-056). Nothing is written or cached. One evaluation
 * runs at a time in an instance (OD-14): an evaluation holds a whole source in memory. A few others wait for their turn in
 * order of arrival, for a limited time ({@link EvaluationTurns}); the rest is refused at once. Who waits has read nothing
 * from the database. The place is free again when the evaluation returns, fails or is refused, whatever became of the caller:
 * the body was read before it and the answer is sent after it, so no client can hold it.
 */
public final class AccessEvaluationService {

    private static final String ENUMERABLE = "ENUMERABLE";
    private static final String NOT_ENUMERABLE = "NOT_ENUMERABLE";
    private static final String WORK_LIMIT = "WORK_LIMIT";
    private static final String COMPLETE = "COMPLETE";
    private static final String NOT_COMPLETE = "NOT_COMPLETE";

    private final SourceLoader loader;
    private final CurrentStateProjection projection;
    private final List<AccessDomain> domains;
    private final IdentityService identities;
    private final EvaluationTurns turns;
    private final Metrics.Timer evaluations;
    private final Metrics.Timer inverseEvaluations;
    private final Metrics.Timer reachEvaluations;
    private final Metrics.Timer stepsEvaluations;

    public AccessEvaluationService(SourceLoader loader, CurrentStateProjection projection, List<AccessDomain> domains, IdentityService identities,
            Metrics metrics, AccessApiProperties properties) {
        this.turns = new EvaluationTurns(properties.maxWaiting(), properties.maxWait());
        this.loader = loader;
        this.projection = projection;
        this.domains = List.copyOf(domains);
        this.identities = identities;
        // How it ended, never what was asked: the outcome alone, or the kind of the refusal.
        this.evaluations = timer(metrics, "identivyr_access_evaluation_seconds", "Questions about access, by how they ended.",
                Arrays.stream(Outcome.values()).map(Enum::name));
        this.inverseEvaluations = timer(metrics, "identivyr_access_inverse_evaluation_seconds",
                "Questions about who has an access, by how they ended.", Stream.of(ENUMERABLE, NOT_ENUMERABLE, WORK_LIMIT));
        this.reachEvaluations = timer(metrics, "identivyr_access_reach_evaluation_seconds",
                "Questions about what an account reaches, by how they ended.", Stream.of(COMPLETE, NOT_COMPLETE, WORK_LIMIT));
        this.stepsEvaluations = timer(metrics, "identivyr_access_steps_evaluation_seconds",
                "Questions about whom an identity could become, by how they ended.", Stream.of(COMPLETE, NOT_COMPLETE, WORK_LIMIT));
    }

    private Metrics.Timer timer(Metrics metrics, String name, String help, Stream<String> answers) {
        // Two domains can ask about the same kind of source: they are counted together.
        return metrics.timer(name, help, new double[] {0.05, 0.25, 1, 2.5, 5, 15, 60},
                new Label("domain", domains.stream().map(AccessDomain::connectorType).toList()),
                new Label("result", Stream.concat(answers, Arrays.stream(Kind.values()).map(Enum::name)).toList()));
    }

    List<AccessDomain> domains() {
        return domains;
    }

    /** Every source the projection knows, as it gives them. */
    List<SourceState> sources() {
        return projection.read(session -> List.copyOf(session.sources()));
    }

    /** @throws AccessRefusal if there is no answer; never an UNKNOWN instead */
    public ForwardAnswer evaluate(AccessQuestion question, Asker asker) {
        return evaluate(question, asker, InverseEvaluator.MAX_WORK);
    }

    /** @param maxWork steps of the whole question: beyond them it is refused, and nothing is said about the subject */
    public ForwardAnswer evaluate(AccessQuestion question, Asker asker, long maxWork) {
        return timed(evaluations, question, asker, answer -> answer.outcome().name(), () -> {
            AtomicReference<CorrelationResult> people = new AtomicReference<>();
            // One snapshot for both: an association and a membership of two moments would not belong together.
            return answer(question, () -> question.aboutPerson()
                    ? identities.withCapacity(() -> loader.loadOnly(List.of(question.source()), s -> question.reads(), session -> people.set(identities.evaluate(session))))
                    : loader.loadOnly(List.of(question.source()), s -> question.reads()), loaded -> question.evaluator().answer(loaded, people.get(), maxWork));
        });
    }

    /** @throws AccessRefusal if there is no list; never an empty or a shortened one instead */
    public InverseQuestion.Answer evaluate(InverseQuestion question, Asker asker) {
        return evaluate(question, asker, InverseEvaluator.MAX_WORK);
    }

    /** @param maxWork steps of the whole question: whoever is not evaluated within it is named as such, and denied nothing */
    public InverseQuestion.Answer evaluate(InverseQuestion question, Asker asker, long maxWork) {
        return timed(inverseEvaluations, question, asker, AccessEvaluationService::closed,
                () -> answer(question, () -> loader.loadOnly(List.of(question.source()), s -> question.reads()), loaded -> question.evaluator().answer(loaded, maxWork)));
    }

    /** @throws AccessRefusal if there is no list; never an empty or a shortened one instead */
    public ListAnswer evaluate(ReachQuestion question, Asker asker) {
        return evaluate(question, asker, InverseEvaluator.MAX_WORK);
    }

    /** @param maxWork steps of the whole question: what they do not suffice for is named in the answer */
    public ListAnswer evaluate(ReachQuestion question, Asker asker, long maxWork) {
        return timed(reachEvaluations, question, asker, AccessEvaluationService::ended,
                () -> answer(question, () -> loader.loadOnly(List.of(question.source()), s -> question.reads()), loaded -> question.evaluator().answer(loaded, maxWork)));
    }

    /** @throws AccessRefusal if there is no list; never an empty or a shortened one instead */
    public ListAnswer evaluate(StepsQuestion question, Asker asker) {
        return evaluate(question, asker, InverseEvaluator.MAX_WORK);
    }

    /** @param maxWork steps of work of the whole question: if they do not suffice, the answer says that chains can be missing */
    public ListAnswer evaluate(StepsQuestion question, Asker asker, long maxWork) {
        return timed(stepsEvaluations, question, asker, AccessEvaluationService::ended,
                () -> answer(question, () -> loader.loadOnly(List.of(question.source()), s -> question.reads()), loaded -> question.evaluator().answer(loaded, maxWork)));
    }

    private static String ended(ListAnswer answer) {
        return answer.workLimit() ? WORK_LIMIT : answer.complete() ? COMPLETE : NOT_COMPLETE;
    }

    private static String closed(InverseQuestion.Answer answer) {
        var subjects = answer.subjects();
        return !subjects.notEvaluated().isEmpty() ? WORK_LIMIT : subjects.notEnumerable().isEmpty() ? ENUMERABLE : NOT_ENUMERABLE;
    }

    private <T> T timed(Metrics.Timer timer, AskedQuestion question, Asker asker, Function<T, String> ending, Supplier<T> work) {
        long start = System.nanoTime();
        String result = Metrics.OTHER;
        try {
            T answer = inPlace(turns.enter(asker), work);
            result = ending.apply(answer);
            return answer;
        } catch (AccessRefusal e) {
            result = e.kind().name();
            throw e;
        } finally {
            timer.record(Duration.ofNanos(System.nanoTime() - start), question.connectorType(), result);
        }
    }

    /** Runs {@code work} in the only place, or refuses at once if it is taken: this never waits. */
    public <T> T withPlace(Supplier<T> work) {
        return inPlace(turns.tryEnter(), work);
    }

    /** Runs {@code work} in the only place, now or when the turn of who asks comes, like a question. */
    <T> T inTurn(Asker asker, Supplier<T> work) {
        return inPlace(turns.enter(asker), work);
    }

    /** Refuses every question that waits: the core is stopping. */
    void stopWaiting() {
        turns.close();
    }

    /** How many questions wait for their turn. */
    public int waiting() {
        return turns.waiting();
    }

    private <T> T inPlace(boolean entered, Supplier<T> work) {
        if (!entered) {
            throw new AccessRefusal(Kind.BUSY, "evaluation-running", "one evaluation runs at a time: ask again");
        }
        try {
            return work.get();
        } finally {
            turns.leave();
        }
    }

    private static <A> A answer(AskedQuestion question, Supplier<Load> load, Function<Loaded, A> evaluator) {
        try {
            return switch (load.get()) {
                case Refused r when r.reason() == Refusal.UNKNOWN_SOURCE ->
                    throw AccessRefusal.question("unknown-source", "no source with this key is configured or was read");
                case Refused r -> throw new AccessRefusal(Kind.BOUND, r.reason().name().toLowerCase(Locale.ROOT).replace('_', '-'),
                        "the source exceeds a bound of one evaluation", true);
                case Loaded loaded -> {
                    String type = loaded.sources().get(question.source()).state().connectorType();
                    // Without a type the source is no longer configured: the evaluator says what its old data are worth.
                    if (type != null && !type.equals(question.connectorType())) {
                        throw new AccessRefusal(Kind.QUESTION, "source-of-another-domain",
                                "the source is read by a connector of another kind", true);
                    }
                    yield evaluator.apply(loaded);
                }
            };
        } catch (EvaluationRefusedException e) {
            throw new AccessRefusal(Kind.BOUND, e.bound(), switch (e.bound()) {
                case "reach-max-lines", "reach-max-values" -> question.domain().longerThanOneAnswer();
                case "steps-max-lines" -> "the list is longer than one answer may be, and there is no narrower question";
                default -> "the evaluation would exceed its bound";
            }, true);
        } catch (Work.ExhaustedException e) {
            throw new AccessRefusal(Kind.BOUND, "work-limit", "the evaluation would take more work than one question may", true);
        } catch (io.identivyr.identity.EvaluationRefusedException e) {
            if (e.boundExceeded()) {
                throw new AccessRefusal(Kind.BOUND, "identity-" + e.code().replace("bound:", ""), "the identities exceed a bound of one evaluation", true);
            }
            throw new AccessRefusal(Kind.NOT_LOADABLE, "identities-not-available", "the identity configuration does not match the sources", true);
        } catch (CapacityExhaustedException e) {
            throw new AccessRefusal(Kind.BUSY, "evaluation-running", "the identities are being evaluated: ask again");
        } catch (ProjectionUnavailableException | PagingContractException e) {
            throw new AccessRefusal(Kind.NOT_LOADABLE, "source-not-loadable", "the source could not be read: nothing is concluded");
        }
        // Anything else is a defect, an IllegalArgumentException too: what a caller can get wrong was refused when it was read.
    }
}
