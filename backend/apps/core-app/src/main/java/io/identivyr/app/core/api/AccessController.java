package io.identivyr.app.core.api;

import io.identivyr.app.core.access.AccessDocuments;
import io.identivyr.app.core.access.AccessEvaluationService;
import io.identivyr.app.core.access.AccessRefusal;
import io.identivyr.app.core.access.AccessRefusal.Kind;
import io.identivyr.app.core.access.AskedQuestion;
import io.identivyr.app.core.access.Asker;
import io.identivyr.app.core.access.ForwardAnswer;
import io.identivyr.app.core.access.InverseQuestion;
import io.identivyr.app.core.access.ListAnswer;
import io.identivyr.app.core.access.QuestionReader;
import io.identivyr.app.core.audit.AdminAuditRecorder;
import io.identivyr.evidence.LedgerUnavailableException;
import io.identivyr.evidence.Payload;
import io.identivyr.evidence.Target;
import jakarta.servlet.http.HttpServletRequest;
import java.io.IOException;
import java.time.Instant;
import java.util.Map;
import java.util.function.Function;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.InvalidMediaTypeException;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RestController;

/**
 * The access evaluators for platform administrators (M2-11, ADR-056). The API returns what an evaluator says, with its
 * reasons and limits, and adds no meaning. Nothing is written except the audit event.
 *
 * <p>A question is a {@code POST} because it names people and objects: in a body it reaches no URL, history or access log.
 * It changes nothing and needs no step-up. The audit event ({@code admin.access.evaluated}, {@code admin.access.inverse.evaluated},
 * {@code admin.access.reach.evaluated} or {@code admin.access.steps.evaluated}) is recorded before the answer (fail closed) and names the domain, the source, whether there was an answer, and the digest of the question. It never
 * holds the question or the outcome.
 *
 * <p>No answer is not an UNKNOWN. A refusal has its own document with a code ({@code access-refusal/1}): {@code 400} not
 * JSON, {@code 413} too large, {@code 415} another media type, {@code 422} not a possible or supported question or a bound
 * exceeded, {@code 429} with {@code Retry-After} if its turn does not come, {@code 503} the source cannot be read.
 */
@RestController
public class AccessController {

    public static final String CAPABILITIES_PATH = "/api/v1/admin/access/capabilities";
    public static final String EVALUATIONS_PATH = "/api/v1/admin/access/evaluations";
    public static final String INVERSE_EVALUATIONS_PATH = "/api/v1/admin/access/inverse-evaluations";
    public static final String REACH_EVALUATIONS_PATH = "/api/v1/admin/access/reach-evaluations";
    public static final String STEP_CHAINS_PATH = "/api/v1/admin/access/step-chains";

    static final String CAPABILITIES_EVENT = "admin.access.capabilities.read";
    static final String EVALUATION_EVENT = "admin.access.evaluated";
    static final String INVERSE_EVENT = "admin.access.inverse.evaluated";
    static final String REACH_EVENT = "admin.access.reach.evaluated";
    static final String STEPS_EVENT = "admin.access.steps.evaluated";
    static final int RETRY_AFTER_SECONDS = 5;
    private static final Target EVALUATIONS = new Target("access", "evaluations");
    private static final Logger LOG = LoggerFactory.getLogger(AccessController.class);

    private final AccessEvaluationService access;
    private final QuestionReader questions;
    private final AdminAuditRecorder audit;

    public AccessController(AccessEvaluationService access, QuestionReader questions, AdminAuditRecorder audit) {
        this.access = access;
        this.questions = questions;
        this.audit = audit;
    }

    /** What can be asked: domains, their sources, actions, limits and the paths that are not modelled. */
    @GetMapping(CAPABILITIES_PATH)
    public ResponseEntity<Map<String, Object>> capabilities(@AuthenticationPrincipal Jwt token, HttpServletRequest request) {
        Map<String, Object> body = AccessDocuments.capabilities(access);
        audit.recordSuccess(token, CAPABILITIES_EVENT, new Target("access", "capabilities"), Payload.empty(), request);
        return ResponseEntity.ok().contentType(MediaType.APPLICATION_JSON).body(body);
    }

    /** One forward question: "can this subject do this?" */
    @PostMapping(EVALUATIONS_PATH)
    public ResponseEntity<Map<String, Object>> evaluate(@AuthenticationPrincipal Jwt token, HttpServletRequest request)
            throws IOException {
        return answer(token, request, EVALUATION_EVENT, questions::read, question -> {
            ForwardAnswer answer = access.evaluate(question, asker(token, request));
            return new Document(answer.document(question), answer.evaluatedAt());
        });
    }

    /** One inverse question: "who can do this?" */
    @PostMapping(INVERSE_EVALUATIONS_PATH)
    public ResponseEntity<Map<String, Object>> inverse(@AuthenticationPrincipal Jwt token, HttpServletRequest request) throws IOException {
        return answer(token, request, INVERSE_EVENT, questions::readInverse, question -> {
            InverseQuestion.Answer answer = access.evaluate(question, asker(token, request));
            return new Document(AccessDocuments.inverse(question, answer), answer.provenance().evaluatedAt());
        });
    }

    /** "What does this subject reach?" The format of the answer is the domain's. */
    @PostMapping(REACH_EVALUATIONS_PATH)
    public ResponseEntity<Map<String, Object>> reach(@AuthenticationPrincipal Jwt token, HttpServletRequest request) throws IOException {
        return answer(token, request, REACH_EVENT, questions::readReach, question -> {
            ListAnswer answer = access.evaluate(question, asker(token, request));
            return new Document(answer.document(question), answer.provenance().evaluatedAt());
        });
    }

    /** "Whom could this identity become, by steps of its own?" */
    @PostMapping(STEP_CHAINS_PATH)
    public ResponseEntity<Map<String, Object>> steps(@AuthenticationPrincipal Jwt token, HttpServletRequest request) throws IOException {
        return answer(token, request, STEPS_EVENT, questions::readSteps, question -> {
            ListAnswer answer = access.evaluate(question, asker(token, request));
            return new Document(answer.document(question), answer.provenance().evaluatedAt());
        });
    }

    private static Asker asker(Jwt token, HttpServletRequest request) {
        return new Asker(String.valueOf(token.getSubject()), CallerPresence.of(request));
    }

    private record Document(Map<String, Object> body, Instant evaluatedAt) {
    }

    private <Q extends AskedQuestion> ResponseEntity<Map<String, Object>> answer(Jwt token, HttpServletRequest request, String event,
            Function<byte[], Q> reader, Function<Q, Document> evaluator) throws IOException {
        Q question = null;
        try {
            question = reader.apply(body(request));
            Document answer = evaluator.apply(question);
            audit.recordSuccess(token, event, new Target("source_system", question.source()), Payload.builder()
                    .put("domain", question.domainName())
                    .put("result", "answered")
                    .put("questionDigest", question.digest())
                    .put("evaluatedAt", answer.evaluatedAt().toString())
                    .build(), request);
            return ResponseEntity.ok().contentType(MediaType.APPLICATION_JSON).body(answer.body());
        } catch (AccessRefusal e) {
            return refused(token, event, question, e, request);
        } catch (LedgerUnavailableException e) {
            throw e; // the event of the answer was not recorded: no answer (AdminApiExceptionHandler)
        } catch (RuntimeException e) {
            // Its message may quote the question, so neither it nor the trace is logged or passed on.
            LOG.error("Access evaluation failed: {} at {}", e.getClass().getName(), e.getStackTrace().length == 0 ? "?" : e.getStackTrace()[0]);
            return refused(token, event, question, AccessRefusal.failed(), request);
        }
    }

    private static byte[] body(HttpServletRequest request) throws IOException {
        if (request.getQueryString() != null) {
            throw AccessRefusal.questionInUrl();
        }
        if (!json(request.getContentType())) {
            throw AccessRefusal.notJsonMediaType();
        }
        return request.getInputStream().readNBytes(QuestionReader.MAX_BYTES + 1); // one more tells "too large" from "at the limit"
    }

    private static boolean json(String contentType) {
        try {
            return contentType != null && MediaType.APPLICATION_JSON.equalsTypeAndSubtype(MediaType.parseMediaType(contentType));
        } catch (InvalidMediaTypeException e) {
            return false;
        }
    }

    private ResponseEntity<Map<String, Object>> refused(Jwt token, String event, AskedQuestion question, AccessRefusal e, HttpServletRequest request) {
        Payload.Builder payload = Payload.builder().put("result", "refused").put("refusal", e.code());
        if (question != null) {
            payload.put("domain", question.domainName()).put("questionDigest", question.digest());
        }
        // A key the projection does not know is text the caller wrote, so it is not recorded.
        Target target = question != null && e.sourceKnown() ? new Target("source_system", question.source()) : EVALUATIONS;
        audit.recordFailure(token, event, target, payload.build(), request);
        ResponseEntity.BodyBuilder response = ResponseEntity.status(status(e.kind())).contentType(MediaType.APPLICATION_JSON);
        if (e.kind() == Kind.BUSY) {
            response.header(HttpHeaders.RETRY_AFTER, String.valueOf(RETRY_AFTER_SECONDS));
        }
        return response.body(AccessDocuments.refusal(e));
    }

    static HttpStatus status(Kind kind) {
        return switch (kind) {
            case MALFORMED -> HttpStatus.BAD_REQUEST;
            case TOO_LARGE -> HttpStatus.CONTENT_TOO_LARGE;
            case NOT_JSON_MEDIA_TYPE -> HttpStatus.UNSUPPORTED_MEDIA_TYPE;
            case QUESTION, BOUND -> HttpStatus.UNPROCESSABLE_CONTENT;
            case BUSY -> HttpStatus.TOO_MANY_REQUESTS;
            case NOT_LOADABLE -> HttpStatus.SERVICE_UNAVAILABLE;
            case FAILED -> HttpStatus.INTERNAL_SERVER_ERROR;
        };
    }
}
