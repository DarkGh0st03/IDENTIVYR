package io.identivyr.app.core.remediation;

import io.identivyr.app.core.audit.CorrelationIdFilter;
import io.identivyr.app.core.remediation.Remediation.Answered;
import io.identivyr.evidence.LedgerUnavailableException;
import io.identivyr.remediation.AccessQuestion;
import io.identivyr.remediation.RolePermissions.Answer;
import jakarta.servlet.http.HttpServletRequest;
import java.io.IOException;
import java.security.Principal;
import java.time.DateTimeException;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import java.util.UUID;
import java.util.regex.Pattern;
import java.util.stream.Collectors;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.context.annotation.Conditional;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RestController;
import tools.jackson.core.JacksonException;
import tools.jackson.core.StreamReadFeature;
import tools.jackson.databind.DeserializationFeature;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

/**
 * The verifier's two requests (ADR-054), on the service listener only and for its identity only. It takes questions and
 * gives the cluster's answers; it sees no finding, no approval and nothing of the inventory.
 */
@RestController
@Conditional(RemediationSwitch.On.class)
public class AccessReviewController {

    public static final String PATH = "/service/v1/access-reviews";
    static final int MAX_BODY = 16 * 1024;

    private static final Logger LOG = LoggerFactory.getLogger(AccessReviewController.class);
    private static final Pattern UUID_TEXT = Pattern.compile("[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}");
    private static final JsonMapper JSON = JsonMapper.builder().enable(StreamReadFeature.STRICT_DUPLICATE_DETECTION)
            .enable(DeserializationFeature.FAIL_ON_TRAILING_TOKENS).build();

    private final RemediationService service;
    private final RemediationWorker worker;

    AccessReviewController(RemediationService service, RemediationWorker worker) {
        this.service = service;
        this.worker = worker;
    }

    /** One ServiceAccount, one namespace, and what the role gave there. */
    record Review(UUID operationId, String source, String clusterUid, String namespace, String serviceAccountNamespace,
            String serviceAccountName, List<AccessQuestion> questions) {
    }

    record Reviews(List<Review> reviews) {
    }

    @GetMapping(PATH)
    Reviews pending() {
        return new Reviews(service.toReview().stream().map(r -> new Review(r.id(), r.document().source(), r.document().clusterUid(),
                r.document().namespace(), r.document().serviceAccountNamespace(), r.document().serviceAccountName(),
                r.permissions().questions())).toList());
    }

    /** Body: {@code {"askedAt": time, "finishedAt": time, "answers": [{"answer": name, "times": number}]}}, one for each question. */
    @PutMapping(PATH + "/{operation}")
    ResponseEntity<Void> answers(@PathVariable String operation, Principal verifier, HttpServletRequest request) throws IOException {
        if (!UUID_TEXT.matcher(operation).matches()) {
            return ResponseEntity.badRequest().build();
        }
        List<Answered> answers = new ArrayList<>();
        Instant askedAt;
        Instant finishedAt;
        try {
            byte[] bytes = request.getInputStream().readNBytes(MAX_BODY + 1);
            if (bytes.length > MAX_BODY) {
                return ResponseEntity.badRequest().build();
            }
            JsonNode body = fields(JSON.readTree(bytes), Set.of("askedAt", "finishedAt", "answers"));
            askedAt = Instant.parse(body.get("askedAt").asString());
            finishedAt = Instant.parse(body.get("finishedAt").asString());
            if (!body.get("answers").isArray()) {
                return ResponseEntity.badRequest().build();
            }
            for (JsonNode a : body.get("answers").values()) {
                fields(a, Set.of("answer", "times"));
                if (!a.get("times").isInt()) {
                    return ResponseEntity.badRequest().build();
                }
                answers.add(new Answered(Answer.valueOf(a.get("answer").asString()), a.get("times").asInt()));
            }
        } catch (JacksonException | DateTimeException | IllegalArgumentException e) {
            return ResponseEntity.badRequest().build();
        }
        if (!service.reviewed(UUID.fromString(operation), answers, askedAt, finishedAt, verifier.getName())) {
            return ResponseEntity.status(409).build();
        }
        worker.wake();
        return ResponseEntity.noContent().build();
    }

    /** Nothing was read or stored: the verifier asks again. */
    @ExceptionHandler({RemediationStoreUnavailableException.class, LedgerUnavailableException.class})
    ResponseEntity<Void> unavailable(RuntimeException e, HttpServletRequest request) {
        String id = CorrelationIdFilter.of(request);
        LOG.warn("A request of the verifier failed: {}, correlation id {}", e.getMessage(), id);
        return ResponseEntity.status(503).header(CorrelationIdFilter.HEADER, id).build();
    }

    private static JsonNode fields(JsonNode node, Set<String> names) {
        if (!node.isObject() || !node.propertyNames().stream().collect(Collectors.toSet()).equals(names)) {
            throw new IllegalArgumentException("not the expected fields");
        }
        return node;
    }
}
