package io.identivyr.app.approvalauthority.channel;

import io.identivyr.app.approvalauthority.operation.OperationService;
import io.identivyr.app.approvalauthority.operation.OperationService.Checkpoint;
import io.identivyr.app.approvalauthority.operation.OperationService.Issued;
import io.identivyr.app.approvalauthority.operation.OperationView;
import io.identivyr.app.approvalauthority.operation.OperationView.Attempt;
import io.identivyr.app.approvalauthority.operation.Refusal;
import io.identivyr.app.approvalauthority.operation.Refusal.Reason;
import io.identivyr.approval.AttemptOutcome;
import jakarta.servlet.http.HttpServletRequest;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.Principal;
import java.time.Clock;
import java.time.Instant;
import java.util.HexFormat;
import java.util.List;
import java.util.Set;
import java.util.UUID;
import java.util.regex.Pattern;
import java.util.stream.Collectors;
import org.springframework.dao.DataAccessException;
import org.springframework.http.HttpStatus;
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
 * Requests of the services (ADR-052 §4). Every one can be repeated: the core submits under its operation identifier and
 * the executor names its attempts, so a lost answer is solved by asking again. Bodies are small, strict JSON. An error is
 * {@code {"error": code}}, a code of {@link Reason} or {@code unavailable}.
 */
@RestController
class ChannelController {

    static final String OPERATIONS = "/service/v1/operations";
    static final String CHECKPOINTS = "/service/v1/checkpoints";
    static final String WORK = "/service/v1/work";
    static final int MAX_BODY = 16 * 1024;

    private static final Pattern UUID_TEXT = Pattern.compile("[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}");
    private static final Pattern HASH = Pattern.compile("[0-9a-f]{64}");
    private static final Pattern SEQUENCE = Pattern.compile("[1-9][0-9]{0,17}");
    private static final JsonMapper JSON = JsonMapper.builder().enable(StreamReadFeature.STRICT_DUPLICATE_DETECTION)
            .enable(DeserializationFeature.FAIL_ON_TRAILING_TOKENS).build();

    private final OperationService operations;
    private final Clock clock;

    ChannelController(OperationService operations, Clock clock) {
        this.operations = operations;
        this.clock = clock;
    }

    record Open(UUID grantId, AttemptOutcome outcome) {
    }

    /** {@code open} is null when a grant can be asked. */
    record WorkItem(UUID operationId, String digest, String document, Open open) {
    }

    record Work(List<WorkItem> operations) {
    }

    record Grant(String grant, String document) {
    }

    /** {@code reportedAt}: only an observation that starts after it can say whether the outcome holds. */
    record AttemptStatus(int number, UUID grantId, AttemptOutcome outcome, Instant reportedAt) {
    }

    record Status(UUID operationId, String digest, OperationView.State state, List<AttemptStatus> attempts) {
    }

    record Failure(String error) {
    }

    // --- The core

    /** Body: {@code {"document": canonical text, "impact": text, "ledger": {"sequence": number, "hash": hex}}}. */
    @PutMapping(OPERATIONS + "/{id}")
    ResponseEntity<Void> submit(@PathVariable String id, Principal core, HttpServletRequest request) throws IOException {
        JsonNode body = body(request, Set.of("document", "impact", "ledger"));
        byte[] document = text(body, "document").getBytes(StandardCharsets.UTF_8);
        JsonNode ledger = fields(body.get("ledger"), Set.of("sequence", "hash"));
        if (!ledger.get("sequence").isIntegralNumber() || !ledger.get("sequence").canConvertToLong()) {
            throw new Refusal(Reason.INVALID);
        }
        boolean created = operations.submit(core.getName(), uuid(id), document, text(body, "impact"),
                new Checkpoint(ledger.get("sequence").asLong(), hash(text(ledger, "hash"))));
        return ResponseEntity.status(created ? HttpStatus.CREATED : HttpStatus.OK).build();
    }

    @GetMapping(OPERATIONS + "/{id}")
    Status status(@PathVariable String id) {
        OperationView v = operations.find(uuid(id)).orElseThrow(() -> new Refusal(Reason.NOT_FOUND));
        return new Status(v.document().operationId(), v.digest(), v.state(clock.instant()), v.attempts().stream()
                .map(a -> new AttemptStatus(a.number(), a.grantId(), a.outcome().orElse(null),
                        a.reportedAt().orElse(null))).toList());
    }

    /** Body: {@code {"hash": hex}}. */
    @PutMapping(CHECKPOINTS + "/{sequence}")
    ResponseEntity<Void> checkpoint(@PathVariable String sequence, Principal core, HttpServletRequest request) throws IOException {
        if (!SEQUENCE.matcher(sequence).matches()) {
            throw new Refusal(Reason.INVALID);
        }
        operations.recordCheckpoint(core.getName(),
                new Checkpoint(Long.parseLong(sequence), hash(text(body(request, Set.of("hash")), "hash"))));
        return ResponseEntity.noContent().build();
    }

    // --- The executor

    @GetMapping(WORK)
    Work work(Principal executor) {
        return new Work(operations.work(executor.getName()).stream().map(v -> new WorkItem(v.document().operationId(), v.digest(),
                text(v.document().canonicalBytes()), v.openAttempt().map(ChannelController::open).orElse(null))).toList());
    }

    /** The executor chooses {@code grantId}. 201 for a new grant, 200 for the same one again. */
    @PutMapping(OPERATIONS + "/{id}/attempts/{grantId}")
    ResponseEntity<Grant> claim(@PathVariable String id, @PathVariable String grantId, Principal executor) {
        Issued issued = operations.claim(executor.getName(), uuid(id), uuid(grantId));
        return ResponseEntity.status(issued.issued() ? HttpStatus.CREATED : HttpStatus.OK)
                .body(new Grant(issued.grant(), text(issued.document())));
    }

    /** Body: {@code {"outcome": name}}. */
    @PutMapping(OPERATIONS + "/{id}/attempts/{grantId}/outcome")
    ResponseEntity<Void> outcome(@PathVariable String id, @PathVariable String grantId, Principal executor, HttpServletRequest request)
            throws IOException {
        AttemptOutcome outcome;
        try {
            outcome = AttemptOutcome.valueOf(text(body(request, Set.of("outcome")), "outcome"));
        } catch (IllegalArgumentException e) {
            throw new Refusal(Reason.INVALID);
        }
        operations.report(executor.getName(), uuid(id), uuid(grantId), outcome);
        return ResponseEntity.noContent().build();
    }

    // --- Errors and parsing

    @ExceptionHandler
    ResponseEntity<Failure> refused(Refusal refusal) {
        HttpStatus status = switch (refusal.reason()) {
            case INVALID -> HttpStatus.BAD_REQUEST;
            case NOT_FOUND -> HttpStatus.NOT_FOUND;
            default -> HttpStatus.CONFLICT;
        };
        return ResponseEntity.status(status).body(new Failure(refusal.reason().code()));
    }

    @ExceptionHandler
    ResponseEntity<Failure> unavailable(DataAccessException e) {
        return ResponseEntity.status(HttpStatus.SERVICE_UNAVAILABLE).body(new Failure("unavailable"));
    }

    private static Open open(Attempt attempt) {
        return new Open(attempt.grantId(), attempt.outcome().orElse(null));
    }

    private static JsonNode body(HttpServletRequest request, Set<String> names) throws IOException {
        byte[] bytes = request.getInputStream().readNBytes(MAX_BODY + 1);
        if (bytes.length > MAX_BODY) {
            throw new Refusal(Reason.INVALID);
        }
        try {
            return fields(JSON.readTree(bytes), names);
        } catch (JacksonException e) {
            throw new Refusal(Reason.INVALID);
        }
    }

    /** An object with exactly these fields. */
    private static JsonNode fields(JsonNode node, Set<String> names) {
        if (node == null || !node.isObject() || !node.propertyNames().stream().collect(Collectors.toSet()).equals(names)) {
            throw new Refusal(Reason.INVALID);
        }
        return node;
    }

    private static String text(JsonNode object, String name) {
        JsonNode value = object.get(name);
        if (!value.isString()) {
            throw new Refusal(Reason.INVALID);
        }
        return value.asString();
    }

    private static String text(byte[] document) {
        return new String(document, StandardCharsets.UTF_8);
    }

    private static UUID uuid(String value) {
        if (!UUID_TEXT.matcher(value).matches()) {
            throw new Refusal(Reason.INVALID);
        }
        return UUID.fromString(value);
    }

    private static byte[] hash(String value) {
        if (!HASH.matcher(value).matches()) {
            throw new Refusal(Reason.INVALID);
        }
        return HexFormat.of().parseHex(value);
    }
}
