package io.identivyr.app.core.api;

import io.identivyr.app.core.audit.AdminAuditRecorder;
import io.identivyr.app.core.remediation.Remediation;
import io.identivyr.app.core.remediation.RemediableFindings;
import io.identivyr.app.core.remediation.RemediationProperties;
import io.identivyr.app.core.remediation.RemediationRefused;
import io.identivyr.app.core.remediation.RemediationService;
import io.identivyr.app.core.remediation.RemediationSwitch;
import io.identivyr.app.core.remediation.RemediationWorker;
import io.identivyr.app.core.security.AdminAuthorizationDecision;
import io.identivyr.evidence.Payload;
import io.identivyr.evidence.Target;
import jakarta.servlet.http.HttpServletRequest;
import java.io.IOException;
import java.net.URI;
import java.time.Instant;
import java.util.List;
import java.util.UUID;
import java.util.regex.Pattern;
import org.springframework.context.annotation.Conditional;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RestController;
import tools.jackson.core.JacksonException;
import tools.jackson.core.StreamReadFeature;
import tools.jackson.databind.DeserializationFeature;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

/**
 * Remediations for the console (M4-C, ADR-054): propose one from an open finding, and read how it went. There is no
 * approval here and no way to carry one out: the answer names the page of the Approval Authority, where a person signs in
 * again, reads the document as the authority holds it, and decides.
 *
 * <p>Authorization is decided before this controller runs ({@code AdminApiSecurityConfiguration}): {@code platform-admin},
 * and for a proposal a recent step-up. The proposal and its audit event are one transaction.
 */
@RestController
@Conditional(RemediationSwitch.On.class)
public class RemediationController {

    public static final String PATH = "/api/v1/admin/remediations";
    public static final String ONE_PATH = PATH + "/{operation}";
    public static final String ONE_MATCHER = PATH + "/*";
    static final String EVENT_TYPE = "admin.remediation.propose";
    static final int LISTED = 100;

    private static final int MAX_BODY = 1024;
    private static final Pattern FINDING = Pattern.compile("G0[1-5]:[0-9a-f]{64}");
    private static final Pattern OPERATION = Pattern.compile("[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}");
    private static final JsonMapper JSON = JsonMapper.builder().enable(StreamReadFeature.STRICT_DUPLICATE_DETECTION)
            .enable(DeserializationFeature.FAIL_ON_TRAILING_TOKENS).build();

    private final RemediationService service;
    private final RemediationWorker worker;
    private final RemediableFindings findings;
    private final AdminAuditRecorder audit;
    private final URI authorityPage;

    RemediationController(RemediationService service, RemediationWorker worker, RemediableFindings findings, AdminAuditRecorder audit,
            RemediationProperties properties) {
        this.service = service;
        this.worker = worker;
        this.findings = findings;
        this.audit = audit;
        this.authorityPage = properties.authorityPage();
    }

    /** {@code error}: a code of {@link RemediationRefused.Reason}. */
    public record Refusal(String error) {
    }

    public record RemediationsView(List<SummaryView> remediations, String authority) {
    }

    /** {@code outcome}: what the executor reported, in the authority's words; it is not the result. {@code conclusion} is. */
    public record SummaryView(String operation, String finding, String condition, String source, String namespace, String binding,
            String state, String conclusion, String authorityState, String outcome, String proposedAt, String closedAt) {
    }

    public record EventView(int number, String state, String conclusion, String authorityState, Integer attempt, String outcome,
            String reportedAt, String detail, JsonNode verification, String occurredAt, String ledgerEventId) {
    }

    /** @param allowed whether the cluster still allows it: {@code ALLOWED}, {@code DENIED}, {@code UNKNOWN}, or null if not asked */
    public record QuestionView(String apiGroup, String resource, String subresource, String verb, String name, String allowed) {
    }

    /** {@code document} is the exact text whose SHA-256 is {@code digest}: what the authority shows must have the same one. */
    public record DetailView(SummaryView summary, String document, String digest, String impact, String requester, String observationRun,
            List<QuestionView> questions, List<String> questionGaps, List<EventView> events, String authority) {
    }

    /** Body: {@code {"finding": key}} and nothing else. */
    @PostMapping(PATH)
    ResponseEntity<?> propose(@AuthenticationPrincipal Jwt token, HttpServletRequest request) throws IOException {
        String finding = finding(request);
        Instant deadline = AdminAuthorizationDecision.of(request).map(AdminAuthorizationDecision::validUntil).orElse(Instant.EPOCH);
        Remediation created;
        try {
            created = service.propose(findings, finding, token.getSubject(), deadline,
                    (target, payload, at) -> audit.successDraft(token, EVENT_TYPE, target, payload, request, at));
        } catch (RemediationRefused refused) {
            audit.recordFailure(token, EVENT_TYPE, new Target("finding", finding),
                    Payload.builder().put("result", refused.reason().code()).build(), request);
            return ResponseEntity.status(refused.reason().status()).body(new Refusal(refused.reason().code()));
        }
        worker.wake();
        return ResponseEntity.created(URI.create(PATH + "/" + created.id())).body(detail(created));
    }

    /** The latest {@value #LISTED}, newest first. */
    @GetMapping(PATH)
    RemediationsView list() {
        return new RemediationsView(service.latest(LISTED).stream().map(RemediationController::summary).toList(), authorityPage.toString());
    }

    @GetMapping(ONE_PATH)
    ResponseEntity<DetailView> one(@PathVariable String operation) {
        if (!OPERATION.matcher(operation).matches()) {
            throw new InvalidRequestException("invalid operation id");
        }
        return ResponseEntity.of(service.find(UUID.fromString(operation)).map(this::detail));
    }

    private static String finding(HttpServletRequest request) throws IOException {
        byte[] bytes = request.getInputStream().readNBytes(MAX_BODY + 1);
        try {
            JsonNode body = bytes.length > MAX_BODY ? null : JSON.readTree(bytes);
            if (body != null && body.isObject() && body.size() == 1 && body.path("finding").isString()
                    && FINDING.matcher(body.path("finding").asString()).matches()) {
                return body.path("finding").asString();
            }
        } catch (JacksonException e) {
            // Refused below, like every other body that is not one finding.
        }
        throw new InvalidRequestException("not one finding key");
    }

    private static SummaryView summary(Remediation r) {
        Remediation.Reported reported = r.last().reported();
        return new SummaryView(r.id().toString(), r.document().finding(), r.findingCondition(), r.document().source(), r.document().namespace(),
                r.document().name(), r.state().name(), text(r.last().conclusion()), reported.authorityState(), reported.outcome(),
                r.proposedAt().toString(), text(r.closedAt()));
    }

    private DetailView detail(Remediation r) {
        List<QuestionView> questions = new java.util.ArrayList<>();
        for (int i = 0; i < r.permissions().questions().size(); i++) {
            var q = r.permissions().questions().get(i);
            questions.add(new QuestionView(q.apiGroup(), q.resource(), q.subresource(), q.verb(), q.name(),
                    r.review() == null ? null : r.review().answers().get(i).answer().name()));
        }
        return new DetailView(summary(r), new String(r.document().canonicalBytes(), java.nio.charset.StandardCharsets.UTF_8), r.digest(),
                r.impact(), r.document().requester(), r.observationRun().toString(), questions,
                r.permissions().gaps().stream().map(Enum::name).sorted().toList(),
                r.events().stream().map(e -> new EventView(e.number(), e.state().name(), text(e.conclusion()), e.reported().authorityState(),
                        e.reported().attempt(), e.reported().outcome(), text(e.reported().reportedAt()), e.detail(),
                        e.evidence() == null ? null : JSON.readTree(e.evidence()), e.occurredAt().toString(), e.ledgerEventId().toString())).toList(),
                authorityPage.toString());
    }

    private static String text(Object value) {
        return value == null ? null : value.toString();
    }
}
