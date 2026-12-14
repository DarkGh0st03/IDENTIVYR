package io.identivyr.app.core.api;

import io.identivyr.app.core.audit.AdminAuditRecorder;
import io.identivyr.app.core.security.AdminAuthorizationDecision;
import io.identivyr.app.core.observation.JdbcObservationStore;
import io.identivyr.app.core.observation.JdbcObservationStore.AbandonedRun;
import io.identivyr.app.core.observation.JdbcObservationStore.AbandonmentRefused;
import io.identivyr.app.core.persistence.JdbcLedger;
import io.identivyr.evidence.LedgerEvent;
import io.identivyr.evidence.Payload;
import io.identivyr.evidence.Target;
import io.identivyr.observation.RunId;
import jakarta.servlet.http.HttpServletRequest;
import java.time.Clock;
import java.time.Instant;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicReference;
import java.util.regex.Pattern;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RestController;

/**
 * Explicit abandonment of an open observation run (M1.4a, ADR-040 §7, ADR-041): the only administrative
 * mutation of the admin API.
 *
 * <p>Authorization is decided before this controller runs ({@code AdminApiSecurityConfiguration}): the
 * {@code platform-admin} role and a recent step-up authentication ({@code StepUpAuthorizationManager}).
 * It is not reachable from the connector delivery interface, which has its own listener and identities.
 *
 * <p>The run is closed {@code ABANDONED} ({@code EXPLICIT}) and the audit event recording it is appended
 * to the evidence ledger in the <b>same database transaction</b>: the run references the event, and
 * the guard trigger (V6) refuses an explicit abandonment whose event does not record it, so neither can
 * exist without the other. If the event cannot be appended, the run
 * stays open and the answer is {@code 503}. Nothing the run staged is published, and the source binding
 * is unchanged. A run that does not exist ({@code 404}) or is already closed ({@code 409}) is not
 * changed; the refusal is recorded best effort.
 */
@RestController
public class ObservationRunAdministrationController {

    public static final String ABANDONMENT_PATH = "/api/v1/admin/observation-runs/{run}/abandonment";
    /** The same path for request matching. */
    public static final String ABANDONMENT_MATCHER = "/api/v1/admin/observation-runs/*/abandonment";
    static final String EVENT_TYPE = "admin.observation_run.abandon";
    private static final Pattern RUN_ID = Pattern.compile("[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}");

    private final JdbcObservationStore store;
    private final JdbcLedger ledger;
    private final AdminAuditRecorder audit;
    private final Clock clock;

    public ObservationRunAdministrationController(JdbcObservationStore store, JdbcLedger ledger, AdminAuditRecorder audit,
            Clock clock) {
        this.store = store;
        this.ledger = ledger;
        this.audit = audit;
        this.clock = clock;
    }

    /** What the abandonment changed, and the evidence record of it. */
    public record AbandonmentView(String run, String source, String status, String closeReason, String closedAt,
            long ledgerSequence, String ledgerEventId) {
    }

    @PostMapping(ABANDONMENT_PATH)
    public ResponseEntity<AbandonmentView> abandon(@PathVariable String run, @AuthenticationPrincipal Jwt token,
            HttpServletRequest request) {
        if (run == null || !RUN_ID.matcher(run).matches()) {
            throw new InvalidRequestException("invalid run id");
        }
        RunId id = new RunId(UUID.fromString(run));
        Target target = new Target("observation_run", id.toString());
        Instant now = clock.instant();
        AtomicReference<LedgerEvent> recorded = new AtomicReference<>();
        AbandonedRun abandoned;
        try {
            // No decision on the request means no decision to rely on: the store refuses at once (fail closed).
            Instant deadline = AdminAuthorizationDecision.of(request).map(AdminAuthorizationDecision::validUntil)
                    .orElse(Instant.EPOCH);
            abandoned = store.abandon(id, token.getSubject(), now, deadline, clock, (connection, open, closedAt) -> {
                LedgerEvent event = ledger.appendWithin(connection,
                        audit.successDraft(token, EVENT_TYPE, target, payload(open, closedAt, token), request, closedAt));
                recorded.set(event);
                return event.eventId();
            });
        } catch (AbandonmentRefused refused) {
            Payload.Builder payload = Payload.builder().put("result", refused.code());
            refused.currentStatus().ifPresent(status -> payload.put("status", status));
            audit.recordFailure(token, EVENT_TYPE, target, payload.build(), request);
            return ResponseEntity.status(refused.status()).build();
        }
        LedgerEvent event = recorded.get();
        return ResponseEntity.ok(new AbandonmentView(id.toString(), abandoned.source(), "ABANDONED", "EXPLICIT",
                now.toString(), event.sequence(), event.eventId().toString()));
    }

    /** The evidence record: who, which run, why, the outcome, and when. No content of the run. */
    private static Payload payload(AbandonedRun run, Instant closedAt, Jwt token) {
        Payload.Builder payload = Payload.builder()
                .put("source", run.source())
                .put("connectorInstance", run.connectorInstance())
                .put("connectorType", run.connectorType())
                .put("deliveredBy", run.deliveredBy())
                .put("previousStatus", "OPEN")
                .put("status", "ABANDONED")
                .put("closeReason", "EXPLICIT")
                .put("startedAt", run.startedAt().toString())
                .put("lastActivityAt", run.lastActivityAt().toString())
                .put("closedAt", closedAt.toString());
        Instant authTime = token.getClaimAsInstant("auth_time");
        if (authTime != null) {
            payload.put("authenticatedAt", authTime.toString());
        }
        return payload.build();
    }
}
