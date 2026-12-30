package io.identivyr.app.core.audit;

import io.identivyr.evidence.Actor;
import io.identivyr.evidence.LedgerAppender;
import io.identivyr.evidence.LedgerEvent;
import io.identivyr.evidence.LedgerEventDraft;
import io.identivyr.evidence.LedgerUnavailableException;
import io.identivyr.evidence.Outcome;
import io.identivyr.evidence.Payload;
import io.identivyr.evidence.Provenance;
import io.identivyr.evidence.Target;
import jakarta.servlet.http.HttpServletRequest;
import java.time.Clock;
import java.util.Set;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.security.core.Authentication;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.stereotype.Component;

/**
 * Records audit events of the administrative API in the evidence ledger (SR-029, SR-031).
 *
 * <p>The actor is the token's {@code sub} only: a stable identifier without name, e-mail address or
 * token content (SR-027, SR-028). The admin API accepts tokens from one configured issuer, so the
 * subject is unambiguous. Every event carries the request's correlation id and the provenance
 * {@code identivyr-core / admin-api}.
 *
 * <p>Successful operations are recorded with {@link #recordSuccess}, which fails closed: if the
 * event cannot be appended, {@link LedgerUnavailableException} propagates and the operation's
 * result is not returned. Authorization denials of authenticated callers are recorded best effort
 * ({@link #recordDenied}): the request is refused either way, and an unavailable ledger must not
 * turn a 403 into another answer. Unauthenticated requests (401) are not recorded: they have no
 * trustworthy actor, and recording them would let anyone write to the ledger.
 */
@Component
public class AdminAuditRecorder {

    public static final Provenance PROVENANCE = new Provenance("identivyr-core", "admin-api");
    static final String ACCESS_DENIED = "admin.access.denied";
    /** Reasons recorded for refused administrative mutations (M1.4a); other denials keep the M1.2 payload. */
    static final Set<String> MUTATION_REASONS = Set.of("step-up-required", "session-not-active", "session-unverifiable",
            "roles-not-separated");

    /** The method, and, for a refused mutation, the reason (the M1.2 payload is otherwise unchanged). */
    private static Payload denialPayload(String method, String reason) {
        Payload.Builder payload = Payload.builder().put("method", METHODS.contains(method) ? method : "OTHER");
        if (MUTATION_REASONS.contains(reason)) {
            payload.put("reason", reason);
        }
        return payload.build();
    }
    static final Set<String> METHODS = Set.of("GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS");

    private static final Logger LOG = LoggerFactory.getLogger(AdminAuditRecorder.class);

    private final LedgerAppender ledger;
    private final Clock clock;
    private final AdminApiEndpoints endpoints;

    public AdminAuditRecorder(LedgerAppender ledger, Clock clock, AdminApiEndpoints endpoints) {
        this.ledger = ledger;
        this.clock = clock;
        this.endpoints = endpoints;
    }

    /** Records a completed operation; fails closed. */
    public LedgerEvent recordSuccess(Jwt actor, String eventType, Target target, Payload payload,
            HttpServletRequest request) {
        return append(actor, eventType, target, Outcome.SUCCESS, payload, request);
    }

    /**
     * Records an answer that is not a success and still tells something of the object that was asked for: that it is not
     * there, or that there is too much of it. Fails closed, like a success (ADR-065).
     */
    public void recordTellingFailure(Jwt actor, String eventType, Target target, Payload payload, HttpServletRequest request) {
        append(actor, eventType, target, Outcome.FAILURE, payload, request);
    }

    private LedgerEvent append(Jwt actor, String eventType, Target target, Outcome outcome, Payload payload, HttpServletRequest request) {
        return ledger.append(LedgerEventDraft.audit(eventType)
                .occurredAt(clock.instant())
                .actor(Actor.human(actor.getSubject()))
                .correlationId(CorrelationIdFilter.of(request))
                .provenance(PROVENANCE)
                .target(target)
                .outcome(outcome)
                .payload(payload)
                .build());
    }

    /**
     * Records that an authorized operation did not complete (for example, the run was already closed);
     * best effort, like a denial: the answer is the same either way.
     */
    public void recordFailure(Jwt actor, String eventType, Target target, Payload payload, HttpServletRequest request) {
        try {
            append(actor, eventType, target, Outcome.FAILURE, payload, request);
        } catch (LedgerUnavailableException | IllegalArgumentException e) {
            LOG.warn("Admin API operation failure could not be recorded in the evidence ledger: {}", e.getMessage());
        }
    }

    /** The audit draft of a completed operation, for callers that append it in their own transaction. */
    public LedgerEventDraft successDraft(Jwt actor, String eventType, Target target, Payload payload,
            HttpServletRequest request, java.time.Instant occurredAt) {
        return LedgerEventDraft.audit(eventType)
                .occurredAt(occurredAt)
                .actor(Actor.human(actor.getSubject()))
                .correlationId(CorrelationIdFilter.of(request))
                .provenance(PROVENANCE)
                .target(target)
                .outcome(Outcome.SUCCESS)
                .payload(payload)
                .build();
    }

    /** Records that an authenticated caller was refused; best effort. */
    public void recordDenied(Authentication authentication, HttpServletRequest request) {
        recordDenied(authentication, request, "not-permitted");
    }

    /**
     * Records that an authenticated caller was refused, with a fixed reason ({@code not-permitted} or
     * {@code step-up-required}); best effort.
     */
    public void recordDenied(Authentication authentication, HttpServletRequest request, String reason) {
        if (authentication == null || !(authentication.getPrincipal() instanceof Jwt token)) {
            return;
        }
        String path = request.getRequestURI().substring(request.getContextPath().length());
        String method = request.getMethod();
        try {
            ledger.append(LedgerEventDraft.audit(ACCESS_DENIED)
                    .occurredAt(clock.instant())
                    .actor(Actor.human(token.getSubject()))
                    .correlationId(CorrelationIdFilter.of(request))
                    .provenance(PROVENANCE)
                    // Only known endpoint paths are recorded; anything else a caller sends is not stored.
                    .target(new Target("admin_api_endpoint", endpoints.endpointOf(path)))
                    .outcome(Outcome.DENIED)
                    .payload(denialPayload(method, reason))
                    .build());
        } catch (LedgerUnavailableException | IllegalArgumentException e) {
            LOG.warn("Admin API authorization denial could not be recorded in the evidence ledger: {}", e.getMessage());
        }
    }
}
