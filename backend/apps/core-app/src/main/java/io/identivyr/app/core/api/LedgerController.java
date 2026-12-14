package io.identivyr.app.core.api;

import io.identivyr.app.core.audit.AdminAuditRecorder;
import io.identivyr.evidence.ChainVerifier;
import io.identivyr.evidence.Checkpoint;
import io.identivyr.evidence.IntegrityFinding;
import io.identivyr.evidence.IntegrityReport;
import io.identivyr.evidence.LedgerEvent;
import io.identivyr.evidence.LedgerHash;
import io.identivyr.evidence.LedgerHashing;
import io.identivyr.evidence.LedgerReader;
import io.identivyr.evidence.Payload;
import io.identivyr.evidence.RecordClass;
import io.identivyr.evidence.Target;
import jakarta.servlet.http.HttpServletRequest;
import java.time.Clock;
import java.util.List;
import java.util.UUID;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

/**
 * Read-only access to the evidence ledger for administrators (SR-029, SR-030): the audit events,
 * and a verification of the whole hash chain. Nothing here modifies, deletes or re-hashes events;
 * no such operation exists anywhere in the API.
 *
 * <p>Both endpoints require {@code platform-admin} ({@code AdminApiSecurityConfiguration}), and
 * each successful call is itself recorded as an audit event before its result is returned (fail
 * closed). Fields are returned exactly as hashed (timestamps in their canonical form, payloads as
 * canonical JSON text), so a client can recompute every hash independently.
 */
@RestController
public class LedgerController {

    public static final String EVENTS_PATH = "/api/v1/admin/audit-events";
    public static final String VERIFICATION_PATH = "/api/v1/admin/ledger/verification";
    static final int MAX_LIMIT = 100;
    static final int DEFAULT_LIMIT = 50;
    static final Target LEDGER = new Target("ledger", "identivyr");

    private final LedgerReader reader;
    private final AdminAuditRecorder audit;
    private final Clock clock;

    public LedgerController(LedgerReader reader, AdminAuditRecorder audit, Clock clock) {
        this.reader = reader;
        this.audit = audit;
        this.clock = clock;
    }

    /** Audit events after {@code after} (a sequence number), oldest first, at most {@code limit} (1–100). */
    @GetMapping(EVENTS_PATH)
    public AuditEventPage events(@RequestParam(required = false) String after,
            @RequestParam(required = false) String limit, @AuthenticationPrincipal Jwt token,
            HttpServletRequest request) {
        long afterSequence = parse(after, 0, 0, Long.MAX_VALUE, "after");
        int size = (int) parse(limit, DEFAULT_LIMIT, 1, MAX_LIMIT, "limit");
        List<LedgerEvent> events = reader.readAfter(afterSequence, size, RecordClass.AUDIT);
        long next = events.isEmpty() ? afterSequence : events.getLast().sequence();
        audit.recordSuccess(token, "admin.audit.read", LEDGER, Payload.builder()
                .put("afterSequence", afterSequence)
                .put("limit", size)
                .put("returned", events.size())
                .build(), request);
        return new AuditEventPage(events.stream().map(AuditEventView::of).toList(), next);
    }

    /**
     * Verifies the whole chain. With {@code checkpointSequence} and {@code checkpointHash} (both or
     * neither), also compares the chain with a position recorded earlier outside the database.
     */
    @GetMapping(VERIFICATION_PATH)
    public VerificationView verify(@RequestParam(required = false) String checkpointSequence,
            @RequestParam(required = false) String checkpointHash, @AuthenticationPrincipal Jwt token,
            HttpServletRequest request) {
        Checkpoint checkpoint = checkpoint(checkpointSequence, checkpointHash);
        IntegrityReport report = ChainVerifier.verify(reader, checkpoint, clock);
        audit.recordSuccess(token, "admin.ledger.verify", LEDGER, Payload.builder()
                .put("status", report.status().name())
                .put("eventCount", report.eventCount())
                .put("lastSequence", report.lastSequence())
                .put("checkpoint", report.checkpoint().name())
                .put("findings", report.totalFindings())
                .build(), request);
        return VerificationView.of(report);
    }

    private static Checkpoint checkpoint(String sequence, String hash) {
        if (sequence == null && hash == null) {
            return null;
        }
        if (sequence == null || hash == null) {
            throw new InvalidRequestException("checkpointSequence and checkpointHash go together");
        }
        try {
            return new Checkpoint(parse(sequence, 0, 1, Long.MAX_VALUE, "checkpointSequence"), LedgerHash.ofHex(hash));
        } catch (IllegalArgumentException e) {
            throw new InvalidRequestException("invalid checkpoint");
        }
    }

    private static long parse(String value, long defaultValue, long min, long max, String name) {
        if (value == null) {
            return defaultValue;
        }
        try {
            long parsed = Long.parseLong(value);
            if (parsed >= min && parsed <= max) {
                return parsed;
            }
        } catch (NumberFormatException e) {
            // reported below
        }
        throw new InvalidRequestException(name + " must be an integer between " + min + " and " + max);
    }

    /** A page of audit events; pass {@code nextAfter} as {@code after} to read the next page. */
    public record AuditEventPage(List<AuditEventView> events, long nextAfter) {
    }

    /** One ledger event, every field as hashed. */
    public record AuditEventView(
            long sequence,
            UUID eventId,
            String recordClass,
            String eventType,
            int schemaVersion,
            String occurredAt,
            String actorType,
            String actorId,
            String correlationId,
            String sourceComponent,
            String sourceChannel,
            String targetType,
            String targetId,
            String outcome,
            String payload,
            List<UUID> relatedEventIds,
            int hashVersion,
            String prevHash,
            String hash) {

        static AuditEventView of(LedgerEvent e) {
            return new AuditEventView(e.sequence(), e.eventId(), e.recordClass().name(), e.eventType(),
                    e.schemaVersion(), LedgerHashing.timestamp(e.occurredAt()), e.actor().type().name(),
                    e.actor().id(), e.correlationId(), e.provenance().component(), e.provenance().channel(),
                    e.target() == null ? null : e.target().type(), e.target() == null ? null : e.target().id(),
                    e.outcome().name(), e.payloadJson(), e.relatedEventIds(), e.hashVersion(),
                    e.prevHash().hex(), e.hash().hex());
        }
    }

    /** Integrity report of a verification, with the limits of what it shows. */
    public record VerificationView(
            String status,
            int hashVersion,
            String verifiedAt,
            long eventCount,
            long lastSequence,
            String lastHash,
            long headSequence,
            String headHash,
            String checkpoint,
            List<IntegrityFinding> findings,
            long totalFindings,
            List<String> limitations) {

        static VerificationView of(IntegrityReport r) {
            return new VerificationView(r.status().name(), r.hashVersion(), r.verifiedAt().toString(),
                    r.eventCount(), r.lastSequence(), r.lastHash() == null ? null : r.lastHash().hex(), r.head().lastSequence(),
                    r.head().lastHash().hex(), r.checkpoint().name(), r.findings(), r.totalFindings(),
                    IntegrityReport.LIMITATIONS);
        }
    }
}
