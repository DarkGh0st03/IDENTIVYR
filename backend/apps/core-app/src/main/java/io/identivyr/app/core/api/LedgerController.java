package io.identivyr.app.core.api;

import com.fasterxml.jackson.annotation.JsonInclude;
import io.identivyr.app.core.audit.AdminAuditRecorder;
import io.identivyr.app.core.audit.ViewedObjects;
import io.identivyr.evidence.ChainVerifier;
import io.identivyr.evidence.Checkpoint;
import io.identivyr.evidence.IntegrityFinding;
import io.identivyr.evidence.IntegrityReport;
import io.identivyr.evidence.LedgerEvent;
import io.identivyr.evidence.LedgerHash;
import io.identivyr.evidence.LedgerHashing;
import io.identivyr.evidence.LedgerReader;
import io.identivyr.evidence.LedgerSearch;
import io.identivyr.evidence.LedgerStretch;
import io.identivyr.evidence.Outcome;
import io.identivyr.evidence.Payload;
import io.identivyr.evidence.RecordClass;
import io.identivyr.evidence.Target;
import jakarta.servlet.http.HttpServletRequest;
import java.time.Clock;
import java.time.DateTimeException;
import java.time.Instant;
import java.util.List;
import java.util.Set;
import java.util.UUID;
import java.util.regex.Pattern;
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
 * <p>Both endpoints require a role that checks the ledger ({@code AdminRoutes}), and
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
    /** Records of a search for each request, matching or not. */
    static final int STRETCH = 25_000;
    /** The parameters that make a request a search, in the order in which an answer names them. */
    private static final List<String> SEARCH = List.of("recordClass", "eventType", "outcome", "actorId", "targetType", "targetId",
            "correlationId", "occurredFrom", "occurredBefore", "objectSource", "objectType", "objectNativeId", "objectIdentity");
    /** Of a view that named only the source before ADR-065, or when an older program wrote it. */
    private static final List<String> OBJECT_VIEWS = List.of("\"view\":\"principal\"", "\"view\":\"neighbours\"");
    private static final Set<String> PAGE = Set.of("after", "limit");
    /** What the ledger and JSON hold exactly (2^53 - 1): the reading is recorded with its position. */
    private static final long MAX_POSITION = 9_007_199_254_740_991L;
    private static final Pattern INSTANT = Pattern.compile("[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\\.[0-9]{1,6})?Z");
    static final Target LEDGER = new Target("ledger", "identivyr");

    private final LedgerReader reader;
    private final AdminAuditRecorder audit;
    private final ViewedObjects viewed;
    private final Clock clock;

    public LedgerController(LedgerReader reader, AdminAuditRecorder audit, ViewedObjects viewed, Clock clock) {
        this.reader = reader;
        this.audit = audit;
        this.viewed = viewed;
        this.clock = clock;
    }

    /**
     * Audit events after {@code after} (a sequence number), oldest first, at most {@code limit} (1–100). With any other
     * parameter it is a search (UIR-013): it examines at most {@value #STRETCH} records for each request, and the answer says which.
     */
    @GetMapping(EVENTS_PATH)
    public AuditEventPage events(@RequestParam(required = false) String after,
            @RequestParam(required = false) String limit, @RequestParam(required = false) String recordClass,
            @RequestParam(required = false) String eventType, @RequestParam(required = false) String outcome,
            @RequestParam(required = false) String actorId, @RequestParam(required = false) String targetType,
            @RequestParam(required = false) String targetId, @RequestParam(required = false) String correlationId,
            @RequestParam(required = false) String occurredFrom, @RequestParam(required = false) String occurredBefore,
            @RequestParam(required = false) String objectSource, @RequestParam(required = false) String objectType,
            @RequestParam(required = false) String objectNativeId, @RequestParam(required = false) String objectIdentity,
            @AuthenticationPrincipal Jwt token, HttpServletRequest request) {
        long afterSequence = parse(after, 0, 0, MAX_POSITION, "after");
        int size = (int) parse(limit, DEFAULT_LIMIT, 1, MAX_LIMIT, "limit");
        Set<String> asked = request.getParameterMap().keySet();
        if (asked.stream().noneMatch(SEARCH::contains)) {
            List<LedgerEvent> events = reader.readAfter(afterSequence, size, RecordClass.AUDIT);
            long next = events.isEmpty() ? afterSequence : events.getLast().sequence();
            audit.recordSuccess(token, "admin.audit.read", LEDGER, Payload.builder()
                    .put("afterSequence", afterSequence)
                    .put("limit", size)
                    .put("returned", events.size())
                    .build(), request);
            return new AuditEventPage(events.stream().map(AuditEventView::of).toList(), next, null);
        }
        // A name that is misspelt would widen the search, and the values of a repeated one arrive joined by a comma.
        if (!asked.stream().allMatch(name -> (SEARCH.contains(name) || PAGE.contains(name)) && request.getParameterValues(name).length == 1)) {
            throw new InvalidRequestException("a search parameter is unknown or repeated");
        }
        boolean anObject = objectSource != null || objectType != null || objectNativeId != null;
        if ((anObject || objectIdentity != null) && (anObject && objectIdentity != null || targetType != null || targetId != null)) {
            throw new InvalidRequestException("an object, an identity and a target are searched for one at a time");
        }
        List<Target> names = List.of();
        if (anObject) {
            IdentityController.requireObject(objectSource, objectType, objectNativeId);
            names = viewed.namesOfObject(objectSource, objectType, objectNativeId);
        } else if (objectIdentity != null) {
            IdentityController.requireIdentity(objectIdentity);
            names = viewed.namesOfIdentity(objectIdentity);
        }
        LedgerSearch search;
        try {
            search = new LedgerSearch(recordClass == null ? RecordClass.AUDIT : RecordClass.valueOf(recordClass), eventType,
                    outcome == null ? null : Outcome.valueOf(outcome), actorId, targetType, targetId, names, correlationId,
                    instant(occurredFrom), instant(occurredBefore));
        } catch (IllegalArgumentException | DateTimeException e) {
            throw new InvalidRequestException("invalid search");
        }
        List<String> filters = SEARCH.stream().filter(name -> asked.contains(name) && !name.equals("recordClass")).toList();
        LedgerStretch found = reader.search(afterSequence, STRETCH, size, search);
        // Without these, "no event" would read as "nobody looked".
        Long otherKeys = names.isEmpty() ? null : reader.countOtherTargets(afterSequence, found.through(), search,
                anObject ? ViewedObjects.OBJECT : ViewedObjects.IDENTITY, viewed.prefixes(),
                anObject ? "\"source\":\"" + objectSource + "\"" : null); // its form allows nothing that JSON escapes
        Long unnamed = names.isEmpty() ? null : anObject
                ? Long.valueOf(reader.countWithPayload(afterSequence, found.through(), search, new Target("source_system", objectSource), OBJECT_VIEWS)) : Long.valueOf(0);
        // The names only: the values can be the identifiers of people.
        audit.recordSuccess(token, "admin.audit.read", LEDGER, Payload.builder()
                .put("afterSequence", afterSequence)
                .put("limit", size)
                .put("returned", found.events().size())
                .put("filters", filters)
                .put("recordClass", search.recordClass().name())
                .put("through", found.through())
                .build(), request);
        return new AuditEventPage(found.events().stream().map(AuditEventView::of).toList(), found.through(),
                new SearchView(filters, search.recordClass().name(), found.through(), found.lastSequence(), found.complete(),
                        otherKeys, unnamed));
    }

    /** To the microsecond, which is what the ledger holds. */
    private static Instant instant(String value) {
        if (value != null && !INSTANT.matcher(value).matches()) {
            throw new InvalidRequestException("a time is in UTC, such as 2026-01-31T08:00:00Z");
        }
        return value == null ? null : Instant.parse(value);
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

    /**
     * A page of events; pass {@code nextAfter} as {@code after} to read the next page.
     *
     * @param search only in the answer to a search
     */
    public record AuditEventPage(List<AuditEventView> events, long nextAfter, @JsonInclude(JsonInclude.Include.NON_NULL) SearchView search) {
    }

    /**
     * What a search examined.
     *
     * @param filters the parameters that were applied, by name, without {@code recordClass}: empty if it was the only one
     * @param through the last sequence examined. Nothing is said of the later ones
     * @param lastSequence the end of the ledger when it was read
     * @param complete whether the search reached that end
     * @param otherKeys only of a search for an object or an identity: the readings that match everything else, are of the same source, and name
     *     what was looked at with a key that this program does not have. Any of them can be of the one asked for
     * @param unnamed the same, of the readings of one object that do not say which one: those of before ADR-065
     */
    public record SearchView(List<String> filters, String recordClass, long through, long lastSequence, boolean complete,
            @JsonInclude(JsonInclude.Include.NON_NULL) Long otherKeys, @JsonInclude(JsonInclude.Include.NON_NULL) Long unnamed) {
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
