package io.identivyr.app.core.api;

import io.identivyr.app.core.audit.AdminAuditRecorder;
import io.identivyr.app.core.audit.ViewedObjects;
import io.identivyr.app.core.identity.IdentityHistoryReader;
import io.identivyr.app.core.identity.IdentityHistoryReader.Entry;
import io.identivyr.app.core.identity.IdentityHistoryReader.HistoryDisagreementException;
import io.identivyr.app.core.identity.IdentityHistoryReader.Page;
import io.identivyr.app.core.identity.IdentityService;
import io.identivyr.app.core.projection.ProjectionCursor;
import io.identivyr.app.core.projection.ProjectionCursor.InvalidCursorException;
import io.identivyr.app.core.projection.ProjectionCursor.Position;
import io.identivyr.evidence.Payload;
import io.identivyr.evidence.Target;
import io.identivyr.identity.IdentityId;
import jakarta.servlet.http.HttpServletRequest;
import java.time.Clock;
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

/**
 * The history of the HR data of one identity for platform administrators (FR-026): read-only, one page at a time, newest first.
 * It needs a role that reads ({@code AdminRoutes}) and records {@code admin.identity.read}, without any content, before answering (fail
 * closed). It uses one unit of the capacity of the identity evaluations, but it does not correlate: a bound that another source
 * exceeds does not stop it.
 *
 * <p>What was recorded never changes, and the cursor counts from the oldest entry, so a run that is published between two pages
 * moves nothing: there is no {@code 409}.
 */
@RestController
public class IdentityHistoryController {

    public static final String PATH = "/api/v1/admin/identity/history";

    static final int DEFAULT_LIMIT = 50;
    static final int MAX_LIMIT = 200;
    private static final String CURSOR_SOURCE = "identity";
    private static final String HISTORY = "history";
    /** What the history does not know, and what it is not. */
    static final List<String> LIMITATIONS = List.of("dates-are-of-observation-not-of-the-change", "changes-between-runs-not-visible",
            "nothing-before-the-first-run", "org-unit-and-manager-not-included", "employee-number-reuse-not-detectable",
            "not-observed-is-not-deleted", "no-historical-reconstruction");

    private final IdentityService identity;
    private final IdentityHistoryReader history;
    private final ProjectionCursor cursors;
    private final AdminAuditRecorder audit;
    private final ViewedObjects viewed;
    private final Clock clock;

    public IdentityHistoryController(IdentityService identity, IdentityHistoryReader history, ProjectionCursor cursors,
            AdminAuditRecorder audit, ViewedObjects viewed, Clock clock) {
        this.identity = identity;
        this.history = history;
        this.cursors = cursors;
        this.audit = audit;
        this.viewed = viewed;
        this.clock = clock;
    }

    @GetMapping(PATH)
    public ResponseEntity<Map<String, Object>> history(@RequestParam(required = false) String id, @RequestParam(required = false) String limit,
            @RequestParam(required = false) String cursor, @AuthenticationPrincipal Jwt token, HttpServletRequest request) {
        if (!IdentityId.isWellFormed(id)) {
            throw new InvalidRequestException("id must be a well-formed identity identifier");
        }
        int size = limit(limit);
        String view = "history|" + id;
        Optional<Position> position = position(cursor, view);
        Target target = viewed.identity(id);
        Optional<Page> found;
        try {
            // Without an authoritative source there is no identity.
            found = identity.configuration().authoritativeSource().flatMap(source -> identity.withCapacity(() ->
                    history.read(source, id, position.map(p -> Integer.parseInt(p.after().getFirst())), size)));
        } catch (IdentityService.CapacityExhaustedException e) {
            audit.recordFailure(token, IdentityController.EVENT_TYPE, target, Payload.builder().put("view", "history").put("result", "busy")
                    .build(), request);
            throw e;
        } catch (HistoryDisagreementException e) {
            audit.recordTellingFailure(token, IdentityController.EVENT_TYPE, target, Payload.builder().put("view", "history").put("result", "refused")
                    .put("refusal", "history-disagrees-with-recorded-state").build(), request);
            throw e;
        }
        if (found.isEmpty()) {
            audit.recordTellingFailure(token, IdentityController.EVENT_TYPE, target, Payload.builder().put("view", "history")
                    .put("result", "unknown-identity").build(), request);
            return ResponseEntity.notFound().build();
        }
        Page page = found.get();
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("identityId", id);
        body.put("source", page.source());
        body.put("presence", page.presence());
        body.put("entries", page.entries().stream().map(IdentityHistoryController::entry).toList());
        Instant began = position.map(Position::evaluatedAt).orElseGet(clock::instant);
        body.put("next", page.next().map(n -> cursors.encode(new Position(began, CURSOR_SOURCE, view, HISTORY, List.of(n.toString()))))
                .orElse(null));
        body.put("limitations", LIMITATIONS);
        audit.recordSuccess(token, IdentityController.EVENT_TYPE, target, Payload.builder().put("view", "history")
                .put("returned", page.entries().size()).build(), request);
        return ResponseEntity.ok(body);
    }

    private static Map<String, Object> entry(Entry e) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("change", e.change().name());
        m.put("observedAt", e.observedAt().map(Instant::toString).orElse(null));
        m.put("version", e.version().orElse(null));
        Map<String, Object> run = new LinkedHashMap<>();
        run.put("id", e.run().toString());
        run.put("finishedAt", e.finishedAt().toString());
        m.put("run", run);
        m.put("changed", e.changed());
        // An absence has no values: nobody read any.
        m.put("values", e.version().isPresent() ? e.values() : null);
        return m;
    }

    private Optional<Position> position(String cursor, String view) {
        if (cursor == null) {
            return Optional.empty();
        }
        try {
            return Optional.of(cursors.decode(cursor, CURSOR_SOURCE, view, clock.instant()));
        } catch (InvalidCursorException e) {
            throw new InvalidRequestException(e.getMessage());
        }
    }

    private static int limit(String value) {
        if (value == null) {
            return DEFAULT_LIMIT;
        }
        if (value.matches("[0-9]{1,3}")) {
            int parsed = Integer.parseInt(value);
            if (parsed >= 1 && parsed <= MAX_LIMIT) {
                return parsed;
            }
        }
        throw new InvalidRequestException("limit must be an integer between 1 and " + MAX_LIMIT);
    }
}
