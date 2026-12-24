package io.identivyr.app.core.api;

import io.identivyr.app.core.audit.AdminAuditRecorder;
import io.identivyr.app.core.projection.ProjectionCursor;
import io.identivyr.app.core.projection.ProjectionCursor.InvalidCursorException;
import io.identivyr.app.core.projection.ProjectionCursor.Position;
import io.identivyr.app.core.remediation.ObservedChanges;
import io.identivyr.app.core.remediation.ObservedChanges.After;
import io.identivyr.app.core.remediation.ObservedChanges.Change;
import io.identivyr.app.core.remediation.ObservedChanges.Latest;
import io.identivyr.app.core.remediation.ObservedChanges.Page;
import io.identivyr.evidence.Payload;
import io.identivyr.evidence.Target;
import jakarta.servlet.http.HttpServletRequest;
import java.time.Clock;
import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.regex.Pattern;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

/**
 * The observed changes of RoleBindings, newest first, and whether each came from the correction path (FR-097). Read only,
 * for platform administrators; {@code admin.governance.read} is recorded before the answer (fail closed).
 *
 * <p>{@code evaluation} is null if nothing was ever evaluated: an empty list never says by itself that nothing changed.
 */
@RestController
public class ObservedChangesController {

    public static final String PATH = "/api/v1/admin/governance/changes";

    private static final int DEFAULT_LIMIT = 50;
    private static final int MAX_LIMIT = 200;
    private static final String CURSOR_SOURCE = "governance-changes";
    private static final Set<String> PARAMETERS = Set.of("finding", "limit", "cursor");
    private static final Pattern FINDING = Pattern.compile("G03:[0-9a-f]{64}");
    private static final Pattern LIMIT = Pattern.compile("[0-9]{1,3}");

    private final ObservedChanges changes;
    private final ProjectionCursor cursors;
    private final AdminAuditRecorder audit;
    private final Clock clock;

    ObservedChangesController(ObservedChanges changes, ProjectionCursor cursors, AdminAuditRecorder audit, Clock clock) {
        this.changes = changes;
        this.cursors = cursors;
        this.audit = audit;
        this.clock = clock;
    }

    public record ChangesView(Latest evaluation, List<Change> changes, String next) {
    }

    @GetMapping(PATH)
    ResponseEntity<ChangesView> changes(@AuthenticationPrincipal Jwt token, HttpServletRequest request) {
        request.getParameterMap().forEach((name, values) -> {
            if (!PARAMETERS.contains(name) || values.length != 1) {
                throw new InvalidRequestException("unknown or repeated parameter");
            }
        });
        Optional<String> finding = Optional.ofNullable(request.getParameter("finding"));
        if (finding.isPresent() && !FINDING.matcher(finding.get()).matches()) {
            throw new InvalidRequestException("invalid finding");
        }
        int limit = limit(request.getParameter("limit"));
        String view = "changes|" + finding.orElse("");
        Optional<Position> position = position(request.getParameter("cursor"), view);
        Page page = changes.read(finding, position.map(p -> new After(Long.parseLong(p.after().get(0)), p.after().get(1))), limit);
        Instant began = position.map(Position::evaluatedAt).orElseGet(clock::instant);
        String next = page.next().map(a -> cursors.encode(new Position(began, CURSOR_SOURCE, view, "append-only",
                List.of(Long.toString(a.sequence()), a.finding())))).orElse(null);
        audit.recordSuccess(token, GovernanceController.EVENT_TYPE, new Target("governance", "changes"), Payload.builder().put("view", "changes")
                .put("returned", page.changes().size()).put("evaluation", page.latest().map(Latest::sequence).orElse(0L)).build(), request);
        return ResponseEntity.ok(new ChangesView(page.latest().orElse(null), page.changes(), next));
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
        int limit = LIMIT.matcher(value).matches() ? Integer.parseInt(value) : 0;
        if (limit < 1 || limit > MAX_LIMIT) {
            throw new InvalidRequestException("limit must be an integer between 1 and " + MAX_LIMIT);
        }
        return limit;
    }
}
