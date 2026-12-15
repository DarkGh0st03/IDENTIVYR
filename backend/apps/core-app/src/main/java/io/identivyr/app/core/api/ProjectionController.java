package io.identivyr.app.core.api;

import io.identivyr.app.core.audit.AdminAuditRecorder;
import io.identivyr.app.core.projection.JdbcCurrentStateProjection;
import io.identivyr.app.core.projection.ProjectionCursor;
import io.identivyr.app.core.projection.ProjectionCursor.InvalidCursorException;
import io.identivyr.app.core.projection.ProjectionCursor.Position;
import io.identivyr.app.core.projection.ProjectionDocuments;
import io.identivyr.evidence.Payload;
import io.identivyr.evidence.Target;
import io.identivyr.observation.projection.CurrentStateProjection.ObjectKey;
import io.identivyr.observation.projection.CurrentStateProjection.ProjectionSession;
import io.identivyr.observation.projection.CurrentStateProjection.RelationshipKey;
import io.identivyr.observation.projection.Projection.ObjectState;
import io.identivyr.observation.projection.Projection.RelationshipState;
import io.identivyr.observation.projection.Projection.SourceState;
import jakarta.servlet.http.HttpServletRequest;
import java.time.Clock;
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.regex.Pattern;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

/**
 * The read-only view of the current-state projection for platform administrators (M1.4b, ADR-042 §13).
 * Every endpoint is a GET, needs the {@code platform-admin} role, and records its success in the evidence
 * ledger before answering (fail closed: no projection is returned without its audit event). Nothing here
 * changes a run, a binding, an observation or the inventory.
 *
 * <p>Pages of objects and relationships carry a signed cursor ({@link ProjectionCursor}); a later page is
 * read in a new transaction, evaluated at the first page's time, and refused with {@code 409} once the
 * source's epoch has changed (a run of the source closed, or its configuration changed), so one listing
 * never evaluates two different sets of evidence. Pages are not one database snapshot (ADR-042 §11).
 */
@RestController
public class ProjectionController {

    public static final String SOURCES_PATH = "/api/v1/admin/projection/sources";
    public static final String SOURCE_PATH = "/api/v1/admin/projection/sources/{source}";
    public static final String OBJECTS_PATH = "/api/v1/admin/projection/sources/{source}/objects";
    public static final String RELATIONSHIPS_PATH = "/api/v1/admin/projection/sources/{source}/relationships";
    public static final String SOURCE_MATCHER = "/api/v1/admin/projection/sources/*";
    public static final String OBJECTS_MATCHER = "/api/v1/admin/projection/sources/*/objects";
    public static final String RELATIONSHIPS_MATCHER = "/api/v1/admin/projection/sources/*/relationships";

    static final String EVENT_TYPE = "admin.projection.read";
    static final int DEFAULT_LIMIT = 100;
    private static final Pattern SOURCE = Pattern.compile("[a-z][a-z0-9-]{0,62}");

    private final JdbcCurrentStateProjection projection;
    private final ProjectionCursor cursors;
    private final AdminAuditRecorder audit;
    private final Clock clock;

    public ProjectionController(JdbcCurrentStateProjection projection, ProjectionCursor cursors, AdminAuditRecorder audit,
            Clock clock) {
        this.projection = projection;
        this.cursors = cursors;
        this.audit = audit;
        this.clock = clock;
    }

    /** Every configured source and every source with recorded runs. */
    @GetMapping(SOURCES_PATH)
    public Map<String, Object> sources(@AuthenticationPrincipal Jwt token, HttpServletRequest request) {
        Map<String, Object> body = projection.read(session -> {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("context", ProjectionDocuments.context(session.context()));
            m.put("sources", session.sources().stream().map(ProjectionDocuments::source).toList());
            return m;
        });
        audit.recordSuccess(token, EVENT_TYPE, new Target("projection", "sources"), Payload.builder()
                .put("view", "sources")
                .put("returned", ((List<?>) body.get("sources")).size())
                .put("evaluatedAt", ((Map<?, ?>) body.get("context")).get("evaluatedAt").toString())
                .build(), request);
        return body;
    }

    /** One source and its coverage entries. */
    @GetMapping(SOURCE_PATH)
    public ResponseEntity<Map<String, Object>> source(@PathVariable String source, @AuthenticationPrincipal Jwt token,
            HttpServletRequest request) {
        String key = sourceKey(source);
        Optional<Map<String, Object>> body = projection.read(session -> session.source(key).map(state -> {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("context", ProjectionDocuments.context(session.context()));
            m.put("source", ProjectionDocuments.source(state));
            m.put("coverage", session.coverage(key).stream().map(ProjectionDocuments::entry).toList());
            return m;
        }));
        if (body.isEmpty()) {
            audit.recordFailure(token, EVENT_TYPE, new Target("source_system", key), Payload.builder()
                    .put("view", "source").put("result", "unknown-source").build(), request);
            return ResponseEntity.notFound().build();
        }
        audit.recordSuccess(token, EVENT_TYPE, new Target("source_system", key), Payload.builder()
                .put("view", "source")
                .put("returned", ((List<?>) body.get().get("coverage")).size())
                .put("evaluatedAt", ((Map<?, ?>) body.get().get("context")).get("evaluatedAt").toString())
                .build(), request);
        return ResponseEntity.ok(body.get());
    }

    @GetMapping(OBJECTS_PATH)
    public ResponseEntity<Map<String, Object>> objects(@PathVariable String source, @RequestParam(required = false) String limit,
            @RequestParam(required = false) String cursor, @AuthenticationPrincipal Jwt token, HttpServletRequest request) {
        return page(source, "objects", limit, cursor, token, request);
    }

    @GetMapping(RELATIONSHIPS_PATH)
    public ResponseEntity<Map<String, Object>> relationships(@PathVariable String source,
            @RequestParam(required = false) String limit, @RequestParam(required = false) String cursor,
            @AuthenticationPrincipal Jwt token, HttpServletRequest request) {
        return page(source, "relationships", limit, cursor, token, request);
    }

    private record Page(Map<String, Object> body, int returned, boolean unknown, boolean changed) {
    }

    private ResponseEntity<Map<String, Object>> page(String source, String view, String limitParam, String cursorParam,
            Jwt token, HttpServletRequest request) {
        String key = sourceKey(source);
        int limit = limit(limitParam, projection.properties().maxPageSize());
        Instant now = clock.instant();
        Optional<Position> position;
        try {
            position = cursorParam == null ? Optional.empty() : Optional.of(cursors.decode(cursorParam, key, view, now));
        } catch (InvalidCursorException e) {
            throw new InvalidRequestException(e.getMessage());
        }
        Instant at = position.map(Position::evaluatedAt).orElse(now);
        Page page = projection.read(at, session -> page(session, key, view, limit, position));
        Target target = new Target("source_system", key);
        if (page.unknown()) {
            audit.recordFailure(token, EVENT_TYPE, target, Payload.builder().put("view", view)
                    .put("result", "unknown-source").build(), request);
            return ResponseEntity.notFound().build();
        }
        if (page.changed()) {
            audit.recordFailure(token, EVENT_TYPE, target, Payload.builder().put("view", view)
                    .put("result", "projection-changed").build(), request);
            return ResponseEntity.status(HttpStatus.CONFLICT).build();
        }
        audit.recordSuccess(token, EVENT_TYPE, target, Payload.builder()
                .put("view", view)
                .put("limit", limit)
                .put("returned", page.returned())
                .put("continued", position.isPresent())
                .put("evaluatedAt", at.toString())
                .build(), request);
        return ResponseEntity.ok(page.body());
    }

    private Page page(ProjectionSession session, String key, String view, int limit, Optional<Position> position) {
        Optional<SourceState> state = session.source(key);
        if (state.isEmpty()) {
            return new Page(null, 0, true, false);
        }
        String epoch = state.get().epoch();
        if (position.isPresent() && !position.get().epoch().equals(epoch)) {
            return new Page(null, 0, false, true);
        }
        List<String> after = position.map(Position::after).orElse(List.of());
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("context", ProjectionDocuments.context(session.context()));
        body.put("source", key);
        body.put("epoch", epoch);
        List<?> items;
        List<String> last = null;
        if (view.equals("objects")) {
            Optional<ObjectKey> from = after.size() == 2 ? Optional.of(new ObjectKey(after.get(0), after.get(1)))
                    : Optional.empty();
            List<ObjectState> objects = session.objects(key, from, limit);
            items = objects.stream().map(ProjectionDocuments::object).toList();
            if (objects.size() == limit) {
                ObjectState o = objects.getLast();
                last = List.of(o.type(), o.nativeId());
            }
        } else {
            Optional<RelationshipKey> from = after.size() == 5
                    ? Optional.of(new RelationshipKey(after.get(0), after.get(1), after.get(2), after.get(3), after.get(4)))
                    : Optional.empty();
            List<RelationshipState> relationships = session.relationships(key, from, limit);
            items = relationships.stream().map(ProjectionDocuments::relationship).toList();
            if (relationships.size() == limit) {
                RelationshipState r = relationships.getLast();
                last = List.of(r.type(), r.from().type(), r.from().nativeId(), r.to().type(), r.to().nativeId());
            }
        }
        body.put(view, items);
        body.put("next", last == null ? null
                : cursors.encode(new Position(session.context().evaluatedAt(), key, view, epoch, last)));
        return new Page(body, items.size(), false, false);
    }

    private static String sourceKey(String source) {
        if (source == null || !SOURCE.matcher(source).matches()) {
            throw new InvalidRequestException("invalid source");
        }
        return source;
    }

    private static int limit(String value, int max) {
        if (value == null) {
            return Math.min(DEFAULT_LIMIT, max);
        }
        try {
            int parsed = Integer.parseInt(value);
            if (parsed >= 1 && parsed <= max) {
                return parsed;
            }
        } catch (NumberFormatException e) {
            // reported below
        }
        throw new InvalidRequestException("limit must be an integer between 1 and " + max);
    }
}
