package io.identivyr.app.core.api;

import io.identivyr.app.core.audit.AdminAuditRecorder;
import io.identivyr.app.core.audit.ViewedObjects;
import io.identivyr.app.core.identity.IdentityService;
import io.identivyr.app.core.projection.JdbcCurrentStateProjection;
import io.identivyr.app.core.projection.NeighbourSession;
import io.identivyr.app.core.projection.NeighbourSession.Count;
import io.identivyr.app.core.projection.NeighbourSession.Direction;
import io.identivyr.app.core.projection.NeighbourSession.Filter;
import io.identivyr.app.core.projection.NeighbourSession.Neighbour;
import io.identivyr.app.core.projection.NeighbourSession.NeighbourKey;
import io.identivyr.app.core.projection.ProjectionCursor;
import io.identivyr.app.core.projection.ProjectionCursor.InvalidCursorException;
import io.identivyr.app.core.projection.ProjectionCursor.Position;
import io.identivyr.app.core.projection.ProjectionDocuments;
import io.identivyr.evidence.Payload;
import io.identivyr.evidence.Target;
import io.identivyr.identity.IdentityConfiguration;
import io.identivyr.identity.IdentityId;
import io.identivyr.observation.NativeId;
import io.identivyr.observation.projection.CurrentStateProjection.ObjectKey;
import io.identivyr.observation.projection.Projection.ObjectState;
import io.identivyr.observation.projection.Projection.SourceState;
import jakarta.servlet.http.HttpServletRequest;
import java.time.Clock;
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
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
 * What one observed object is linked to, one step at a time (UIR-005): the relationships that name it, in
 * both directions, a page at a time and with the number of those that are left. A read of the projection
 * like those of {@link ProjectionController}, with the same role, audit event, cursor and refusals.
 *
 * <p>It gives what was observed and nothing more. A path through these relationships is not a permission:
 * effective access is computed by the access questions only. An account is linked to a person by derivation,
 * not by observation, so that link is not here either: the identity views have it.
 *
 * <p>The ledger names the object with a key (ADR-065), and not how many relationships it has: that number can be of one object only.
 *
 * <p>No fact of an object is in the answer, because facts name people. An object is its source, type and
 * native identifier.
 */
@RestController
public class NeighbourController {

    public static final String PATH = "/api/v1/admin/projection/sources/{source}/neighbours";

    static final int DEFAULT_LIMIT = 50;
    static final int MAX_LIMIT = 200;
    private static final String VIEW = "neighbours";
    private static final Pattern TYPE = Pattern.compile("[a-z0-9][a-z0-9.-]{0,62}");

    private final JdbcCurrentStateProjection projection;
    private final ProjectionCursor cursors;
    private final AdminAuditRecorder audit;
    private final ViewedObjects viewed;
    private final Clock clock;
    private final Optional<String> authoritativeSource;

    public NeighbourController(JdbcCurrentStateProjection projection, ProjectionCursor cursors, AdminAuditRecorder audit,
            ViewedObjects viewed, Clock clock, IdentityService identity) {
        this.projection = projection;
        this.cursors = cursors;
        this.audit = audit;
        this.viewed = viewed;
        this.clock = clock;
        this.authoritativeSource = identity.configuration().authoritativeSource();
    }

    /** What was asked, once it is known to be well-formed. */
    private record Question(String source, ObjectKey object, Filter filter, int limit) {

        /** The listing that a cursor belongs to: another object or another filter is another listing. */
        String view() {
            return ProjectionCursor.view(VIEW, List.of(object.type(), object.nativeId(),
                    filter.direction().map(NeighbourController::name).orElse(""), filter.relationshipType().orElse("")));
        }
    }

    /** A page, or why there is none. */
    private record Page(Map<String, Object> body, int returned, String refusal) {

        static Page refused(String refusal) {
            return new Page(null, 0, refusal);
        }
    }

    @GetMapping(PATH)
    public ResponseEntity<Map<String, Object>> neighbours(@PathVariable String source, @RequestParam(required = false) String type,
            @RequestParam(required = false) String nativeId, @RequestParam(required = false) String direction,
            @RequestParam(required = false) String relationshipType, @RequestParam(required = false) String limit,
            @RequestParam(required = false) String cursor, @AuthenticationPrincipal Jwt token, HttpServletRequest request) {
        Question question = question(source, type, nativeId, direction, relationshipType, limit);
        Instant now = clock.instant();
        Optional<Position> position;
        try {
            position = cursor == null ? Optional.empty() : Optional.of(cursors.decode(cursor, question.source(), question.view(), now));
        } catch (InvalidCursorException e) {
            throw new InvalidRequestException(e.getMessage());
        }
        Instant at = position.map(Position::evaluatedAt).orElse(now);
        Target target = viewed.object(question.source(), question.object().type(), question.object().nativeId());
        Page page = projection.readNeighbours(at, session -> page(session, question, position));
        if (page.refusal() != null) {
            audit.recordTellingFailure(token, ProjectionController.EVENT_TYPE, target, Payload.builder().put("view", VIEW)
                    .put("source", question.source())
                    .put("result", page.refusal()).build(), request);
            return ResponseEntity.status(page.refusal().equals("projection-changed") ? HttpStatus.CONFLICT : HttpStatus.NOT_FOUND).build();
        }
        audit.recordSuccess(token, ProjectionController.EVENT_TYPE, target, Payload.builder()
                .put("view", VIEW)
                .put("source", question.source())
                .put("limit", question.limit())
                .put("returned", page.returned())
                .put("continued", position.isPresent())
                .put("evaluatedAt", at.toString())
                .build(), request);
        return ResponseEntity.ok(page.body());
    }

    private Page page(NeighbourSession session, Question q, Optional<Position> position) {
        Optional<SourceState> source = session.source(q.source());
        if (source.isEmpty()) {
            return Page.refused("unknown-source");
        }
        String epoch = source.get().epoch();
        if (position.isPresent() && !position.get().epoch().equals(epoch)) {
            return Page.refused("projection-changed");
        }
        Optional<ObjectState> object = session.object(q.source(), q.object());
        List<Count> counts = session.neighbourCounts(q.source(), q.object());
        if (object.isEmpty() && counts.isEmpty()) {
            return Page.refused("unknown-object");
        }
        // The epoch did not change, so what the pages before have shown is still what comes before.
        long before = position.map(p -> Long.parseLong(p.after().get(4))).orElse(0L);
        List<Neighbour> neighbours = session.neighbours(q.source(), q.object(), q.filter(), position.map(NeighbourController::key), q.limit());
        long matching = counts.stream().filter(q.filter()::admits).mapToLong(Count::total).sum();
        long shown = before + neighbours.size();

        Map<String, Object> body = new LinkedHashMap<>();
        body.put("context", ProjectionDocuments.context(session.context()));
        body.put("source", q.source());
        body.put("epoch", epoch);
        body.put("node", ProjectionDocuments.node(q.object().type(), q.object().nativeId(), object,
                identityId(q.source(), q.object().type(), q.object().nativeId(), object.isPresent())));
        body.put("counts", counts.stream().map(ProjectionDocuments::count).toList());
        body.put("matching", matching);
        body.put("before", before);
        body.put("returned", neighbours.size());
        body.put("remaining", matching - shown);
        body.put("neighbours", neighbours.stream().map(n -> ProjectionDocuments.neighbour(n,
                identityId(q.source(), n.other().type(), n.other().nativeId(), n.other().resolved()))).toList());
        body.put("reading", ProjectionDocuments.reading(source.get(), object, session.coverage(q.source())));
        body.put("limitations", source.get().limitations());
        body.put("next", shown == matching ? null : cursors.encode(new Position(session.context().evaluatedAt(), q.source(),
                q.view(), epoch, after(neighbours.getLast().key(), shown))));
        return new Page(body, neighbours.size(), null);
    }

    /** The identity that this object anchors: only a published employee of the authoritative source does (ADR-043). */
    private String identityId(String source, String type, String nativeId, boolean observed) {
        return observed && type.equals(IdentityConfiguration.ANCHOR_TYPE) && authoritativeSource.filter(source::equals).isPresent()
                ? IdentityId.of(source, type, nativeId) : null;
    }

    private static List<String> after(NeighbourKey k, long shown) {
        return List.of(k.direction().name(), k.relationshipType(), k.otherType(), k.otherNativeId(), Long.toString(shown));
    }

    private static NeighbourKey key(Position p) {
        return new NeighbourKey(Direction.valueOf(p.after().get(0)), p.after().get(1), p.after().get(2), p.after().get(3));
    }

    // --- The question ------------------------------------------------------------------------------

    private Question question(String source, String type, String nativeId, String direction, String relationshipType, String limit) {
        if (type == null || !TYPE.matcher(type).matches() || nativeId == null || nativeId.isEmpty()
                || nativeId.length() > NativeId.MAX_LENGTH || nativeId.indexOf('\0') >= 0) {
            throw new InvalidRequestException("type and nativeId are required and well-formed");
        }
        if (relationshipType != null && !TYPE.matcher(relationshipType).matches()) {
            throw new InvalidRequestException("invalid relationshipType");
        }
        Filter filter = new Filter(Optional.ofNullable(direction).map(NeighbourController::direction), Optional.ofNullable(relationshipType));
        return new Question(ProjectionController.sourceKey(source), new ObjectKey(type, nativeId), filter,
                ProjectionController.limit(limit, DEFAULT_LIMIT, Math.min(MAX_LIMIT, projection.properties().maxPageSize())));
    }

    private static Direction direction(String value) {
        for (Direction d : Direction.values()) {
            if (name(d).equals(value)) {
                return d;
            }
        }
        throw new InvalidRequestException("direction must be out or in");
    }

    private static String name(Direction d) {
        return d.name().toLowerCase(Locale.ROOT);
    }
}
