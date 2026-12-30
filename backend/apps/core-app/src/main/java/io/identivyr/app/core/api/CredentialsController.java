package io.identivyr.app.core.api;

import io.identivyr.app.core.access.AccessDocuments;
import io.identivyr.app.core.access.AccessRefusal;
import io.identivyr.app.core.access.AccessRefusal.Kind;
import io.identivyr.app.core.access.Asker;
import io.identivyr.app.core.access.CredentialsList;
import io.identivyr.app.core.access.CredentialsList.Page;
import io.identivyr.app.core.access.CredentialsList.Query;
import io.identivyr.app.core.access.CredentialsList.Subject;
import io.identivyr.app.core.access.CredentialsList.Which;
import io.identivyr.app.core.audit.AdminAuditRecorder;
import io.identivyr.app.core.projection.ProjectionCursor;
import io.identivyr.app.core.projection.ProjectionCursor.InvalidCursorException;
import io.identivyr.app.core.projection.ProjectionCursor.Position;
import io.identivyr.evidence.Payload;
import io.identivyr.evidence.Target;
import jakarta.servlet.http.HttpServletRequest;
import java.time.Clock;
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.regex.Pattern;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

/**
 * The credentials that the sources say exist, a page at a time (UIR-004, ADR-066): what {@code credentials-report} says, never a value.
 * It is a GET for platform administrators. {@code admin.credentials.read} is recorded before the answer (fail closed).
 *
 * <p>A page goes on from the one before with a signed cursor bound to the filters, at the time of the first page. It is refused
 * with {@code 409} once one of the sources that were read has changed. It takes its turn like a question about access, and is
 * refused with the same document.
 */
@RestController
public class CredentialsController {

    public static final String PATH = "/api/v1/admin/access/credentials";

    static final String EVENT_TYPE = "admin.credentials.read";
    private static final String CURSOR_SOURCE = "credentials";
    private static final Set<String> PARAMETERS = Set.of("source", "system", "passwordExpiry", "accountExpiry", "persistent", "type", "nativeId",
            "list", "limit", "cursor");
    private static final Pattern SOURCE = Pattern.compile("[a-z][a-z0-9-]{0,62}");
    private static final Pattern SYSTEM = Pattern.compile("kubernetes|postgresql|directory");
    private static final Pattern EXPIRY = Pattern.compile("expires|expired|expired-no-date|change-at-next-sign-in|no-expiry|no-expiry-set|not-set|not-observed");
    private static final Pattern PERSISTENT = Pattern.compile("yes|no|rotation-delegated|not-observed");
    private static final Pattern TYPE = Pattern.compile("[a-z0-9][a-z0-9.-]{0,62}");
    private static final Pattern NATIVE_ID = Pattern.compile("(?s).{1,512}");
    private static final Pattern LIST = Pattern.compile("credentials|missing");

    private final CredentialsList credentials;
    private final ProjectionCursor cursors;
    private final AdminAuditRecorder audit;
    private final Clock clock;

    public CredentialsController(CredentialsList credentials, ProjectionCursor cursors, AdminAuditRecorder audit, Clock clock) {
        this.credentials = credentials;
        this.cursors = cursors;
        this.audit = audit;
        this.clock = clock;
    }

    @GetMapping(PATH)
    public ResponseEntity<Map<String, Object>> credentials(@AuthenticationPrincipal Jwt token, HttpServletRequest request) {
        GovernanceController.parameters(request, PARAMETERS);
        Query query = query(request);
        int limit = GovernanceController.limit(request.getParameter("limit"));
        // The identifier is last: only it can contain the separator.
        String view = String.join("|", query.source().orElse(""), query.system().orElse(""), query.passwordExpiry().orElse(""),
                query.accountExpiry().orElse(""), query.persistent().orElse(""), query.list().name(),
                query.subject().map(Subject::type).orElse(""), query.subject().map(Subject::nativeId).orElse(""));
        Instant now = clock.instant();
        Optional<Position> position = position(request.getParameter("cursor"), view, now);
        Instant at = position.map(Position::evaluatedAt).orElse(now);
        Page page;
        try {
            page = credentials.page(query, at, position.map(Position::epoch), position.map(p -> Integer.parseInt(p.after().getFirst())).orElse(0),
                    limit, new Asker(String.valueOf(token.getSubject()), CallerPresence.of(request)));
        } catch (AccessRefusal e) {
            // A key that names no source is text the caller wrote, so it is not recorded.
            audit.recordFailure(token, EVENT_TYPE, new Target("access", "credentials"), asked(query).put("result", "refused")
                    .put("refusal", e.code()).build(), request);
            ResponseEntity.BodyBuilder response = ResponseEntity.status(AccessController.status(e.kind())).contentType(MediaType.APPLICATION_JSON);
            if (e.kind() == Kind.BUSY) {
                response.header(HttpHeaders.RETRY_AFTER, String.valueOf(AccessController.RETRY_AFTER_SECONDS));
            }
            return response.body(AccessDocuments.refusal(e));
        }
        Target target = query.source().map(s -> new Target("source_system", s)).orElseGet(() -> new Target("access", "credentials"));
        if (page.body().isEmpty()) {
            audit.recordFailure(token, EVENT_TYPE, target, asked(query).put("result", "sources-changed").build(), request);
            return ResponseEntity.status(HttpStatus.CONFLICT).build();
        }
        Map<String, Object> body = new LinkedHashMap<>(page.body().get());
        body.put("next", page.next().map(n -> cursors.encode(new Position(at, CURSOR_SOURCE, view, page.epoch(), List.of(n.toString())))).orElse(null));
        audit.recordSuccess(token, EVENT_TYPE, target, asked(query).put("returned", page.returned()).put("continued", position.isPresent())
                .put("evaluatedAt", at.toString()).build(), request);
        return ResponseEntity.ok(body);
    }

    private static Query query(HttpServletRequest request) {
        Optional<String> source = GovernanceController.parameter(request, "source", SOURCE);
        Optional<String> type = GovernanceController.parameter(request, "type", TYPE);
        Optional<String> nativeId = GovernanceController.parameter(request, "nativeId", NATIVE_ID);
        if (type.isPresent() != nativeId.isPresent() || type.isPresent() && source.isEmpty()) {
            throw new InvalidRequestException("type and nativeId go together, and with a source");
        }
        return new Query(source, GovernanceController.parameter(request, "system", SYSTEM), GovernanceController.parameter(request, "passwordExpiry", EXPIRY),
                GovernanceController.parameter(request, "accountExpiry", EXPIRY), GovernanceController.parameter(request, "persistent", PERSISTENT),
                type.map(t -> new Subject(t, nativeId.orElseThrow())),
                GovernanceController.parameter(request, "list", LIST).filter("missing"::equals).map(l -> Which.MISSING).orElse(Which.CREDENTIALS));
    }

    /** What was asked, from closed sets; of an object, only that it was one. */
    private static Payload.Builder asked(Query query) {
        Payload.Builder payload = Payload.builder().put("list", query.list() == Which.MISSING ? "missing" : "credentials")
                .put("oneObject", query.subject().isPresent());
        query.system().ifPresent(v -> payload.put("system", v));
        query.passwordExpiry().ifPresent(v -> payload.put("accountKeyExpiry", v));
        query.accountExpiry().ifPresent(v -> payload.put("accountExpiry", v));
        query.persistent().ifPresent(v -> payload.put("persistent", v));
        return payload;
    }

    private Optional<Position> position(String cursor, String view, Instant now) {
        if (cursor == null) {
            return Optional.empty();
        }
        try {
            return Optional.of(cursors.decode(cursor, CURSOR_SOURCE, view, now));
        } catch (InvalidCursorException e) {
            throw new InvalidRequestException(e.getMessage());
        }
    }
}
