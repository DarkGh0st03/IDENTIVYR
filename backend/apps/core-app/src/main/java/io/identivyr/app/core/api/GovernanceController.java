package io.identivyr.app.core.api;

import io.identivyr.app.core.audit.AdminAuditRecorder;
import io.identivyr.app.core.governance.GovernanceReader;
import io.identivyr.app.core.governance.GovernanceReader.After;
import io.identivyr.app.core.governance.GovernanceReader.Evaluations;
import io.identivyr.app.core.governance.GovernanceReader.Filter;
import io.identivyr.app.core.governance.GovernanceReader.Latest;
import io.identivyr.app.core.governance.GovernanceReader.OlderEvaluationException;
import io.identivyr.app.core.governance.GovernanceReader.Page;
import io.identivyr.app.core.governance.GovernanceReader.Past;
import io.identivyr.app.core.governance.GovernanceReader.State;
import io.identivyr.app.core.governance.GovernanceReader.View;
import io.identivyr.app.core.projection.JdbcCurrentStateProjection;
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
import java.util.TreeSet;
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
 * The read-only view of the governance findings for platform administrators (M3-C, ADR-051). Every endpoint is a GET,
 * needs the {@code platform-admin} role, and records {@code admin.governance.read} before answering (fail closed). It
 * evaluates nothing and changes nothing.
 *
 * <p>Every answer begins with the last evaluation: how many controls and objects could not be evaluated, and which
 * sources changed since. It is {@code null} if there was none: a list without findings is never an answer by itself.
 *
 * <p>A listing continues with a signed cursor bound to its filters. It is refused with {@code 409} once another
 * evaluation was recorded, so one listing never mixes two. The listing of the evaluations themselves, and of the events of
 * one of them (FR-103), goes on instead: what is recorded never changes and is never before what was already listed. These
 * two say which evaluation is the last, so that an old one is not taken for the present.
 */
@RestController
public class GovernanceController {

    public static final String FINDINGS_PATH = "/api/v1/admin/governance/findings";
    public static final String FINDING_PATH = "/api/v1/admin/governance/findings/{id}";
    public static final String FINDING_MATCHER = "/api/v1/admin/governance/findings/*";
    public static final String LATEST_EVALUATION_PATH = "/api/v1/admin/governance/evaluations/latest";

    public static final String EVALUATIONS_PATH = "/api/v1/admin/governance/evaluations";
    public static final String EVALUATION_PATH = "/api/v1/admin/governance/evaluations/{sequence}";
    public static final String EVALUATION_MATCHER = "/api/v1/admin/governance/evaluations/*";

    static final String EVENT_TYPE = "admin.governance.read";
    static final int DEFAULT_LIMIT = 50;
    static final int MAX_LIMIT = 200;
    private static final String CURSOR_SOURCE = "governance";
    private static final Set<String> PARAMETERS = Set.of("rule", "severity", "state", "source", "limit", "cursor");
    private static final Set<String> PAGE_PARAMETERS = Set.of("limit", "cursor");
    /** The history never changes, so a listing of it is not bound to the last evaluation. */
    private static final String HISTORY = "history";
    private static final Pattern SEQUENCE = Pattern.compile("[1-9][0-9]{0,17}");
    private static final Pattern RULE = Pattern.compile("G0[1-5]");
    private static final Pattern SEVERITY = Pattern.compile("HIGH|MEDIUM|LOW");
    private static final Pattern STATE = Pattern.compile("open|closed|all");
    private static final Pattern SOURCE = Pattern.compile("[a-z][a-z0-9-]{0,62}");
    private static final Pattern ID = Pattern.compile("G0[1-5]:[0-9a-f]{64}");

    private final GovernanceReader governance;
    private final JdbcCurrentStateProjection projection;
    private final ProjectionCursor cursors;
    private final AdminAuditRecorder audit;
    private final Clock clock;

    public GovernanceController(GovernanceReader governance, JdbcCurrentStateProjection projection, ProjectionCursor cursors,
            AdminAuditRecorder audit, Clock clock) {
        this.governance = governance;
        this.projection = projection;
        this.cursors = cursors;
        this.audit = audit;
        this.clock = clock;
    }

    @GetMapping(FINDINGS_PATH)
    public ResponseEntity<Map<String, Object>> findings(@AuthenticationPrincipal Jwt token, HttpServletRequest request) {
        parameters(request, PARAMETERS);
        String state = parameter(request, "state", STATE).orElse("open");
        Filter filter = new Filter(parameter(request, "rule", RULE), parameter(request, "severity", SEVERITY),
                State.valueOf(state.toUpperCase(java.util.Locale.ROOT)), parameter(request, "source", SOURCE));
        int limit = limit(request.getParameter("limit"));
        // No value of a filter can contain the separator.
        String view = String.join("|", "findings", filter.rule().orElse(""), filter.severity().orElse(""), state, filter.source().orElse(""));
        Optional<Position> position = position(request.getParameter("cursor"), view);
        Page page = governance.findings(filter, position.map(p -> new After(Integer.parseInt(p.after().get(0)), p.after().get(1))), limit);
        Target target = new Target("governance", "findings");
        String sequence = page.latest().map(l -> Long.toString(l.sequence())).orElse("none");
        if (position.isPresent() && !position.get().epoch().equals(sequence)) {
            audit.recordFailure(token, EVENT_TYPE, target, Payload.builder().put("view", "findings")
                    .put("result", "another-evaluation").build(), request);
            return ResponseEntity.status(HttpStatus.CONFLICT).build();
        }
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("evaluation", header(page.latest()));
        body.put("findings", page.findings());
        Instant began = position.map(Position::evaluatedAt).orElseGet(clock::instant);
        body.put("next", page.next().map(a -> cursors.encode(new Position(began, CURSOR_SOURCE, view, sequence,
                List.of(Integer.toString(a.rank()), a.id())))).orElse(null));
        success(token, target, "findings", page.findings().size(), page.latest(), request);
        return ResponseEntity.ok(body);
    }

    @GetMapping(FINDING_PATH)
    public ResponseEntity<Map<String, Object>> finding(@PathVariable String id, @AuthenticationPrincipal Jwt token, HttpServletRequest request) {
        parameters(request, Set.of());
        if (!ID.matcher(id).matches()) {
            throw new InvalidRequestException("invalid finding");
        }
        Target target = new Target("governance_finding", id);
        View view = governance.finding(id);
        if (view.body().isEmpty()) {
            audit.recordFailure(token, EVENT_TYPE, target, Payload.builder().put("view", "finding").put("result", "unknown-finding")
                    .build(), request);
            return ResponseEntity.notFound().build();
        }
        return answer(token, target, "finding", view, request);
    }

    @GetMapping(LATEST_EVALUATION_PATH)
    public ResponseEntity<Map<String, Object>> latestEvaluation(@AuthenticationPrincipal Jwt token, HttpServletRequest request) {
        parameters(request, Set.of());
        return answer(token, new Target("governance", "latest-evaluation"), "latest-evaluation", governance.latestEvaluation(), request);
    }

    @GetMapping(EVALUATIONS_PATH)
    public ResponseEntity<Map<String, Object>> evaluations(@RequestParam(value = "limit", required = false) String limit,
            @RequestParam(value = "cursor", required = false) String cursor, @AuthenticationPrincipal Jwt token, HttpServletRequest request) {
        parameters(request, PAGE_PARAMETERS);
        int size = limit(limit);
        Optional<Position> position = position(cursor, "evaluations");
        Evaluations page = governance.evaluations(position.map(p -> Long.parseLong(p.after().getFirst())), size);
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("latestSequence", page.latest().orElse(null));
        body.put("evaluations", page.evaluations());
        body.put("next", next(position, "evaluations", page.next()));
        audit.recordSuccess(token, EVENT_TYPE, new Target("governance", "evaluations"), Payload.builder().put("view", "evaluations")
                .put("returned", page.evaluations().size()).put("evaluation", page.latest().orElse(0L)).build(), request);
        return ResponseEntity.ok(body);
    }

    @GetMapping(EVALUATION_PATH)
    public ResponseEntity<Map<String, Object>> evaluation(@PathVariable String sequence, @RequestParam(value = "limit", required = false) String limit,
            @RequestParam(value = "cursor", required = false) String cursor, @AuthenticationPrincipal Jwt token, HttpServletRequest request) {
        parameters(request, PAGE_PARAMETERS);
        if (!SEQUENCE.matcher(sequence).matches()) {
            throw new InvalidRequestException("invalid evaluation");
        }
        int size = limit(limit);
        String view = "evaluation|" + sequence;
        Optional<Position> position = position(cursor, view);
        Target target = new Target("governance_evaluation", sequence);
        Optional<Past> found;
        try {
            found = governance.evaluation(Long.parseLong(sequence), position.map(p -> Integer.parseInt(p.after().getFirst())).orElse(0), size);
        } catch (OlderEvaluationException e) {
            return refused(token, target, "recorded-by-an-older-build", HttpStatus.UNPROCESSABLE_CONTENT, request);
        }
        if (found.isEmpty()) {
            return refused(token, target, "unknown-evaluation", HttpStatus.NOT_FOUND, request);
        }
        Past past = found.get();
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("evaluation", header(Optional.of(past.evaluation())));
        body.putAll(past.body());
        body.put("next", next(position, view, past.next()));
        success(token, target, "evaluation", past.events(), Optional.of(past.evaluation()), request);
        return ResponseEntity.ok(body);
    }

    private ResponseEntity<Map<String, Object>> refused(Jwt token, Target target, String result, HttpStatus status, HttpServletRequest request) {
        audit.recordFailure(token, EVENT_TYPE, target, Payload.builder().put("view", "evaluation").put("result", result).build(), request);
        return ResponseEntity.status(status).build();
    }

    private String next(Optional<Position> position, String view, Optional<? extends Number> after) {
        Instant began = position.map(Position::evaluatedAt).orElseGet(clock::instant);
        return after.map(a -> cursors.encode(new Position(began, CURSOR_SOURCE, view, HISTORY, List.of(a.toString())))).orElse(null);
    }

    private ResponseEntity<Map<String, Object>> answer(Jwt token, Target target, String name, View view, HttpServletRequest request) {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("evaluation", header(view.latest()));
        body.putAll(view.body().orElseThrow());
        success(token, target, name, 1, view.latest(), request);
        return ResponseEntity.ok(body);
    }

    /** Read after the history: a source that changes in between is reported as changed, never the opposite. */
    private Map<String, Object> header(Optional<Latest> latest) {
        if (latest.isEmpty()) {
            return null;
        }
        Map<String, String> before = latest.get().epochs();
        Map<String, String> now = projection.read(session -> session.context().epochs());
        Set<String> changed = new TreeSet<>(before.keySet());
        changed.addAll(now.keySet());
        changed.removeIf(s -> before.containsKey(s) && before.get(s).equals(now.get(s)));
        Map<String, Object> header = new LinkedHashMap<>(latest.get().header());
        header.put("sourcesChangedSince", changed);
        return header;
    }

    private void success(Jwt token, Target target, String view, int returned, Optional<Latest> latest, HttpServletRequest request) {
        audit.recordSuccess(token, EVENT_TYPE, target, Payload.builder().put("view", view).put("returned", returned)
                .put("evaluation", latest.map(Latest::sequence).orElse(0L)).build(), request);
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

    /** A filter that is misspelt or given twice would answer another question than the one asked. */
    private static void parameters(HttpServletRequest request, Set<String> known) {
        request.getParameterMap().forEach((name, values) -> {
            if (!known.contains(name) || values.length != 1) {
                throw new InvalidRequestException("unknown or repeated parameter");
            }
        });
    }

    private static Optional<String> parameter(HttpServletRequest request, String name, Pattern valid) {
        String value = request.getParameter(name);
        if (value != null && !valid.matcher(value).matches()) {
            throw new InvalidRequestException("invalid " + name);
        }
        return Optional.ofNullable(value);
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
