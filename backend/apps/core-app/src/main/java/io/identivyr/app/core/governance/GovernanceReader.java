package io.identivyr.app.core.governance;

import io.identivyr.governance.Declarations;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.time.Clock;
import java.time.Instant;
import java.time.OffsetDateTime;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.TreeMap;
import java.util.UUID;
import javax.sql.DataSource;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

/**
 * Reads the governance history (V9) for the API (M3-C). Each view is one read-only database snapshot, so the findings
 * and the evaluation they are shown with belong together. It evaluates nothing.
 */
public final class GovernanceReader {

    /** The events read for the history of one finding, and the objects listed as not evaluable. */
    static final int MAX_HISTORY = 1000;
    static final int MAX_NOT_EVALUABLE = 500;
    /** The events of the ledger that one page of the attempts looks at: there is no index on their type. */
    static final int ATTEMPTS_WINDOW = 25_000;

    private static final JsonMapper JSON = JsonMapper.builder().build();
    private static final String SHOWN = "('OPENED', 'UNCHANGED', 'CHANGED')";
    private static final String RANK = "CASE severity WHEN 'HIGH' THEN 1 WHEN 'MEDIUM' THEN 2 ELSE 3 END";
    /** Every finding that is open has an event in the last evaluation (V9), so the open ones need no search. */
    private static final String OPEN = "(SELECT e.*, true AS open FROM governance_finding_event e WHERE e.evaluation_sequence = "
            + "(SELECT max(evaluation_sequence) FROM governance_evaluation) AND e.change NOT IN ('CLOSED_COMPLIANT', 'CLOSED_ABSENT'))";

    /** The history cannot be read. The message has no content of it. */
    public static final class GovernanceUnavailableException extends RuntimeException {

        GovernanceUnavailableException(SQLException cause) {
            super("the governance history cannot be read: SQL state " + cause.getSQLState(), cause);
        }

        GovernanceUnavailableException(String why) {
            super("the governance history cannot be read: " + why);
        }
    }

    public enum State { OPEN, CLOSED, ALL }

    /** How an attempt to evaluate ended. */
    public enum AttemptState {
        RECORDED,
        REFUSED,
        FAILED,
        /** It began, and that is all that is known: it is still running, or it was stopped. */
        OUTCOME_NOT_RECORDED
    }

    /** Empty means any. */
    public record Filter(Optional<String> rule, Optional<String> severity, State state, Optional<String> source) {
    }

    /** The last finding of the page before. */
    public record After(int rank, String id) {
    }

    /** The last evaluation: what every view starts with, and the epochs it was made on. */
    public record Latest(long sequence, Map<String, Object> header, Map<String, String> epochs) {
    }

    /** {@code next} is empty on the last page. */
    public record Page(Optional<Latest> latest, List<Map<String, Object>> findings, Optional<After> next) {
    }

    /** {@code body} is empty if there is no such finding. */
    public record View(Optional<Latest> latest, Optional<Map<String, Object>> body) {
    }

    /** Evaluations, newest first. {@code latest} is empty if nothing was ever evaluated, {@code next} on the last page. */
    public record Evaluations(Optional<Long> latest, List<Map<String, Object>> evaluations, Optional<Long> next) {
    }

    /** One recorded evaluation. {@code next} is the place of the last event of the page, empty on the last page. */
    public record Past(Latest evaluation, Map<String, Object> body, int events, Optional<Integer> next) {
    }

    /** The evaluation is there, but it was recorded without the outcome of its controls: it can never be shown whole. */
    public static final class OlderEvaluationException extends RuntimeException {

        OlderEvaluationException() {
            super("the evaluation was recorded by an older build");
        }
    }

    /**
     * Attempts to evaluate, newest first. {@code next} is where the search goes on, empty when it reached the beginning of
     * the ledger: a page can have fewer attempts than asked, or none, and still have a next one.
     */
    public record Attempts(List<Map<String, Object>> attempts, Optional<Long> next) {
    }

    private interface Query<T> {
        T run(Connection connection) throws SQLException;
    }

    private final DataSource dataSource;
    private final Clock clock;
    private final int window;

    public GovernanceReader(DataSource dataSource, Clock clock) {
        this(dataSource, clock, ATTEMPTS_WINDOW);
    }

    GovernanceReader(DataSource dataSource, Clock clock, int window) {
        this.dataSource = Objects.requireNonNull(dataSource, "data source");
        this.clock = Objects.requireNonNull(clock, "clock");
        this.window = window;
    }

    private <T> T read(Query<T> query) {
        try (Connection c = dataSource.getConnection()) {
            c.setAutoCommit(false);
            try {
                try (Statement s = c.createStatement()) {
                    s.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY");
                }
                return query.run(c);
            } finally {
                c.rollback();
                c.setAutoCommit(true);
            }
        } catch (SQLException e) {
            throw new GovernanceUnavailableException(e);
        }
    }

    // --- The findings ---------------------------------------------------------------------------------------

    /** Ordered by severity, then id. The caller checks that the evaluation is still the one a continued listing began with. */
    public Page findings(Filter filter, Optional<After> after, int limit) {
        return read(c -> {
            Optional<Latest> latest = latest(c).map(Row::latest);
            List<Map<String, Object>> out = new ArrayList<>();
            List<After> positions = new ArrayList<>();
            StringBuilder where = new StringBuilder("true");
            List<Object> values = new ArrayList<>();
            filter.rule().ifPresent(v -> condition(where, values, "rule = ?", v));
            filter.severity().ifPresent(v -> condition(where, values, "severity = ?", v));
            filter.source().ifPresent(v -> condition(where, values, "object_source = ?", v));
            if (filter.state() == State.CLOSED) {
                where.append(" AND NOT open");
            }
            after.ifPresent(a -> {
                condition(where, values, "(" + RANK + ", finding_key COLLATE \"C\") > (?, ?)", a.rank());
                values.add(a.id());
            });
            values.add(limit + 1);
            try (PreparedStatement s = c.prepareStatement(withTimes("SELECT * FROM "
                    + (filter.state() == State.OPEN ? OPEN : "governance_finding") + " AS f WHERE " + where
                    + " ORDER BY " + RANK + ", finding_key COLLATE \"C\" LIMIT ?"))) {
                bind(s, values);
                try (ResultSet r = s.executeQuery()) {
                    while (r.next()) {
                        out.add(summary(r));
                        positions.add(new After(r.getInt("rank"), r.getString("finding_key")));
                    }
                }
            }
            boolean more = out.size() > limit;
            return new Page(latest, more ? out.subList(0, limit) : out, more ? Optional.of(positions.get(limit - 1)) : Optional.empty());
        });
    }

    private static void condition(StringBuilder where, List<Object> values, String sql, Object value) {
        where.append(" AND ").append(sql);
        values.add(value);
    }

    private static void bind(PreparedStatement s, List<Object> values) throws SQLException {
        for (int i = 0; i < values.size(); i++) {
            s.setObject(i + 1, values.get(i));
        }
    }

    /** Adds to the chosen findings what was last seen of each, and the times. */
    private static String withTimes(String chosen) {
        return "SELECT f.*, " + RANK + " AS rank, s.evaluation_sequence AS shown_sequence, s.document AS shown_document, "
                + "(SELECT evaluated_at FROM governance_evaluation WHERE evaluation_sequence = s.evaluation_sequence) AS shown_at, "
                + "(SELECT evaluated_at FROM governance_evaluation WHERE evaluation_sequence = f.opened_sequence) AS opened_at, "
                + "(SELECT evaluated_at FROM governance_evaluation WHERE evaluation_sequence = f.evaluation_sequence) AS changed_at, "
                + "EXISTS (SELECT 1 FROM governance_finding_event o WHERE o.finding_key = f.finding_key "
                + "AND o.evaluation_sequence < f.opened_sequence) AS reopened "
                + "FROM (" + chosen + ") AS f CROSS JOIN LATERAL (SELECT x.evaluation_sequence, x.document FROM governance_finding_event x "
                + "WHERE x.finding_key = f.finding_key AND x.change IN " + SHOWN + " ORDER BY x.evaluation_sequence DESC LIMIT 1) AS s "
                + "ORDER BY rank, f.finding_key COLLATE \"C\"";
    }

    private Map<String, Object> summary(ResultSet r) throws SQLException {
        JsonNode shown = JSON.readTree(r.getString("shown_document"));
        JsonNode detail = shown.path("detail");
        // A binding that is not there has no observation: its name is the approved one.
        JsonNode observed = detail.path(detail.has("expected") ? "expected" : "observed");
        boolean open = r.getBoolean("open");
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", r.getString("finding_key"));
        m.put("rule", r.getString("rule"));
        m.put("severity", r.getString("severity"));
        m.put("state", open ? "OPEN" : "CLOSED");
        m.put("change", r.getString("change"));
        m.put("reopened", r.getBoolean("reopened"));
        Map<String, Object> object = new LinkedHashMap<>();
        object.put("source", r.getString("object_source"));
        object.put("type", r.getString("object_type"));
        object.put("nativeId", r.getString("object_id"));
        m.put("object", object);
        m.put("related", detail.has("policy") ? pair(r.getString("object_source"), detail)
                : detail.has("axis") ? axis(detail)
                : present(detail.path("group")));
        m.put("kind", present(detail.path("kind")));
        m.put("problem", present(detail.path("problem")));
        m.put("namespace", present(observed.path("namespace")));
        // Of a row of a PostgreSQL server the finding has a name of its own, like the one of an approval.
        m.put("name", present((detail.has("name") ? detail : observed).path("name")));
        m.put("openedAt", time(r, "opened_at"));
        m.put("lastShownAt", time(r, "shown_at"));
        m.put("changedAt", time(r, "changed_at"));
        // Of the last evaluation, not of the last one that saw it: an exception can be withdrawn meanwhile.
        m.put("exception", exception(JSON.readTree(r.getString("document")).path("exception")));
        return m;
    }

    /** The pair of groups of a finding of G07: without it two findings about one person would look the same. */
    private static Map<String, Object> pair(String people, JsonNode detail) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("source", people);
        m.put("type", Declarations.INCOMPATIBLE_GROUPS);
        m.put("nativeId", detail.get("policy").asString());
        return m;
    }

    /** The axis of a finding of G10: without it two findings about one account would look the same. */
    private static Map<String, Object> axis(JsonNode detail) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("source", "governance");
        m.put("type", "credential-axis");
        m.put("nativeId", detail.get("axis").asString().toLowerCase(java.util.Locale.ROOT).replace('_', '-'));
        return m;
    }

    private static JsonNode present(JsonNode node) {
        return node.isMissingNode() || node.isNull() ? null : node;
    }

    private Map<String, Object> exception(JsonNode acceptance) {
        if (present(acceptance) == null) {
            return null;
        }
        Map<String, Object> m = new LinkedHashMap<>();
        for (String field : List.of("reason", "approvedBy", "expiresAt")) {
            m.put(field, acceptance.get(field));
        }
        // Its last instant is excluded (ADR-051 §8).
        m.put("expired", !clock.instant().isBefore(Instant.parse(acceptance.get("expiresAt").asString())));
        return m;
    }

    // --- One finding ----------------------------------------------------------------------------------------

    public View finding(String id) {
        return read(c -> {
            Optional<Latest> latest = latest(c).map(Row::latest);
            Map<String, Object> finding;
            try (PreparedStatement s = c.prepareStatement(withTimes("SELECT * FROM governance_finding WHERE finding_key = ?"))) {
                s.setString(1, id);
                try (ResultSet r = s.executeQuery()) {
                    if (!r.next()) {
                        return new View(latest, Optional.empty());
                    }
                    finding = summary(r);
                    finding.put("condition", r.getString("condition"));
                    finding.put("shown", event(r.getLong("shown_sequence"), time(r, "shown_at"), null, r.getString("shown_document")));
                    finding.put("latest", r.getLong("evaluation_sequence") == r.getLong("shown_sequence") ? null
                            : event(r.getLong("evaluation_sequence"), time(r, "changed_at"), r.getString("change"), r.getString("document")));
                }
            }
            Map<String, Object> body = new LinkedHashMap<>();
            body.put("finding", finding);
            history(c, id, body);
            return new View(latest, Optional.of(body));
        });
    }

    private static Map<String, Object> event(long sequence, String at, String change, String document) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("sequence", sequence);
        m.put("evaluatedAt", at);
        if (change != null) {
            m.put("change", change);
        }
        JSON.readTree(document).properties().stream().filter(p -> !p.getKey().equals("exception")).forEach(p -> m.put(p.getKey(), p.getValue()));
        return m;
    }

    /** Newest first. Evaluations in a row that say the same are one entry. */
    private static void history(Connection c, String id, Map<String, Object> body) throws SQLException {
        List<Map<String, Object>> entries = new ArrayList<>();
        List<Object> same = null;
        long previous = 0;
        int read = 0;
        try (PreparedStatement s = c.prepareStatement("SELECT f.evaluation_sequence, f.change, f.severity, f.condition, e.evaluated_at, "
                + "(f.document::json -> 'exception')::text AS exception FROM governance_finding_event f JOIN governance_evaluation e "
                + "USING (evaluation_sequence) WHERE f.finding_key = ? ORDER BY f.evaluation_sequence DESC LIMIT ?")) {
            s.setString(1, id);
            s.setInt(2, MAX_HISTORY + 1);
            try (ResultSet r = s.executeQuery()) {
                while (r.next() && ++read <= MAX_HISTORY) {
                    String exception = r.getString("exception");
                    JsonNode accepted = exception == null ? null : present(JSON.readTree(exception));
                    List<Object> now = java.util.Arrays.asList(r.getString("change"), r.getString("severity"), r.getString("condition"), accepted);
                    long sequence = r.getLong("evaluation_sequence");
                    Map<String, Object> at = new LinkedHashMap<>();
                    at.put("sequence", sequence);
                    at.put("evaluatedAt", time(r, "evaluated_at"));
                    if (now.equals(same) && sequence == previous - 1) {
                        Map<String, Object> entry = entries.getLast();
                        entry.put("evaluations", (Integer) entry.get("evaluations") + 1);
                        entry.put("from", at);
                    } else {
                        Map<String, Object> entry = new LinkedHashMap<>();
                        entry.put("change", now.get(0));
                        entry.put("severity", now.get(1));
                        entry.put("exception", accepted);
                        entry.put("evaluations", 1);
                        entry.put("from", at);
                        entry.put("to", at);
                        entries.add(entry);
                    }
                    same = now;
                    previous = sequence;
                }
            }
        }
        body.put("history", entries);
        body.put("historyComplete", read <= MAX_HISTORY);
    }

    // --- The last evaluation ----------------------------------------------------------------------------------

    private record Row(Latest latest, JsonNode document, Map<String, Object> details) {
    }

    private static final String COLUMNS = "SELECT evaluation_sequence, evaluation_id, evaluated_at, recorded_at, rules_version, "
            + "declarations_id, declarations_version, declarations_digest, document, open_count, event_count, ledger_event_id "
            + "FROM governance_evaluation ";

    private static Optional<Row> latest(Connection c) throws SQLException {
        try (PreparedStatement s = c.prepareStatement(COLUMNS + "ORDER BY evaluation_sequence DESC LIMIT 1"); ResultSet r = s.executeQuery()) {
            if (!r.next()) {
                return Optional.empty();
            }
            JsonNode document = JSON.readTree(r.getString("document"));
            if (!document.has("controls")) {
                throw new GovernanceUnavailableException("the last evaluation was recorded by an older build");
            }
            return Optional.of(row(r, document));
        }
    }

    private static Row row(ResultSet r, JsonNode document) throws SQLException {
        Map<String, String> epochs = new TreeMap<>();
        document.get("epochs").properties().forEach(p -> epochs.put(p.getKey(), p.getValue().asString()));
        Map<String, Object> header = new LinkedHashMap<>();
        header.put("sequence", r.getLong("evaluation_sequence"));
        header.put("evaluatedAt", time(r, "evaluated_at"));
        header.put("controls", document.get("controls").size());
        header.put("controlsNotEvaluable", (int) document.get("controls").valueStream().filter(x -> !x.get("evaluable").asBoolean()).count());
        header.put("controlsDisabled", (int) document.get("controls").valueStream().filter(x -> !enabled(x)).count());
        header.put("objectsNotEvaluable", notEvaluable(document));
        header.put("openFindings", r.getInt("open_count"));
        Map<String, Object> details = new LinkedHashMap<>();
        details.put("id", r.getObject("evaluation_id", UUID.class).toString());
        details.put("recordedAt", time(r, "recorded_at"));
        details.put("rulesVersion", r.getString("rules_version"));
        details.put("declarations", declarations(r));
        details.put("epochs", epochs);
        details.put("ledgerEventId", r.getObject("ledger_event_id", UUID.class).toString());
        details.put("runsInProgress", document.get("runsInProgress"));
        return new Row(new Latest(r.getLong("evaluation_sequence"), header, epochs), document, details);
    }

    private static Map<String, Object> declarations(ResultSet r) throws SQLException {
        Map<String, Object> declarations = new LinkedHashMap<>();
        declarations.put("id", r.getString("declarations_id"));
        declarations.put("version", r.getInt("declarations_version"));
        declarations.put("digest", r.getString("declarations_digest"));
        return declarations;
    }

    /** An evaluation says it only of a control whose rule was disabled (FR-078). */
    private static boolean enabled(JsonNode control) {
        return !control.has("enabled") || control.get("enabled").asBoolean();
    }

    /** {@code body} has {@code details}, to be added to the header, and the controls. Never empty; without an evaluation, nothing in it. */
    public View latestEvaluation() {
        return read(c -> {
            Map<String, Object> body = new LinkedHashMap<>();
            Optional<Row> row = latest(c);
            if (row.isEmpty()) {
                body.put("controls", List.of());
                body.put("notEvaluable", List.of());
                body.put("notEvaluableComplete", true);
                return new View(Optional.empty(), Optional.of(body));
            }
            whole(c, row.get(), body);
            return new View(Optional.of(row.get().latest()), Optional.of(body));
        });
    }

    /** Adds the details to the header, and the controls and the objects that could not be evaluated to {@code body}. */
    private static void whole(Connection c, Row row, Map<String, Object> body) throws SQLException {
        long sequence = row.latest().sequence();
        Map<String, Integer> changes = new TreeMap<>();
        Map<List<String>, String> blind = new LinkedHashMap<>();
        try (PreparedStatement s = c.prepareStatement("SELECT change, count(*) FROM governance_finding_event "
                + "WHERE evaluation_sequence = ? GROUP BY change")) {
            s.setLong(1, sequence);
            try (ResultSet r = s.executeQuery()) {
                while (r.next()) {
                    changes.put(r.getString(1), r.getInt(2));
                }
            }
        }
        try (PreparedStatement s = c.prepareStatement("SELECT object_id, object_source, finding_key FROM governance_finding_event "
                + "WHERE evaluation_sequence = ? AND rule = 'G05' AND change IN " + SHOWN)) {
            s.setLong(1, sequence);
            try (ResultSet r = s.executeQuery()) {
                while (r.next()) {
                    blind.put(List.of(r.getString(1), r.getString(2)), r.getString(3));
                }
            }
        }
        JsonNode document = row.document();
        Map<String, Object> header = row.latest().header();
        header.putAll(row.details());
        header.put("changes", changes);
        List<Map<String, Object>> controls = new ArrayList<>();
        for (JsonNode control : document.get("controls")) {
            String rule = control.get("rule").asString();
            String source = control.get("source").asString();
            Map<String, Object> outcomes = new TreeMap<>();
            document.get("assessments").valueStream().filter(a -> a.get("rule").asString().equals(rule)
                    && a.get("source").asString().equals(source)).forEach(a -> outcomes.put(a.get("outcome").asString(), a.get("count")));
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("rule", rule);
            m.put("source", source);
            m.put("evaluable", control.get("evaluable"));
            m.put("enabled", enabled(control));
            m.put("finding", blind.get(List.of(rule, source)));
            m.put("outcomes", outcomes);
            controls.add(m);
        }
        JsonNode notEvaluable = document.get("notEvaluable");
        body.put("controls", controls);
        body.put("notEvaluable", notEvaluable.valueStream().limit(MAX_NOT_EVALUABLE).toList());
        body.put("notEvaluableComplete", notEvaluable.size() <= MAX_NOT_EVALUABLE && notEvaluable.size() == notEvaluable(document));
    }

    /** How many answers were not given. The list may have fewer entries: one of G07 can stand for several pairs of groups. */
    private static int notEvaluable(JsonNode document) {
        return document.get("assessments").valueStream().filter(a -> a.get("outcome").asString().equals("NOT_EVALUABLE"))
                .mapToInt(a -> a.get("count").asInt()).sum();
    }

    // --- Who answers for the non-human identities (UIR-003) -----------------------------------------------------

    /** Empty means any. {@code declared}: whether the declarations name an owner or a person. {@code name}: a part of it. */
    public record OwnersFilter(Optional<String> source, Optional<String> type, Optional<String> outcome, Optional<Boolean> declared,
            Optional<String> name) {
    }

    /**
     * The register that the last evaluation able to save one saved.
     *
     * @param evaluation of the register, which is not always the last one
     * @param attempt the newest one that came after the last evaluation and was not recorded: its state and its reason
     * @param attemptsKnown whether everything that came after the last evaluation was looked at
     * @param matching how many entries have what the filter asks
     */
    public record Owners(Latest evaluation, Map<String, Object> sources, Optional<Map<String, Object>> attempt, boolean attemptsKnown, int matching,
            List<Map<String, Object>> entries, Optional<Integer> next) {
    }

    /** {@code latest} is empty if nothing was ever evaluated, {@code owners} if no evaluation saved a register. */
    public record OwnersPage(Optional<Latest> latest, Optional<Owners> owners) {
    }

    /** @param after the place of the last entry of the page before, or 0 */
    public OwnersPage owners(OwnersFilter filter, int after, int limit) {
        return read(c -> {
            Optional<Row> last = latest(c);
            Optional<SavedOwners.Saved> saved = SavedOwners.read(c, filter, after, limit);
            if (last.isEmpty() || saved.isEmpty()) {
                return new OwnersPage(last.map(Row::latest), Optional.empty());
            }
            Latest of = last.get().latest();
            if (of.sequence() != saved.get().sequence()) {
                try (PreparedStatement s = c.prepareStatement(COLUMNS + "WHERE evaluation_sequence = ?")) {
                    s.setLong(1, saved.get().sequence());
                    try (ResultSet r = s.executeQuery()) {
                        r.next();
                        of = withDetails(row(r, JSON.readTree(r.getString("document"))));
                    }
                }
            } else {
                of = withDetails(last.get());
            }
            Attempts later = after(c, UUID.fromString((String) last.get().details().get("ledgerEventId")));
            return new OwnersPage(last.map(Row::latest), Optional.of(new Owners(of, object(saved.get().document()),
                    later.attempts().stream().findFirst(), !later.attempts().isEmpty() || later.next().isEmpty(), saved.get().matching(),
                    saved.get().entries().stream().map(GovernanceReader::object).toList(), saved.get().next())));
        });
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> object(String document) {
        return JSON.readValue(document, LinkedHashMap.class);
    }

    private static Latest withDetails(Row row) {
        Map<String, Object> all = new LinkedHashMap<>(row.latest().header());
        all.putAll(row.details());
        return new Latest(row.latest().sequence(), all, row.latest().epochs());
    }

    /** The newest attempt recorded in the ledger after this event. {@code next} is there if the beginning was too far to look at. */
    private Attempts after(Connection c, UUID event) throws SQLException {
        long recorded;
        try (PreparedStatement s = c.prepareStatement("SELECT sequence FROM ledger_event WHERE event_id = ?")) {
            s.setObject(1, event);
            try (ResultSet r = s.executeQuery()) {
                if (!r.next()) {
                    throw new SQLException("an evaluation of the history is not in the ledger", "XX001");
                }
                recorded = r.getLong(1);
            }
        }
        return attempts(c, ledgerEnd(c) + 1, recorded + 1, 1);
    }

    // --- The evaluations of before (FR-103) -------------------------------------------------------------------

    /**
     * Newest first, those before {@code before}. The history only grows, by one number at a time, so a page never depends
     * on what was recorded after the listing began. One that has no controls is listed as not readable, without counts:
     * a zero would say that everything was evaluated.
     */
    public Evaluations evaluations(Optional<Long> before, int limit) {
        return read(c -> {
            Optional<Long> latest = last(c);
            List<Map<String, Object>> out = new ArrayList<>();
            // The documents are large: json_to_record reads each one once, and "->" would read it whole every time.
            try (PreparedStatement s = c.prepareStatement("SELECT e.*, d.controls IS NOT NULL AS readable, "
                    + "json_array_length(d.controls) AS controls, "
                    + "CASE WHEN d.controls IS NOT NULL THEN (SELECT count(*) FROM json_array_elements(d.controls) x "
                    + "WHERE NOT (x ->> 'evaluable')::boolean) END AS not_evaluable, "
                    + "CASE WHEN d.controls IS NOT NULL THEN (SELECT count(*) FROM json_array_elements(d.controls) x "
                    + "WHERE NOT coalesce((x ->> 'enabled')::boolean, true)) END AS disabled, "
                    + "CASE WHEN d.controls IS NOT NULL THEN (SELECT coalesce(sum((x ->> 'count')::integer), 0)::integer FROM json_array_elements(d.assessments) x "
                    + "WHERE x ->> 'outcome' = 'NOT_EVALUABLE') END AS objects "
                    + "FROM (" + COLUMNS + "WHERE evaluation_sequence < ? ORDER BY evaluation_sequence DESC LIMIT ?) AS e "
                    + "CROSS JOIN LATERAL json_to_record(e.document::json) AS d(controls json, assessments json) "
                    + "ORDER BY e.evaluation_sequence DESC")) {
                s.setLong(1, before.orElse(Long.MAX_VALUE));
                s.setInt(2, limit + 1);
                try (ResultSet r = s.executeQuery()) {
                    while (r.next()) {
                        Map<String, Object> m = new LinkedHashMap<>();
                        long sequence = r.getLong("evaluation_sequence");
                        m.put("sequence", sequence);
                        m.put("latest", latest.orElseThrow() == sequence);
                        m.put("id", r.getObject("evaluation_id", UUID.class).toString());
                        m.put("evaluatedAt", time(r, "evaluated_at"));
                        m.put("recordedAt", time(r, "recorded_at"));
                        m.put("rulesVersion", r.getString("rules_version"));
                        m.put("declarations", declarations(r));
                        m.put("openFindings", r.getInt("open_count"));
                        m.put("events", r.getInt("event_count"));
                        m.put("readable", r.getBoolean("readable"));
                        m.put("controls", r.getObject("controls"));
                        m.put("controlsNotEvaluable", r.getObject("not_evaluable"));
                        m.put("controlsDisabled", r.getObject("disabled"));
                        m.put("objectsNotEvaluable", r.getObject("objects"));
                        out.add(m);
                    }
                }
            }
            if (out.size() <= limit) {
                return new Evaluations(latest, out, Optional.empty());
            }
            return new Evaluations(latest, out.subList(0, limit), Optional.of((Long) out.get(limit - 1).get("sequence")));
        });
    }

    // --- The attempts (FR-103) -------------------------------------------------------------------------------

    private record Attempt(long position, String id, String startedAt) {
    }

    /** @param before the position in the ledger where the page before stopped */
    public Attempts attempts(Optional<Long> before, int limit) {
        return read(c -> attempts(c, before.isPresent() ? before.get() : ledgerEnd(c) + 1, 1, limit));
    }

    /** Those that began from {@code first} on and before {@code end}, in the events that one page looks at. */
    private Attempts attempts(Connection c, long end, long first, int limit) throws SQLException {
        long begin = Math.max(first, end - window);
        List<Attempt> started = new ArrayList<>();
        try (PreparedStatement s = c.prepareStatement("SELECT sequence, target_id, occurred_at FROM ledger_event WHERE sequence >= ? "
                + "AND sequence < ? AND event_type = ? ORDER BY sequence DESC LIMIT ?")) {
            s.setLong(1, begin);
            s.setLong(2, end);
            s.setString(3, GovernanceAttempts.STARTED);
            s.setInt(4, limit + 1);
            try (ResultSet r = s.executeQuery()) {
                while (r.next()) {
                    started.add(new Attempt(r.getLong("sequence"), r.getString("target_id"), time(r, "occurred_at")));
                }
            }
        }
        Optional<Long> next = begin > first ? Optional.of(begin) : Optional.empty();
        if (started.size() > limit) {
            started = started.subList(0, limit);
            next = Optional.of(started.getLast().position());
        }
        Map<String, Map<String, Object>> ends = ends(c, started);
        return new Attempts(started.stream().map(a -> {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("id", a.id());
            m.put("startedAt", a.startedAt());
            m.putAll(ends.getOrDefault(a.id(), end(AttemptState.OUTCOME_NOT_RECORDED, null, null, null, null)));
            return m;
        }).toList(), next);
    }

    private static long ledgerEnd(Connection c) throws SQLException {
        try (Statement s = c.createStatement(); ResultSet r = s.executeQuery("SELECT last_sequence FROM ledger_head")) {
            r.next();
            return r.getLong(1);
        }
    }

    private static Map<String, Object> end(AttemptState state, String endedAt, String reason, Map<String, Object> declarations, Long evaluation) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("state", state.name());
        m.put("endedAt", endedAt);
        m.put("reason", reason);
        m.put("declarations", declarations);
        m.put("evaluation", evaluation);
        return m;
    }

    /** How each attempt ended, by its identifier; nothing for one whose end was not recorded. */
    private static Map<String, Map<String, Object>> ends(Connection c, List<Attempt> attempts) throws SQLException {
        Map<String, Map<String, Object>> out = new HashMap<>();
        try (PreparedStatement s = c.prepareStatement("SELECT l.target_id, l.event_type, l.occurred_at, l.payload, e.evaluation_sequence, "
                + "e.declarations_version, e.declarations_digest FROM ledger_event l "
                + "LEFT JOIN governance_evaluation e ON e.ledger_event_id = l.event_id "
                + "WHERE l.event_id = ANY (?) AND l.target_type = ? AND l.event_type IN (?, ?, ?)")) {
            s.setArray(1, c.createArrayOf("uuid", attempts.stream().map(a -> GovernanceAttempts.endOf(UUID.fromString(a.id()))).toArray()));
            s.setString(2, GovernanceAttempts.TARGET);
            s.setString(3, GovernanceHistory.EVENT_TYPE);
            s.setString(4, GovernanceAttempts.REFUSED);
            s.setString(5, GovernanceAttempts.FAILED);
            try (ResultSet r = s.executeQuery()) {
                while (r.next()) {
                    String type = r.getString("event_type");
                    String at = time(r, "occurred_at");
                    Map<String, Object> end;
                    if (type.equals(GovernanceHistory.EVENT_TYPE)) {
                        if (r.getString("declarations_digest") == null) {
                            throw new SQLException("an evaluation of the ledger is not in the history", "XX001");
                        }
                        end = end(AttemptState.RECORDED, at, null, declared(r.getInt("declarations_version"), r.getString("declarations_digest")),
                                r.getLong("evaluation_sequence"));
                    } else {
                        JsonNode payload = JSON.readTree(r.getString("payload"));
                        end = end(type.equals(GovernanceAttempts.REFUSED) ? AttemptState.REFUSED : AttemptState.FAILED, at,
                                payload.get("reason").asString(), payload.has("declarations_digest") ? declared(
                                        payload.get("declarations_version").asInt(), payload.get("declarations_digest").asString()) : null, null);
                    }
                    out.put(r.getString("target_id"), end);
                }
            }
        }
        return out;
    }

    private static Map<String, Object> declared(int version, String digest) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("version", version);
        m.put("digest", digest);
        return m;
    }

    private static Optional<Long> last(Connection c) throws SQLException {
        try (Statement s = c.createStatement(); ResultSet r = s.executeQuery("SELECT max(evaluation_sequence) FROM governance_evaluation")) {
            r.next();
            return Optional.ofNullable(r.getObject(1, Long.class));
        }
    }

    /**
     * One evaluation as {@link #latestEvaluation} shows the last one, which one is the last, and what it said of each finding,
     * in the order recorded. Empty if there is no such evaluation.
     *
     * @throws OlderEvaluationException if it was recorded without controls
     */
    public Optional<Past> evaluation(long sequence, int afterEvent, int limit) {
        return read(c -> {
            Row row;
            int events;
            try (PreparedStatement s = c.prepareStatement(COLUMNS + "WHERE evaluation_sequence = ?")) {
                s.setLong(1, sequence);
                try (ResultSet r = s.executeQuery()) {
                    if (!r.next()) {
                        return Optional.empty();
                    }
                    JsonNode document = JSON.readTree(r.getString("document"));
                    if (!document.has("controls")) {
                        throw new OlderEvaluationException();
                    }
                    row = row(r, document);
                    events = r.getInt("event_count");
                }
            }
            long last = last(c).orElseThrow();
            Map<String, Object> body = new LinkedHashMap<>();
            whole(c, row, body);
            row.latest().header().put("latest", last == sequence);
            row.latest().header().put("latestSequence", last);
            row.latest().header().put("events", events);
            List<Map<String, Object>> page = new ArrayList<>();
            try (PreparedStatement s = c.prepareStatement("SELECT * FROM governance_finding_event WHERE evaluation_sequence = ? "
                    + "AND ordinal > ? ORDER BY ordinal LIMIT ?")) {
                s.setLong(1, sequence);
                s.setInt(2, afterEvent);
                s.setInt(3, limit);
                try (ResultSet r = s.executeQuery()) {
                    while (r.next()) {
                        page.add(recorded(r));
                    }
                }
            }
            body.put("events", page);
            // The places go from 1 to the number of events, without gaps (V9).
            int reached = afterEvent + page.size();
            return Optional.of(new Past(row.latest(), body, page.size(), reached < events ? Optional.of(reached) : Optional.empty()));
        });
    }

    /** As it was recorded. The exception has no {@code expired}: it was valid then, and says nothing about today. */
    private static Map<String, Object> recorded(ResultSet r) throws SQLException {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("finding", r.getString("finding_key"));
        m.put("rule", r.getString("rule"));
        m.put("severity", r.getString("severity"));
        m.put("change", r.getString("change"));
        m.put("openedSequence", r.getLong("opened_sequence"));
        Map<String, Object> object = new LinkedHashMap<>();
        object.put("source", r.getString("object_source"));
        object.put("type", r.getString("object_type"));
        object.put("nativeId", r.getString("object_id"));
        m.put("object", object);
        m.put("condition", r.getString("condition"));
        JSON.readTree(r.getString("document")).properties().forEach(p -> m.put(p.getKey(), p.getValue()));
        return m;
    }

    private static String time(ResultSet r, String column) throws SQLException {
        return r.getObject(column, OffsetDateTime.class).toInstant().toString();
    }
}
