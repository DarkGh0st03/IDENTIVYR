package io.identivyr.app.core.remediation;

import io.identivyr.app.core.remediation.ChangePath.Answer;
import io.identivyr.app.core.remediation.ChangePath.Before;
import io.identivyr.app.core.remediation.ChangePath.Operation;
import io.identivyr.app.core.remediation.ChangePath.Previous;
import io.identivyr.app.core.remediation.ChangePath.Seen;
import io.identivyr.app.core.remediation.ChangePath.Verdict;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.time.Instant;
import java.time.OffsetDateTime;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.TreeSet;
import java.util.UUID;
import javax.sql.DataSource;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

/**
 * The changes of RoleBindings that the governance history shows (V9), each with what the operations of remediation (V10)
 * prove about it (FR-097). One read-only database snapshot; it stores nothing, and evaluates no access.
 */
public final class ObservedChanges {

    private static final JsonMapper JSON = JsonMapper.builder().build();

    /** {@code before} is what was last known of the finding, whatever happened since; an evaluation that could not tell is passed over. */
    private static final String CHANGES = """
            SELECT c.evaluation_sequence, c.finding_key, c.change, c.object_source, c.object_id, c.document, n.evaluated_at,
                   b.change AS before_change, b.document AS before_document, b.evaluation_sequence AS before_sequence
              FROM (SELECT * FROM governance_finding_event e
                     WHERE e.rule = 'G03' AND e.object_type = 'k8s.role-binding'
                       AND e.change IN ('OPENED', 'CHANGED', 'CLOSED_COMPLIANT', 'CLOSED_ABSENT')%s
                     ORDER BY e.evaluation_sequence DESC, e.finding_key COLLATE "C" LIMIT ?) c
              JOIN governance_evaluation n USING (evaluation_sequence)
              LEFT JOIN LATERAL (SELECT x.evaluation_sequence, x.change, x.document FROM governance_finding_event x
                                  WHERE x.finding_key = c.finding_key AND x.evaluation_sequence < c.evaluation_sequence
                                    AND x.change <> 'NOT_VERIFIABLE' ORDER BY x.evaluation_sequence DESC LIMIT 1) b ON true
             ORDER BY c.evaluation_sequence DESC, c.finding_key COLLATE "C"
            """;
    private static final String PREVIOUS = """
            SELECT p.document, p.rules_version = n.rules_version AND p.declarations_digest = n.declarations_digest
                   AND p.projection_configuration_digest = n.projection_configuration_digest AS comparable
              FROM governance_evaluation n JOIN governance_evaluation p ON p.evaluation_sequence = n.evaluation_sequence - 1
             WHERE n.evaluation_sequence = ?
            """;

    /** The last change of the page before. */
    public record After(long sequence, String finding) {
    }

    /**
     * The last evaluation: how far this list reaches.
     *
     * @param clustersNotEvaluable where changes may be missing, because not every binding could be judged; null if not recorded
     */
    public record Latest(long sequence, String evaluatedAt, List<String> clustersNotEvaluable) {
    }

    /** @param operation its number, if the answer is about one */
    public record Path(String verdict, String reason, String operation, String madeBy) {
    }

    /**
     * @param comparedWith the evaluation that shows how it was before; null if none does
     * @param after the change is not older than this: the discovery that last saw the binding as it was began then. Null if
     *        not known. An evaluation is no such limit, because it can use an older discovery
     * @param evaluatedAt the change is not younger than this
     */
    public record Change(String finding, long evaluation, String change, String source, String uid, String namespace, String name,
            Long comparedWith, String after, String evaluatedAt, Path path) {
    }

    /** {@code next} is empty on the last page. */
    public record Page(Optional<Latest> latest, List<Change> changes, Optional<After> next) {
    }

    private record Row(long sequence, String finding, String change, String source, String uid, JsonNode document, String at,
            Long beforeSequence, String beforeChange, JsonNode before) {
    }

    private record Judged(boolean comparable, JsonNode document) {
    }

    private final DataSource dataSource;

    public ObservedChanges(DataSource dataSource) {
        this.dataSource = Objects.requireNonNull(dataSource, "data source");
    }

    /** Newest first. The history is only added to, so a listing that continues misses and repeats nothing. */
    public Page read(Optional<String> finding, Optional<After> after, int limit) {
        try (Connection c = dataSource.getConnection()) {
            c.setAutoCommit(false);
            try {
                try (Statement s = c.createStatement()) {
                    s.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY");
                }
                List<Row> rows = rows(c, finding, after, limit + 1);
                boolean more = rows.size() > limit;
                List<Row> page = more ? rows.subList(0, limit) : rows;
                return new Page(latest(c), changes(c, page),
                        more ? Optional.of(new After(page.getLast().sequence(), page.getLast().finding())) : Optional.empty());
            } finally {
                c.rollback();
                c.setAutoCommit(true);
            }
        } catch (SQLException e) {
            throw new RemediationStoreUnavailableException(e);
        }
    }

    private static List<Row> rows(Connection c, Optional<String> finding, Optional<After> after, int limit) throws SQLException {
        String where = (finding.isPresent() ? " AND e.finding_key = ?" : "") + (after.isPresent()
                ? " AND (e.evaluation_sequence < ? OR e.evaluation_sequence = ? AND e.finding_key COLLATE \"C\" > ?)" : "");
        List<Row> rows = new ArrayList<>();
        try (PreparedStatement s = c.prepareStatement(CHANGES.formatted(where))) {
            int i = 1;
            if (finding.isPresent()) {
                s.setString(i++, finding.get());
            }
            if (after.isPresent()) {
                s.setLong(i++, after.get().sequence());
                s.setLong(i++, after.get().sequence());
                s.setString(i++, after.get().finding());
            }
            s.setInt(i, limit);
            try (ResultSet r = s.executeQuery()) {
                while (r.next()) {
                    String before = r.getString("before_document");
                    rows.add(new Row(r.getLong("evaluation_sequence"), r.getString("finding_key"), r.getString("change"),
                            r.getString("object_source"), r.getString("object_id"), JSON.readTree(r.getString("document")), time(r, "evaluated_at"),
                            r.getObject("before_sequence", Long.class), r.getString("before_change"), before == null ? null : JSON.readTree(before)));
                }
            }
        }
        return rows;
    }

    private static List<Change> changes(Connection c, List<Row> rows) throws SQLException {
        Map<List<String>, List<Operation>> operations = operations(c, rows);
        Map<Long, Optional<Judged>> previous = new HashMap<>();
        List<Change> out = new ArrayList<>();
        for (Row r : rows) {
            Answer answer;
            Long comparedWith = r.beforeSequence();
            Optional<Instant> after = r.before() == null ? Optional.empty() : seenAt(r.before());
            if (r.change().equals("CLOSED_ABSENT")) {
                answer = ChangePath.absent(operations.getOrDefault(List.of(r.source(), r.uid()), List.of()), after.orElseThrow(), Instant.parse(r.at()));
            } else {
                // Only a finding that is open leaves an event at every evaluation.
                Optional<Before> before = r.before() == null ? Optional.empty() : Optional.of(new Before(seen(r.beforeChange(), r.before()),
                        r.beforeChange().equals("CLOSED_COMPLIANT") && r.beforeSequence() < r.sequence() - 1));
                if (!previous.containsKey(r.sequence())) {
                    previous.put(r.sequence(), previous(c, r.sequence()));
                }
                answer = ChangePath.present(before, seen(r.change(), r.document()), previous.get(r.sequence())
                        .map(p -> new Previous(p.comparable(), complete(p.document(), r.source()))));
                if (answer.reason().equals("created-or-changed")) {
                    comparedWith = r.sequence() - 1;
                    after = Optional.empty();
                }
            }
            if (answer.verdict() == Verdict.NOT_DETERMINABLE && !r.change().equals("CLOSED_ABSENT")) {
                comparedWith = null;
                after = Optional.empty();
            }
            // A finding that closes was shown before, so one of the two has the names.
            JsonNode observed = (r.document().has("detail") ? r.document() : r.before()).at("/detail/observed");
            out.add(new Change(r.finding(), r.sequence(), r.change(), r.source(), r.uid(), observed.path("namespace").asString(),
                    observed.path("name").asString(), comparedWith, after.map(Instant::toString).orElse(null), r.at(),
                    new Path(answer.verdict().name(), answer.reason(), answer.operation().map(UUID::toString).orElse(null),
                            answer.verdict() == Verdict.OUTSIDE_REMEDIATION ? "NOT_OBSERVED" : null)));
        }
        return out;
    }

    /** When the core heard of the start of the discovery that last saw the binding. */
    private static Optional<Instant> seenAt(JsonNode document) {
        return document.path("evidence").valueStream().filter(e -> e.path("role").asString().equals("binding"))
                .map(e -> Instant.parse(e.at("/observed/since").asString())).findFirst();
    }

    /** The evidence that the rule judged. It has the same form whether the binding was found as approved or not. */
    private static Seen seen(String change, JsonNode document) {
        TreeSet<String> subjects = new TreeSet<>();
        String role = null;
        for (JsonNode e : document.path("evidence")) {
            JsonNode values = e.path("values");
            switch (e.path("role").asString()) {
                case "binding" -> role = JSON.writeValueAsString(List.of(values.get("role-kind"), values.get("role-name")));
                case "subject" -> subjects.add(JSON.writeValueAsString(List.of(values.get("kind"), values.get("namespace"), values.get("name"))));
                default -> { }
            }
        }
        boolean absent = change.equals("CLOSED_ABSENT");
        if (role == null && !absent) {
            throw new IllegalStateException("a stored finding has no evidence of its binding");
        }
        return new Seen(absent, role, subjects);
    }

    private static Optional<Judged> previous(Connection c, long sequence) throws SQLException {
        try (PreparedStatement s = c.prepareStatement(PREVIOUS)) {
            s.setLong(1, sequence);
            try (ResultSet r = s.executeQuery()) {
                return r.next() ? Optional.of(new Judged(r.getBoolean("comparable"), JSON.readTree(r.getString("document"))))
                        : Optional.empty();
            }
        }
    }

    /** Whether G03 judged every binding of the source. An evaluation that did not record it did not say so. */
    private static boolean complete(JsonNode evaluation, String source) {
        return evaluation.path("controls").valueStream().anyMatch(x -> x.path("rule").asString().equals("G03")
                && x.path("source").asString().equals(source) && x.path("evaluable").asBoolean());
    }

    private static Map<List<String>, List<Operation>> operations(Connection c, List<Row> rows) throws SQLException {
        List<Row> gone = rows.stream().filter(r -> r.change().equals("CLOSED_ABSENT")).toList();
        return gone.isEmpty() ? Map.of() : JdbcRemediationStore.operations(c, gone.stream().map(Row::source).toList(), gone.stream().map(Row::uid).toList());
    }

    private static Optional<Latest> latest(Connection c) throws SQLException {
        try (PreparedStatement s = c.prepareStatement("SELECT evaluation_sequence, evaluated_at, document FROM governance_evaluation "
                + "ORDER BY evaluation_sequence DESC LIMIT 1"); ResultSet r = s.executeQuery()) {
            if (!r.next()) {
                return Optional.empty();
            }
            JsonNode controls = JSON.readTree(r.getString("document")).path("controls");
            return Optional.of(new Latest(r.getLong("evaluation_sequence"), time(r, "evaluated_at"), controls.isMissingNode() ? null
                    : controls.valueStream().filter(x -> x.path("rule").asString().equals("G03") && !x.path("evaluable").asBoolean())
                            .map(x -> x.path("source").asString()).sorted().toList()));
        }
    }

    private static String time(ResultSet r, String column) throws SQLException {
        OffsetDateTime at = r.getObject(column, OffsetDateTime.class);
        return at == null ? null : at.toInstant().toString();
    }
}
