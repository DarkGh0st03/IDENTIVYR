package io.identivyr.app.core.remediation;

import io.identivyr.app.core.persistence.JdbcLedger;
import io.identivyr.app.core.remediation.ChangePath.Operation;
import io.identivyr.app.core.remediation.Remediation.AccessReview;
import io.identivyr.app.core.remediation.Remediation.Answered;
import io.identivyr.app.core.remediation.Remediation.Conclusion;
import io.identivyr.app.core.remediation.Remediation.Event;
import io.identivyr.app.core.remediation.Remediation.Reported;
import io.identivyr.app.core.remediation.Remediation.State;
import io.identivyr.approval.RoleBindingDeletion;
import io.identivyr.evidence.LedgerEvent;
import io.identivyr.evidence.LedgerEventDraft;
import io.identivyr.remediation.AccessQuestion;
import io.identivyr.remediation.RolePermissions;
import io.identivyr.remediation.RolePermissions.Answer;
import io.identivyr.remediation.RolePermissions.Gap;
import java.nio.charset.StandardCharsets;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.time.Clock;
import java.time.Instant;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.stream.Collectors;
import javax.sql.DataSource;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

/**
 * The remediations in the platform database (V10). Every step is one transaction that writes the ledger event, the
 * remediation's event and, at the end, its closing. The database refuses a step out of order, so two processes that follow
 * the same remediation cannot both record it: the second changes nothing.
 */
final class JdbcRemediationStore {

    /** A step to record. {@code event}: its ledger event. */
    record Step(State state, Conclusion conclusion, Reported reported, String detail, String evidence, LedgerEventDraft event) {
    }

    private static final String UNIQUE_VIOLATION = "23505";
    private static final String OPERATIONS = """
            SELECT r.source_system, r.binding_uid, r.operation_id, r.proposed_at, bool_or(e.attempt IS NOT NULL) AS attempted,
                   min(e.reported_at) FILTER (WHERE e.attempt_outcome = 'APPLIED') AS applied_at, max(e.conclusion) AS conclusion,
                   coalesce(bool_or(e.evidence::jsonb #>> '{conditions,bindingAbsent}' = 'VIOLATED'), false) AS contradicted
              FROM remediation r JOIN remediation_event e USING (operation_id)
             WHERE (r.source_system, r.binding_uid) IN (SELECT * FROM unnest(?::text[], ?::text[]))
             GROUP BY r.operation_id ORDER BY r.proposed_at, r.operation_id
            """;
    private static final JsonMapper JSON = JsonMapper.builder().build();

    private final DataSource dataSource;
    private final JdbcLedger ledger;

    JdbcRemediationStore(DataSource dataSource, JdbcLedger ledger) {
        this.dataSource = dataSource;
        this.ledger = ledger;
    }

    /**
     * Stores a proposal with its ledger event.
     *
     * @param deadline until when the authorization of the request holds, checked last
     * @return the ledger event; empty if the binding already has an open remediation
     */
    Optional<LedgerEvent> create(RoleBindingDeletion document, String condition, String impact, RolePermissions permissions,
            String rulesDigest, UUID observationRun, LedgerEventDraft event, Instant deadline, Clock clock) {
        return transaction(c -> {
            try (PreparedStatement s = c.prepareStatement("INSERT INTO remediation (operation_id, finding_key, finding_condition, "
                    + "source_system, binding_uid, document, digest, impact, requester, questions, question_gaps, rules_digest, "
                    + "observation_run, proposed_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT (source_system, "
                    + "binding_uid) WHERE closed_at IS NULL DO NOTHING")) {
                s.setObject(1, document.operationId());
                s.setString(2, document.finding());
                s.setString(3, condition);
                s.setString(4, document.source());
                s.setString(5, document.uid());
                s.setString(6, new String(document.canonicalBytes(), StandardCharsets.UTF_8));
                s.setString(7, document.digest());
                s.setString(8, impact);
                s.setString(9, document.requester());
                s.setString(10, JSON.writeValueAsString(permissions.questions().stream()
                        .map(q -> List.of(q.apiGroup(), q.resource(), q.subresource(), q.verb(), q.name())).toList()));
                s.setArray(11, c.createArrayOf("text", permissions.gaps().stream().map(Enum::name).sorted().toArray()));
                s.setString(12, rulesDigest);
                s.setObject(13, observationRun);
                s.setObject(14, utc(event.occurredAt()));
                if (s.executeUpdate() == 0) {
                    return Optional.<LedgerEvent>empty();
                }
            }
            LedgerEvent recorded = append(c, document.operationId(), 1,
                    new Step(State.PROPOSED, null, Reported.NOTHING, null, null, event));
            if (!clock.instant().isBefore(deadline)) {
                throw new RemediationRefused(RemediationRefused.Reason.DECISION_EXPIRED);
            }
            return Optional.of(recorded);
        });
    }

    /** Records the step after {@code last}; false if another process has recorded one meanwhile. */
    boolean record(UUID operation, Event last, Step step) {
        try {
            transaction(c -> append(c, operation, last.number() + 1, step));
            return true;
        } catch (RemediationStoreUnavailableException e) {
            if (e.getCause() instanceof SQLException sql && UNIQUE_VIOLATION.equals(sql.getSQLState())) {
                return false;
            }
            throw e;
        }
    }

    private LedgerEvent append(Connection c, UUID operation, int number, Step step) throws SQLException {
        LedgerEvent event = ledger.appendWithin(c, step.event());
        try (PreparedStatement s = c.prepareStatement("INSERT INTO remediation_event (operation_id, number, state, conclusion, "
                + "authority_state, attempt, attempt_outcome, reported_at, detail, evidence, occurred_at, ledger_event_id) "
                + "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)")) {
            s.setObject(1, operation);
            s.setInt(2, number);
            s.setString(3, step.state().name());
            s.setString(4, step.conclusion() == null ? null : step.conclusion().name());
            s.setString(5, step.reported().authorityState());
            s.setObject(6, step.reported().attempt());
            s.setString(7, step.reported().outcome());
            s.setObject(8, step.reported().reportedAt() == null ? null : utc(step.reported().reportedAt()));
            s.setString(9, step.detail());
            s.setString(10, step.evidence());
            s.setObject(11, utc(event.occurredAt()));
            s.setObject(12, event.eventId());
            s.executeUpdate();
        }
        if (step.state() == State.CLOSED) {
            try (PreparedStatement s = c.prepareStatement("UPDATE remediation SET closed_at = ? WHERE operation_id = ?")) {
                s.setObject(1, utc(event.occurredAt()));
                s.setObject(2, operation);
                s.executeUpdate();
            }
        }
        return event;
    }

    /** Stores the cluster's answers with their ledger event; false if there are some already: the first ones stay. */
    boolean review(UUID operation, AccessReview review, LedgerEventDraft event) {
        return transaction(c -> {
            try (PreparedStatement s = c.prepareStatement("INSERT INTO remediation_access_review (operation_id, answers, asked_at, "
                    + "finished_at, received_at, delivered_by) VALUES (?, ?, ?, ?, ?, ?) ON CONFLICT (operation_id) DO NOTHING")) {
                s.setObject(1, operation);
                s.setString(2, JSON.writeValueAsString(review.answers().stream()
                        .map(a -> List.of(a.answer().name(), a.times())).toList()));
                s.setObject(3, utc(review.askedAt()));
                s.setObject(4, utc(review.finishedAt()));
                s.setObject(5, utc(review.receivedAt()));
                s.setString(6, review.deliveredBy());
                if (s.executeUpdate() == 0) {
                    return false;
                }
            }
            ledger.appendWithin(c, event);
            return true;
        });
    }

    Optional<Remediation> find(UUID operation) {
        return read("WHERE r.operation_id = ?", s -> s.setObject(1, operation)).stream().findFirst();
    }

    /** Oldest first. */
    List<Remediation> open() {
        return read("WHERE r.closed_at IS NULL ORDER BY r.proposed_at, r.operation_id", s -> { });
    }

    /** The latest, newest first. */
    List<Remediation> latest(int limit) {
        return read("ORDER BY r.proposed_at DESC, r.operation_id LIMIT ?", s -> s.setInt(1, limit));
    }

    // ----------------------------------------------------------------------------------------------------------

    @FunctionalInterface
    private interface Work<T> {
        T run(Connection c) throws SQLException;
    }

    @FunctionalInterface
    private interface Binding {
        void bind(PreparedStatement s) throws SQLException;
    }

    private <T> T transaction(Work<T> work) {
        try (Connection c = dataSource.getConnection()) {
            c.setAutoCommit(false);
            try {
                T result = work.run(c);
                c.commit();
                return result;
            } catch (SQLException | RuntimeException e) {
                try {
                    c.rollback();
                } catch (SQLException e2) {
                    e.addSuppressed(e2);
                }
                throw e;
            }
        } catch (SQLException e) {
            throw new RemediationStoreUnavailableException(e);
        }
    }

    /** The events are read in the same statement: a remediation is never seen between two of its states. */
    private List<Remediation> read(String condition, Binding binding) {
        String sql = "SELECT r.*, a.answers, a.asked_at, a.finished_at, a.received_at, a.delivered_by, "
                + "(SELECT json_agg(json_build_array(e.number, e.state, e.conclusion, e.authority_state, e.attempt, e.attempt_outcome, "
                + "extract(epoch FROM e.reported_at)::text, e.detail, e.evidence, extract(epoch FROM e.occurred_at)::text, "
                + "e.ledger_event_id) ORDER BY e.number) FROM remediation_event e WHERE e.operation_id = r.operation_id)::text AS events "
                + "FROM remediation r LEFT JOIN remediation_access_review a ON a.operation_id = r.operation_id " + condition;
        try (Connection c = dataSource.getConnection(); PreparedStatement s = c.prepareStatement(sql)) {
            binding.bind(s);
            List<Remediation> out = new ArrayList<>();
            try (ResultSet row = s.executeQuery()) {
                while (row.next()) {
                    out.add(map(row));
                }
            }
            return out;
        } catch (SQLException e) {
            throw new RemediationStoreUnavailableException(e);
        }
    }

    private static Remediation map(ResultSet row) throws SQLException {
        List<AccessQuestion> questions = new ArrayList<>();
        for (JsonNode q : JSON.readTree(row.getString("questions")).values()) {
            questions.add(new AccessQuestion(q.get(0).asString(), q.get(1).asString(), q.get(2).asString(), q.get(3).asString(),
                    q.get(4).asString()));
        }
        Set<Gap> gaps = Arrays.stream((Object[]) row.getArray("question_gaps").getArray()).map(g -> Gap.valueOf((String) g))
                .collect(Collectors.toSet());
        List<Event> events = new ArrayList<>();
        for (JsonNode e : JSON.readTree(row.getString("events")).values()) {
            events.add(new Event(e.get(0).asInt(), State.valueOf(text(e, 1)), text(e, 2) == null ? null : Conclusion.valueOf(text(e, 2)),
                    new Reported(text(e, 3), e.get(4).isNull() ? null : e.get(4).asInt(), text(e, 5), epoch(text(e, 6))), text(e, 7),
                    text(e, 8), epoch(text(e, 9)), UUID.fromString(text(e, 10))));
        }
        AccessReview review = null;
        if (row.getString("answers") != null) {
            List<Answered> answers = new ArrayList<>();
            for (JsonNode a : JSON.readTree(row.getString("answers")).values()) {
                answers.add(new Answered(Answer.valueOf(a.get(0).asString()), a.get(1).asInt()));
            }
            review = new AccessReview(answers, instant(row, "asked_at"), instant(row, "finished_at"), instant(row, "received_at"),
                    row.getString("delivered_by"));
        }
        return new Remediation(RoleBindingDeletion.parse(row.getString("document").getBytes(StandardCharsets.UTF_8)),
                row.getString("digest"), row.getString("finding_condition"), row.getString("impact"), new RolePermissions(questions, gaps),
                row.getString("rules_digest"), row.getObject("observation_run", UUID.class), instant(row, "proposed_at"),
                instant(row, "closed_at"), events, review);
    }

    /**
     * What the path did about some bindings, in the caller's transaction. It gives no answer of the cluster.
     *
     * @param uids of the bindings, each at the place of its source
     * @return by source and UID, oldest first
     */
    static Map<List<String>, List<Operation>> operations(Connection c, List<String> sources, List<String> uids) throws SQLException {
        Map<List<String>, List<Operation>> out = new HashMap<>();
        try (PreparedStatement s = c.prepareStatement(OPERATIONS)) {
            s.setArray(1, c.createArrayOf("text", sources.toArray()));
            s.setArray(2, c.createArrayOf("text", uids.toArray()));
            try (ResultSet r = s.executeQuery()) {
                while (r.next()) {
                    String conclusion = r.getString("conclusion");
                    out.computeIfAbsent(List.of(r.getString("source_system"), r.getString("binding_uid")), k -> new ArrayList<>())
                            .add(new Operation(r.getObject("operation_id", UUID.class), instant(r, "proposed_at"), r.getBoolean("attempted"), instant(r, "applied_at"),
                                    r.getBoolean("contradicted"), conclusion == null ? null : Conclusion.valueOf(conclusion)));
                }
            }
        }
        return out;
    }

    private static String text(JsonNode array, int index) {
        return array.get(index).isNull() ? null : array.get(index).asString();
    }

    private static Instant epoch(String seconds) {
        if (seconds == null) {
            return null;
        }
        java.math.BigDecimal value = new java.math.BigDecimal(seconds);
        long whole = value.longValue();
        return Instant.ofEpochSecond(whole, value.subtract(java.math.BigDecimal.valueOf(whole)).movePointRight(9).longValue());
    }

    private static Instant instant(ResultSet row, String column) throws SQLException {
        OffsetDateTime value = row.getObject(column, OffsetDateTime.class);
        return value == null ? null : value.toInstant();
    }

    private static OffsetDateTime utc(Instant value) {
        return OffsetDateTime.ofInstant(value, ZoneOffset.UTC);
    }
}
