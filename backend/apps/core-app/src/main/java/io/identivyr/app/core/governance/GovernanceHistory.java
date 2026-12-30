package io.identivyr.app.core.governance;

import io.identivyr.access.EntityRef;
import io.identivyr.app.core.governance.GovernanceEvaluator.Evaluated;
import io.identivyr.app.core.governance.GovernanceEvaluator.RefusedException;
import io.identivyr.app.core.governance.GovernanceEvaluator.RunInProgress;
import io.identivyr.app.core.persistence.JdbcLedger;
import io.identivyr.evidence.Actor;
import io.identivyr.evidence.LedgerEventDraft;
import io.identivyr.evidence.Outcome;
import io.identivyr.evidence.Payload;
import io.identivyr.evidence.Provenance;
import io.identivyr.evidence.Target;
import io.identivyr.governance.Assessment;
import io.identivyr.governance.Comparison;
import io.identivyr.governance.Comparison.Change;
import io.identivyr.governance.Comparison.Open;
import io.identivyr.governance.Comparison.Transition;
import io.identivyr.governance.Evaluation;
import io.identivyr.governance.Finding;
import io.identivyr.governance.FindingKey;
import io.identivyr.governance.GovernanceRules;
import io.identivyr.governance.GovernanceRules.OpenFinding;
import io.identivyr.governance.Rule;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.time.Instant;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.SortedMap;
import java.util.SortedSet;
import java.util.TreeMap;
import java.util.UUID;
import java.util.function.Supplier;
import javax.sql.DataSource;

/**
 * The append-only history of governance findings (V9, M3-B). One evaluation, its finding events and its ledger event
 * are one transaction: a reader sees all of them or none. The state of a finding is derived from its events.
 */
public final class GovernanceHistory {

    /** Session lock of the one evaluation that may run: "IDVGOVRN" in ASCII. */
    static final long EVALUATION_LOCK = 0x494456474F56524EL;
    static final String EVENT_TYPE = "governance.evaluation_recorded";
    static final Provenance PROVENANCE = new Provenance("identivyr-core", "governance-evaluate");
    private static final int BATCH = 200;

    /**
     * What was recorded. {@code changes} has only the kinds of change that occurred. {@code notPublished} names the
     * sources with a discovery that was received and not published yet: the evaluation knows nothing of it.
     * {@code overBound} names the sources of which something was not judged, and the bounds that were exceeded.
     */
    public record Recorded(long sequence, UUID evaluationId, Instant evaluatedAt, SortedMap<String, Integer> changes, int open,
            List<String> notPublished, SortedMap<String, SortedSet<String>> overBound) {
    }

    private record Event(String key, String change, long opened, String rule, String severity, EntityRef object, String condition,
            String document) {

        boolean open() {
            return !change.startsWith("CLOSED_");
        }
    }

    /** One stored evaluation. The digest covers every column that has a meaning of its own, and every event. */
    private record Stored(long sequence, UUID id, Instant evaluatedAt, String rulesVersion, String declarationsId, int declarationsVersion,
            String declarationsDigest, String projectionDigest, String identityDigest, String document, List<Event> events) {

        String digest() {
            MessageDigest digest;
            try {
                digest = MessageDigest.getInstance("SHA-256");
            } catch (NoSuchAlgorithmException e) {
                throw new IllegalStateException("SHA-256 unavailable", e);
            }
            add(digest, "idv-governance-history/1", sequence, id, evaluatedAt, rulesVersion, declarationsId, declarationsVersion,
                    declarationsDigest, projectionDigest, identityDigest, document, events.size());
            for (Event e : events) {
                add(digest, e.key, e.change, e.opened, e.rule, e.severity, e.object.source(), e.object.type(), e.object.nativeId(),
                        e.condition, e.document);
            }
            return HexFormat.of().formatHex(digest.digest());
        }

        private static void add(MessageDigest digest, Object... values) {
            for (Object v : values) {
                byte[] b = v.toString().getBytes(StandardCharsets.UTF_8);
                digest.update((b.length + ":").getBytes(StandardCharsets.US_ASCII));
                digest.update(b);
            }
        }
    }

    private final DataSource dataSource;
    private final JdbcLedger ledger;
    private final boolean savesOwners;

    public GovernanceHistory(DataSource dataSource) {
        this(dataSource, true);
    }

    /** @param savesOwners {@code false} is what the builds before V17 do, for the tests of an upgrade */
    GovernanceHistory(DataSource dataSource, boolean savesOwners) {
        this.dataSource = dataSource;
        this.savesOwners = savesOwners;
        this.ledger = new JdbcLedger(dataSource);
    }

    /**
     * Evaluates and records, if no other evaluation is running. The lock is taken before the evidence is read, so that
     * evaluations are recorded in the order of what they saw.
     *
     * @throws RefusedException if another evaluation is running, the clock went back, or the last evaluation was altered
     */
    public Recorded record(Supplier<Evaluated> evaluation) throws SQLException {
        return record(UUID.randomUUID(), evaluation);
    }

    /** @param id of the evaluation: that of the attempt which makes it */
    Recorded record(UUID id, Supplier<Evaluated> evaluation) throws SQLException {
        // A lock of the session, not of a transaction: the database ends a transaction that waits too long.
        try (Connection connection = dataSource.getConnection()) {
            if (!lock(connection, "SELECT pg_try_advisory_lock(?)")) {
                throw new RefusedException("another-evaluation-is-running");
            }
            try {
                Evaluated evaluated = evaluation.get();
                connection.setAutoCommit(false);
                try {
                    Recorded recorded = record(connection, id, evaluated);
                    connection.commit();
                    return recorded;
                } catch (SQLException | RuntimeException e) {
                    connection.rollback();
                    throw e;
                } finally {
                    connection.setAutoCommit(true);
                }
            } finally {
                lock(connection, "SELECT pg_advisory_unlock(?)");
            }
        }
    }

    private static boolean lock(Connection connection, String sql) throws SQLException {
        try (PreparedStatement s = connection.prepareStatement(sql)) {
            s.setLong(1, EVALUATION_LOCK);
            try (ResultSet r = s.executeQuery()) {
                return r.next() && r.getBoolean(1);
            }
        }
    }

    private Recorded record(Connection connection, UUID id, Evaluated judged) throws SQLException {
        Stored last = last(connection);
        List<Event> before = last == null ? List.of() : last.events.stream().filter(Event::open).toList();
        // Before the document is written: it counts every outcome, also the one that only an open finding asks for.
        Evaluation now = GovernanceRules.withWithdrawn(judged.declarations(), judged.evaluation(),
                before.stream().map(e -> new OpenFinding(new FindingKey(e.key), e.object)).toList());
        Evaluated evaluated = new Evaluated(judged.declarations(), now, judged.identityConfigurationDigest(), judged.inProgress(),
                judged.overBound(), judged.owners());
        Instant evaluatedAt = now.evaluatedAt().truncatedTo(ChronoUnit.MICROS);
        if (last != null && evaluatedAt.isBefore(last.evaluatedAt)) {
            throw new RefusedException("clock-is-behind-the-last-evaluation");
        }
        long sequence = last == null ? 1 : last.sequence + 1;
        List<Event> events = events(sequence, before, last == null ? evaluatedAt : last.evaluatedAt, evaluated);
        Stored stored = new Stored(sequence, id, evaluatedAt, now.rulesVersion(), now.declarationsId(),
                now.declarationsVersion(), now.declarationsDigest(), now.projectionConfigurationDigest(),
                evaluated.identityConfigurationDigest(), GovernanceDocuments.write(GovernanceDocuments.evaluation(evaluated)), events);
        SortedMap<String, Integer> changes = new TreeMap<>();
        events.forEach(e -> changes.merge(e.change, 1, Integer::sum));
        int open = (int) events.stream().filter(Event::open).count();

        LedgerEventDraft event = ledgerEvent(stored, changes, open);
        insert(connection, stored, open, event.eventId());
        // In the same transaction: a register is never of another evaluation than the findings, and one that fails leaves the old one.
        if (savesOwners) {
            SavedOwners.replace(connection, sequence, evaluated.owners());
        }
        // Last: the ledger lock is held only for the commit.
        ledger.appendWithin(connection, event);
        return new Recorded(sequence, stored.id, evaluatedAt, changes, open, evaluated.inProgress().stream()
                .filter(r -> r.status().equals("COMPLETING")).map(RunInProgress::source).toList(), judged.overBound());
    }

    private static List<Event> events(long sequence, List<Event> before, Instant previous, Evaluated evaluated) {
        Evaluation now = evaluated.evaluation();
        Map<String, Event> open = new HashMap<>();
        before.forEach(e -> open.put(e.key, e));
        Map<FindingKey, Finding> findings = new HashMap<>();
        now.findings().forEach(f -> findings.put(f.key(), f));
        Map<FindingKey, Assessment> assessments = new HashMap<>();
        now.assessments().forEach(a -> assessments.put(a.key(), a));
        List<Event> out = new ArrayList<>();
        for (Transition t : Comparison.compare(previous, before.stream().map(e -> new Open(new FindingKey(e.key), e.condition)).toList(), now)) {
            Event b = open.get(t.key().value());
            Finding f = findings.get(t.key());
            String change = t.change() == Change.NEW ? "OPENED" : t.change().name();
            if (f != null) {
                out.add(new Event(f.key().value(), change, b == null ? sequence : b.opened, f.rule().name(), f.severity().name(), f.object(),
                        f.condition(), GovernanceDocuments.write(GovernanceDocuments.shown(f))));
            } else {
                // It keeps what is known of it, so that it can still be found by rule, severity and object.
                Assessment a = assessments.get(t.key());
                Map<String, Object> document = a == null
                        ? GovernanceDocuments.notEvaluated(evaluated.declarations().enabled(Rule.valueOf(b.rule))) : GovernanceDocuments.notShown(a);
                if (t.change() == Change.NOT_VERIFIABLE) {
                    // Open and unseen: the exception may have been withdrawn since it was last shown.
                    document = GovernanceDocuments.withException(document,
                            evaluated.declarations().acceptance(t.key(), b.condition, now.evaluatedAt()));
                }
                out.add(new Event(b.key, change, b.opened, b.rule, b.severity, b.object, b.condition, GovernanceDocuments.write(document)));
            }
        }
        return out;
    }

    private static LedgerEventDraft ledgerEvent(Stored s, SortedMap<String, Integer> changes, int open) {
        Payload.Builder counts = Payload.builder();
        changes.forEach((change, count) -> counts.put(change.toLowerCase(java.util.Locale.ROOT), count));
        return LedgerEventDraft.evidence(EVENT_TYPE).eventId(GovernanceAttempts.endOf(s.id))
                .actor(Actor.system("identivyr-core")).correlationId(s.id.toString()).provenance(PROVENANCE).target(new Target(GovernanceAttempts.TARGET, s.id.toString())).outcome(Outcome.SUCCESS)
                .payload(Payload.builder().put("sequence", s.sequence).put("content_digest", s.digest())
                        .put("declarations_digest", s.declarationsDigest).put("rules_version", s.rulesVersion)
                        .put("open", open).put("changes", counts.build()).build())
                .build();
    }

    private static void insert(Connection connection, Stored e, int open, UUID ledgerEvent) throws SQLException {
        try (PreparedStatement s = connection.prepareStatement("INSERT INTO governance_evaluation (evaluation_sequence, evaluation_id, "
                + "evaluated_at, rules_version, declarations_id, declarations_version, declarations_digest, "
                + "projection_configuration_digest, identity_configuration_digest, document, event_count, open_count, content_digest, "
                + "ledger_event_id) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)")) {
            int i = 1;
            s.setLong(i++, e.sequence);
            s.setObject(i++, e.id);
            s.setObject(i++, OffsetDateTime.ofInstant(e.evaluatedAt, ZoneOffset.UTC));
            s.setString(i++, e.rulesVersion);
            s.setString(i++, e.declarationsId);
            s.setInt(i++, e.declarationsVersion);
            s.setString(i++, e.declarationsDigest);
            s.setString(i++, e.projectionDigest);
            s.setString(i++, e.identityDigest);
            s.setString(i++, e.document);
            s.setInt(i++, e.events.size());
            s.setInt(i++, open);
            s.setString(i++, e.digest());
            s.setObject(i, ledgerEvent);
            s.executeUpdate();
        }
        try (PreparedStatement s = connection.prepareStatement("INSERT INTO governance_finding_event (evaluation_sequence, ordinal, finding_key, "
                + "change, opened_sequence, rule, severity, object_source, object_type, object_id, condition, document) "
                + "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)")) {
            int ordinal = 0;
            for (Event f : e.events) {
                int i = 1;
                s.setLong(i++, e.sequence);
                s.setInt(i++, ++ordinal);
                s.setString(i++, f.key);
                s.setString(i++, f.change);
                s.setLong(i++, f.opened);
                s.setString(i++, f.rule);
                s.setString(i++, f.severity);
                s.setString(i++, f.object.source());
                s.setString(i++, f.object.type());
                s.setString(i++, f.object.nativeId());
                s.setString(i++, f.condition);
                s.setString(i, f.document);
                s.addBatch();
                if (ordinal % BATCH == 0) {
                    s.executeBatch();
                }
            }
            s.executeBatch();
        }
    }

    /** The last evaluation, checked against its digest: a history that was altered is not continued. Null if there is none. */
    private static Stored last(Connection connection) throws SQLException {
        try (PreparedStatement s = connection.prepareStatement("SELECT evaluation_sequence, evaluation_id, evaluated_at, rules_version, "
                + "declarations_id, declarations_version, declarations_digest, projection_configuration_digest, "
                + "identity_configuration_digest, document, content_digest FROM governance_evaluation "
                + "ORDER BY evaluation_sequence DESC LIMIT 1"); ResultSet r = s.executeQuery()) {
            if (!r.next()) {
                return null;
            }
            long sequence = r.getLong("evaluation_sequence");
            Stored stored = new Stored(sequence, r.getObject("evaluation_id", UUID.class),
                    r.getObject("evaluated_at", OffsetDateTime.class).toInstant(), r.getString("rules_version"), r.getString("declarations_id"),
                    r.getInt("declarations_version"), r.getString("declarations_digest"), r.getString("projection_configuration_digest"),
                    r.getString("identity_configuration_digest"), r.getString("document"), events(connection, sequence));
            if (!stored.digest().equals(r.getString("content_digest"))) {
                throw new RefusedException("last-evaluation-was-altered");
            }
            return stored;
        }
    }

    private static List<Event> events(Connection connection, long sequence) throws SQLException {
        List<Event> out = new ArrayList<>();
        try (PreparedStatement s = connection.prepareStatement("SELECT finding_key, change, opened_sequence, rule, severity, "
                + "object_source, object_type, object_id, condition, document FROM governance_finding_event "
                + "WHERE evaluation_sequence = ? ORDER BY finding_key COLLATE \"C\"")) {
            s.setLong(1, sequence);
            try (ResultSet r = s.executeQuery()) {
                while (r.next()) {
                    out.add(new Event(r.getString("finding_key"), r.getString("change"), r.getLong("opened_sequence"), r.getString("rule"),
                            r.getString("severity"), new EntityRef(r.getString("object_source"), r.getString("object_type"),
                                    r.getString("object_id")), r.getString("condition"), r.getString("document")));
                }
            }
        }
        return out;
    }
}
