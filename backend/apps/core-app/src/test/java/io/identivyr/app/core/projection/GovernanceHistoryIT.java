package io.identivyr.app.core.projection;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.identivyr.app.core.governance.GovernanceEvaluator;
import io.identivyr.app.core.governance.GovernanceEvaluator.Evaluated;
import io.identivyr.app.core.governance.GovernanceEvaluator.RefusedException;
import io.identivyr.app.core.governance.GovernanceHistory;
import io.identivyr.app.core.governance.GovernanceHistory.Recorded;
import io.identivyr.app.core.observation.JdbcObservationStore;
import io.identivyr.app.core.persistence.JdbcLedger;
import io.identivyr.app.core.persistence.PlatformTestDatabase;
import io.identivyr.app.core.projection.GovernanceEvaluatorIT.Enterprise;
import io.identivyr.evidence.LedgerEvent;
import io.identivyr.observation.CoverageStatus;
import io.identivyr.observation.projection.CurrentStateProjection;
import io.identivyr.observation.projection.Projection.ObjectState;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Proxy;
import java.sql.Connection;
import java.sql.SQLException;
import java.sql.Statement;
import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.Supplier;
import javax.sql.DataSource;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

/** M3-B: the append-only history of findings (V9) on real PostgreSQL, as the unmodified runtime role. */
class GovernanceHistoryIT {

    /** Its own database: the history is one for the whole installation. */
    static final PlatformTestDatabase DB = PlatformTestDatabase.dedicated();
    static final JsonMapper JSON = JsonMapper.builder().build();

    @AfterAll
    static void stop() {
        DB.close();
    }

    @BeforeEach
    void empty() {
        DB.superuser("SET session_replication_role = replica; DELETE FROM identivyr.governance_finding_event; "
                + "DELETE FROM identivyr.governance_evaluation");
        DB.resetLedger();
    }

    private static Recorded record(Enterprise x) throws SQLException {
        return record(x, x.lab.dataSource);
    }

    private static Recorded record(Enterprise x, DataSource dataSource) throws SQLException {
        return new GovernanceHistory(dataSource).record(evaluation(x));
    }

    private static Supplier<Evaluated> evaluation(Enterprise x) {
        return () -> x.evaluated(x.declarations(), GovernanceEvaluatorIT.BOUNDS);
    }

    private static String sql(String query) {
        return DB.superuser("SELECT " + query);
    }

    /** One field of the current state of the finding of this rule on this object. */
    private static String state(String rule, String object, String column) {
        return sql(column + " FROM identivyr.governance_finding WHERE rule = '" + rule + "' AND object_id = '" + object + "'");
    }

    private static JsonNode document(String rule, String object) {
        return JSON.readTree(state(rule, object, "document"));
    }

    private static String stored() {
        return sql("(SELECT count(*) FROM identivyr.governance_evaluation) || ' ' || (SELECT count(*) FROM identivyr.governance_finding_event)"
                + " || ' ' || (SELECT last_sequence FROM identivyr.ledger_head)");
    }

    @Test
    @DisplayName("An evaluation is stored with its context, its findings and its ledger event")
    void anEvaluationIsRecorded() throws SQLException {
        Enterprise x = GovernanceEvaluatorIT.divergent(DB).discover();
        Recorded r = record(x);
        assertThat(r.sequence()).isEqualTo(1);
        assertThat(r.changes()).isEqualTo(Map.of("OPENED", 9));
        assertThat(sql("string_agg(rule || ' ' || object_id, ',' ORDER BY 1) FROM identivyr.governance_finding WHERE open").split(","))
                .containsExactlyInAnyOrderElementsOf(GovernanceEvaluatorIT.VIOLATIONS);
        assertThat(sql("declarations_digest FROM identivyr.governance_evaluation")).isEqualTo(x.declarations().digest());
        assertThat(sql("declarations_id || ' ' || declarations_version FROM identivyr.governance_evaluation")).isEqualTo("it 7");
        assertThat(sql("rules_version FROM identivyr.governance_evaluation")).isEqualTo("governance-rules/1");
        assertThat(sql("identity_configuration_digest FROM identivyr.governance_evaluation")).isEqualTo(x.identity().digest());
        JsonNode context = JSON.readTree(sql("document FROM identivyr.governance_evaluation"));
        assertThat(context.at("/epochs/" + x.ad).asString()).isEqualTo(x.lab.source(x.ad).epoch());
        assertThat(context.get("assessments").valueStream().filter(a -> a.get("rule").asString().equals("G03")
                && a.get("outcome").asString().equals("COMPLIANT")).findFirst().orElseThrow().get("count").asInt()).isEqualTo(2);

        LedgerEvent event = new JdbcLedger(x.lab.dataSource).readAfter(0, 10, null).getFirst();
        assertThat(event.eventType()).isEqualTo("governance.evaluation_recorded");
        assertThat(event.eventId()).hasToString(sql("ledger_event_id FROM identivyr.governance_evaluation"));
        JsonNode payload = JSON.readTree(event.payloadJson());
        assertThat(payload.get("content_digest").asString()).isEqualTo(sql("content_digest FROM identivyr.governance_evaluation"));
        assertThat(payload.get("declarations_digest").asString()).isEqualTo(x.declarations().digest());
        assertThat(payload.get("open").asInt()).isEqualTo(9);

        JsonNode binding = document("G03", "rb-more").at("/detail/observed");
        ObjectState observed = x.lab.object(x.k8s, "k8s.role-binding", "rb-more");
        assertThat(binding.get("uid").asString()).isEqualTo("rb-more");
        assertThat(binding.get("source").asString()).isEqualTo(x.k8s);
        assertThat(binding.get("observationId").asString()).isEqualTo(observed.latestObservation().observationId().toString());
        assertThat(binding.get("subjects")).hasSize(2);
        assertThat(sql("count(*) FROM identivyr.governance_finding_event WHERE document LIKE '%login-%'")).as("no login names").isEqualTo("0");
    }

    @Test
    @DisplayName("Weak evidence closes nothing; a correction closes with its proof; a return is the same finding, opened again")
    void theLifeOfAFinding() throws SQLException {
        Enterprise x = GovernanceEvaluatorIT.divergent(DB).discover();
        record(x);
        String key = state("G01", "u-leaver", "finding_key");
        String condition = state("G01", "u-leaver", "condition");

        x.adRun().fail();
        x.k8sRun().status(GovernanceEvaluatorIT.NS, "k8s.role-binding", CoverageStatus.PARTIAL).publish();
        x.lab.advance(Duration.ofMinutes(5));
        assertThat(record(x).changes()).containsKeys("NOT_VERIFIABLE", "OPENED").doesNotContainKeys("CLOSED_COMPLIANT", "CLOSED_ABSENT");
        assertThat(state("G01", "u-leaver", "change || ' ' || open || ' ' || severity")).isEqualTo("NOT_VERIFIABLE true HIGH");
        assertThat(state("G01", "u-leaver", "condition")).isEqualTo(condition);
        assertThat(document("G01", "u-leaver").get("reasons")).isNotEmpty();

        x.user("u-leaver", "E2", "account_disabled", "true");
        x.bindings.remove("rb-new");
        x.subjects.remove("rb-new");
        x.discover();
        record(x);
        assertThat(state("G01", "u-leaver", "change || ' ' || open || ' ' || opened_sequence")).isEqualTo("CLOSED_COMPLIANT false 1");
        assertThat(document("G01", "u-leaver").at("/evidence/0/observed/observationId").asString())
                .as("the observation that shows the correction")
                .isEqualTo(x.lab.object(x.ad, "ad.user", "u-leaver").latestObservation().observationId().toString());
        assertThat(document("G01", "u-leaver").at("/evidence/0/values/enabled").asString()).isEqualTo("false");
        assertThat(state("G03", "rb-new", "change")).isEqualTo("CLOSED_ABSENT");
        assertThat(document("G03", "rb-new").at("/coverage/0/runId").asString()).as("the reading that no longer has it")
                .isEqualTo(x.lab.entry(x.k8s, GovernanceEvaluatorIT.NS, "k8s.role-binding").latestCoverage().run().runId().toString());

        x.discover();
        assertThat(record(x).changes()).doesNotContainKeys("CLOSED_COMPLIANT", "CLOSED_ABSENT", "OPENED");
        assertThat(state("G01", "u-leaver", "evaluation_sequence")).as("a closed finding has no more events").isEqualTo("3");

        x.user("u-leaver", "E2");
        x.discover();
        record(x);
        assertThat(state("G01", "u-leaver", "finding_key")).isEqualTo(key);
        assertThat(state("G01", "u-leaver", "change || ' ' || open || ' ' || opened_sequence")).isEqualTo("OPENED true 5");
        assertThat(sql("string_agg(change, ',' ORDER BY evaluation_sequence) FROM identivyr.governance_finding_event WHERE finding_key = '" + key + "'"))
                .isEqualTo("OPENED,NOT_VERIFIABLE,CLOSED_COMPLIANT,OPENED");
    }

    @Test
    @DisplayName("Disabling a rule closes nothing, also what has been corrected; enabling it again gives the answer")
    void aRuleIsDisabledAndEnabledAgain() throws SQLException {
        Enterprise x = GovernanceEvaluatorIT.divergent(DB).discover();
        record(x);
        assertThat(sql("count(*) FROM identivyr.governance_evaluation WHERE document LIKE '%\"enabled\"%'"))
                .as("without a configuration the document is the one of before").isEqualTo("0");

        x.rules.add(Map.of("rule", "G01", "enabled", false, "reason", "r", "approvedBy", "a"));
        x.rules.add(Map.of("rule", "G03", "enabled", true, "severity", "MEDIUM", "reason", "r", "approvedBy", "a"));
        x.user("u-leaver", "E2", "account_disabled", "true");
        x.discover();
        assertThat(record(x).changes()).doesNotContainKeys("CLOSED_COMPLIANT", "CLOSED_ABSENT");
        assertThat(state("G01", "u-leaver", "change || ' ' || open || ' ' || severity")).isEqualTo("NOT_VERIFIABLE true HIGH");
        assertThat(document("G01", "u-leaver").get("reasons").toString()).contains("rule-disabled").doesNotContain("object-not-evaluated");
        assertThat(state("G03", "rb-new", "change || ' ' || open || ' ' || severity")).isEqualTo("UNCHANGED true MEDIUM");
        JsonNode controls = JSON.readTree(sql("document FROM identivyr.governance_evaluation ORDER BY evaluation_sequence DESC LIMIT 1")).get("controls");
        assertThat(controls.valueStream().filter(c -> c.get("rule").asString().equals("G01"))).isNotEmpty()
                .allMatch(c -> !c.get("evaluable").asBoolean() && !c.get("enabled").asBoolean());
        assertThat(controls.valueStream().filter(c -> !c.get("rule").asString().equals("G01"))).isNotEmpty().allMatch(c -> !c.has("enabled"));

        x.rules.clear();
        record(x);
        assertThat(state("G01", "u-leaver", "change || ' ' || open || ' ' || opened_sequence")).isEqualTo("CLOSED_COMPLIANT false 1");
        assertThat(state("G03", "rb-new", "change || ' ' || severity")).isEqualTo("UNCHANGED HIGH");
    }

    /** ADR-047: a discovery that was received is not published yet, and nothing of it counts until it is. */
    @Test
    @DisplayName("A run that is delivered or received is named and not used; once published it is evaluated")
    void aRunThatIsNotPublished() throws SQLException {
        Enterprise x = GovernanceEvaluatorIT.divergent(DB).discover();
        assertThat(record(x).notPublished()).isEmpty();
        assertThat(runsInProgress()).isEmpty();
        x.user("u-leaver", "E2", "account_disabled", "true");
        ProjectionLab.Run received = x.adRun().delivered();
        ProjectionLab.Run open = x.k8sRun().open();
        assertThat(record(x).notPublished()).as("still being delivered, both").isEmpty();
        assertThat(runsInProgress().valueStream().map(r -> r.get("status").asString())).containsExactly("OPEN", "OPEN");

        assertThat(received.receive().status()).isEqualTo("COMPLETING");
        Recorded during = record(x);
        assertThat(during.notPublished()).containsExactly(x.ad);
        assertThat(during.changes()).isEqualTo(Map.of("UNCHANGED", 9));
        assertThat(runsInProgress().valueStream().map(JsonNode::toString)).containsExactlyInAnyOrder(
                "{\"source\":\"" + x.ad + "\",\"runId\":\"" + received.id.value() + "\",\"status\":\"COMPLETING\"}",
                "{\"source\":\"" + x.k8s + "\",\"runId\":\"" + open.id.value() + "\",\"status\":\"OPEN\"}");

        assertThat(received.complete().status()).isEqualTo("PUBLISHED");
        Recorded after = record(x);
        assertThat(after.notPublished()).isEmpty();
        assertThat(after.changes()).isEqualTo(Map.of("UNCHANGED", 8, "CLOSED_COMPLIANT", 1));
        assertThat(state("G01", "u-leaver", "change")).isEqualTo("CLOSED_COMPLIANT");
    }

    private static JsonNode runsInProgress() {
        return JSON.readTree(sql("document FROM identivyr.governance_evaluation ORDER BY evaluation_sequence DESC LIMIT 1")).get("runsInProgress");
    }

    @Test
    @DisplayName("A publication that commits before or during an evaluation is seen whole or not at all")
    void duringAPublication() throws SQLException {
        // Just before its commit: everything of the new run is written, and nobody else sees it.
        AtomicReference<Runnable> beforeCommit = new AtomicReference<>();
        DataSource store = proxy(DataSource.class, new ProjectionLab(DB).dataSource, (method, args, call) -> {
            Object result = call.get();
            return !(result instanceof Connection c) ? result : proxy(Connection.class, c, (m, a, inner) -> {
                if (m.equals("commit") && beforeCommit.get() != null) {
                    beforeCommit.getAndSet(null).run();
                }
                return inner.get();
            });
        });
        Enterprise x = GovernanceEvaluatorIT.divergent(new Enterprise(new ProjectionLab(DB, store)));
        x.employees.put("E7", "terminated");
        x.discover();
        record(x);
        x.user("u-leaver", "E2", "account_disabled", "true").user("u-late", "E7");
        ProjectionLab.Run run = x.adRun().delivered();
        run.receive();
        JdbcObservationStore.Attempt attempt = x.lab.store.beginAttempt(x.lab.now, Duration.ZERO, 100).orElseThrow();
        AtomicReference<Recorded> inside = new AtomicReference<>();
        beforeCommit.set(() -> {
            assertThat(sql("status FROM identivyr.observation_run WHERE run_id = '" + run.id.value() + "'")).isEqualTo("COMPLETING");
            try {
                inside.set(record(x));
            } catch (SQLException e) {
                throw new IllegalStateException(e);
            }
        });
        x.lab.store.publish(attempt, java.time.Clock.fixed(x.lab.now, java.time.ZoneOffset.UTC), (peer, id, c) -> run.pinned);
        assertThat(inside.get().changes()).isEqualTo(Map.of("UNCHANGED", 9));
        assertThat(inside.get().notPublished()).containsExactly(x.ad);

        // It commits after the evaluation has begun to read, and before it read the accounts.
        assertThat(record(x).changes()).as("the new state, whole").isEqualTo(Map.of("UNCHANGED", 8, "CLOSED_COMPLIANT", 1, "OPENED", 1));
        x.lab.advance(Duration.ofMinutes(5));
        x.user("u-leaver", "E2").user("u-late", "E7", "account_disabled", "true");
        ProjectionLab.Run next = x.adRun().delivered();
        next.receive();
        CurrentStateProjection real = x.lab.projection();
        Recorded old = new GovernanceHistory(x.lab.dataSource).record(() -> new GovernanceEvaluator(new CurrentStateProjection() {
            @Override
            public <T> T read(Reader<T> reader) {
                return real.read(session -> {
                    session.source(x.ad);
                    assertThat(next.complete().status()).isEqualTo("PUBLISHED");
                    return reader.read(session);
                });
            }
        }, x.identity(), GovernanceEvaluatorIT.BOUNDS).evaluate(x.declarations()));
        assertThat(old.changes()).as("the earlier state, whole").isEqualTo(Map.of("UNCHANGED", 9));
        assertThat(old.notPublished()).containsExactly(x.ad);
        assertThat(record(x).changes()).isEqualTo(Map.of("UNCHANGED", 8, "CLOSED_COMPLIANT", 1, "OPENED", 1));
    }

    @Test
    @DisplayName("An evaluation names every object it could not evaluate, with the reasons: a control only counts them")
    void whatCouldNotBeEvaluatedIsNamed() throws SQLException {
        Enterprise x = GovernanceEvaluatorIT.divergent(DB).discover();
        record(x);
        assertThat(notEvaluable(x)).isEmpty();
        x.user("u-nobody", "E9").user("u-nobody-2", "E8");
        x.adRun().publish();
        record(x);
        assertThat(notEvaluable(x)).containsExactlyInAnyOrder("G01 u-nobody", "G01 u-nobody-2");
        JsonNode stored = JSON.readTree(sql("document FROM identivyr.governance_evaluation ORDER BY evaluation_sequence DESC LIMIT 1"));
        assertThat(stored.at("/notEvaluable/0/reasons").valueStream().map(r -> r.get("code").asString())).contains("association-not-settled");
        assertThat(stored.at("/notEvaluable/0/object/type").asString()).isEqualTo("ad.user");
        assertThat(stored.get("assessments").valueStream().filter(a -> a.get("outcome").asString().equals("NOT_EVALUABLE"))
                .mapToInt(a -> a.get("count").asInt()).sum()).isEqualTo(2);
    }

    private static List<String> notEvaluable(Enterprise x) {
        return JSON.readTree(sql("document FROM identivyr.governance_evaluation ORDER BY evaluation_sequence DESC LIMIT 1")).get("notEvaluable")
                .valueStream().map(n -> n.get("rule").asString() + " " + n.at("/object/nativeId").asString()).toList();
    }

    @Test
    @DisplayName("Another divergence of the same object changes the finding, and a source no longer declared stays open")
    void changesAndLostSources() throws SQLException {
        Enterprise x = GovernanceEvaluatorIT.divergent(DB).discover();
        record(x);
        String condition = state("G03", "rb-new", "condition");
        x.binding("rb-new", List.of(Enterprise.subject("sa-none")));
        x.discover();
        assertThat(record(x).changes()).containsEntry("CHANGED", 1).containsEntry("UNCHANGED", 8);
        assertThat(state("G03", "rb-new", "condition")).isNotEqualTo(condition);
        Enterprise y = new Enterprise(DB).discover();
        y.lab.now = x.lab.now;
        assertThat(record(y).changes()).isEqualTo(Map.of("NOT_VERIFIABLE", 9));
        assertThat(document("G03", "rb-new").at("/reasons/0/code").asString()).isEqualTo("object-not-evaluated");
    }

    @ParameterizedTest(name = "{0}")
    @ValueSource(strings = {"INSERT INTO governance_evaluation", "INSERT INTO governance_finding_event", "INSERT INTO ledger_event", "commit"})
    @DisplayName("A stop at any point of the recording leaves nothing, and the next evaluation succeeds")
    void aStopWhileRecording(String point) throws SQLException {
        Enterprise x = GovernanceEvaluatorIT.divergent(DB).discover();
        // The process ends: its connection to the database is cut, with whatever it had sent.
        assertThatThrownBy(() -> record(x, cutAt(x.lab.dataSource, point))).isInstanceOf(Exception.class);
        assertThat(stored()).isEqualTo("0 0 0");
        assertThat(record(x).sequence()).isEqualTo(1);
        assertThat(stored()).isEqualTo("1 9 1");
    }

    /** Ends the database session just after the statement was prepared, or just before the commit. */
    private static DataSource cutAt(DataSource real, String point) {
        return proxy(DataSource.class, real, (method, args, call) -> {
            Object result = call.get();
            if (!(result instanceof Connection c)) {
                return result;
            }
            return proxy(Connection.class, c, (m, a, inner) -> {
                boolean statement = m.equals("prepareStatement") && ((String) a[0]).startsWith(point);
                if (statement && point.contains("evaluation") || m.equals(point)) {
                    terminate(c);
                } else if (statement) {
                    assertThat(stored()).as("nothing is visible before the commit").isEqualTo("0 0 0");
                    terminate(c);
                }
                return inner.get();
            });
        });
    }

    private static void terminate(Connection c) throws SQLException {
        long pid = c.unwrap(org.postgresql.PGConnection.class).getBackendPID();
        DB.superuser("SELECT pg_terminate_backend(" + pid + ", 5000)");
    }

    private interface Interceptor {
        Object call(String method, Object[] args, Call real) throws Throwable;
    }

    private interface Call {
        Object get() throws Throwable;
    }

    private static <T> T proxy(Class<T> type, Object real, Interceptor interceptor) {
        return type.cast(Proxy.newProxyInstance(type.getClassLoader(), new Class<?>[] {type}, (p, method, args) ->
                interceptor.call(method.getName(), args, () -> {
                    try {
                        return method.invoke(real, args);
                    } catch (InvocationTargetException e) {
                        throw e.getCause();
                    }
                })));
    }

    @Test
    @DisplayName("Of two evaluations at the same time one proceeds; the lock ends with the evaluation, also when it fails")
    void oneAtATime() throws Exception {
        Enterprise x = GovernanceEvaluatorIT.divergent(DB).discover();
        CountDownLatch evaluating = new CountDownLatch(1);
        CountDownLatch finish = new CountDownLatch(1);
        try (ExecutorService executor = Executors.newSingleThreadExecutor()) {
            Future<Recorded> first = executor.submit(() -> new GovernanceHistory(x.lab.dataSource).record(() -> {
                evaluating.countDown();
                try {
                    finish.await();
                } catch (InterruptedException e) {
                    throw new IllegalStateException(e);
                }
                return evaluation(x).get();
            }));
            evaluating.await();
            try {
                refused("another-evaluation-is-running", x);
            } finally {
                finish.countDown(); // Otherwise the executor would wait for ever.
            }
            assertThat(first.get().sequence()).isEqualTo(1);
        }
        assertThatThrownBy(() -> new GovernanceHistory(x.lab.dataSource).record(() -> {
            throw new IllegalStateException("evaluation failed");
        })).hasMessage("evaluation failed");
        assertThat(record(x).sequence()).isEqualTo(2);

        // A pool does not end the connection it gets back, and with it the lock.
        try (Connection pooled = x.lab.dataSource.getConnection()) {
            Connection kept = proxy(Connection.class, pooled, (m, a, inner) -> m.equals("close") ? null : inner.get());
            assertThat(record(x, proxy(DataSource.class, x.lab.dataSource, (m, a, inner) -> kept)).sequence()).isEqualTo(3);
            assertThat(record(x).sequence()).isEqualTo(4);
        }
    }

    private static void refused(String code, Enterprise x) {
        String before = stored();
        assertThatThrownBy(() -> record(x)).isInstanceOfSatisfying(RefusedException.class, r -> assertThat(r.code()).isEqualTo(code));
        assertThat(stored()).isEqualTo(before);
    }

    @Test
    @DisplayName("A clock that went back and a history that was altered are refused")
    void whatIsNotContinued() throws SQLException {
        Enterprise x = GovernanceEvaluatorIT.divergent(DB).discover();
        record(x);
        x.lab.now = x.lab.now.minusSeconds(1);
        refused("clock-is-behind-the-last-evaluation", x);
        x.lab.now = x.lab.now.plusSeconds(1);
        record(x);
        for (String change : List.of("governance_evaluation SET rules_version = 'x'", "governance_evaluation SET document = '{}'",
                "governance_finding_event SET severity = 'LOW' WHERE rule = 'G01'",
                "governance_finding_event SET opened_sequence = 0 WHERE rule = 'G01' AND evaluation_sequence = 2",
                "governance_finding_event SET change = 'CLOSED_COMPLIANT' WHERE rule = 'G01' AND evaluation_sequence = 2")) {
            DB.superuser("SET session_replication_role = replica; UPDATE identivyr." + change);
            refused("last-evaluation-was-altered", x);
            empty();
            record(x);
            record(x);
        }
    }

    // --- What the database refuses, whatever the application does --------------------------------------------

    private static final String NEXT = "00000000-0000-4000-8000-000000000002";
    private static final String EVALUATION = "INSERT INTO identivyr.governance_evaluation (evaluation_sequence, evaluation_id, evaluated_at, "
            + "rules_version, declarations_id, declarations_version, declarations_digest, projection_configuration_digest, "
            + "identity_configuration_digest, document, event_count, open_count, content_digest, ledger_event_id) SELECT %s, '" + NEXT + "', "
            + "%s, 'r', 'd', 1, repeat('a', 64), 'p', 'i', '{}', %s, %s, repeat('b', 64), %s;";
    private static final String CONTINUED = "INSERT INTO identivyr.governance_finding_event SELECT 2, row_number() OVER (ORDER BY ordinal), "
            + "finding_key, 'UNCHANGED', opened_sequence, rule, severity, object_source, object_type, object_id, condition, document FROM identivyr.governance_finding_event "
            + "WHERE evaluation_sequence = 1";
    private static final String UNUSED_EVENT = "(SELECT l.event_id FROM identivyr.ledger_event l WHERE NOT EXISTS (SELECT 1 FROM "
            + "identivyr.governance_evaluation e WHERE e.ledger_event_id = l.event_id))";

    private static String evaluation(String sequence, int events) {
        return EVALUATION.formatted(sequence, "now() + interval '10 years'", events, events, UNUSED_EVENT);
    }

    private static String inOneTransaction(Enterprise x, String statements) throws SQLException {
        try (Connection c = x.lab.dataSource.getConnection(); Statement s = c.createStatement()) {
            c.setAutoCommit(false);
            try {
                s.execute(statements);
                c.commit();
                return "accepted";
            } catch (SQLException e) {
                c.rollback();
                return e.getSQLState() + " " + e.getMessage().lines().findFirst().orElse("");
            }
        }
    }

    private static Enterprise recordedAndOneMoreLedgerEvent() throws SQLException {
        Enterprise x = GovernanceEvaluatorIT.divergent(DB).discover();
        record(x);
        new JdbcLedger(x.lab.dataSource).append(io.identivyr.evidence.LedgerEventDraft.evidence("governance.evaluation_recorded")
                .target(new io.identivyr.evidence.Target("governance_evaluation", NEXT))
                .actor(io.identivyr.evidence.Actor.system("test")).correlationId("c").provenance(new io.identivyr.evidence.Provenance("test", "test"))
                .outcome(io.identivyr.evidence.Outcome.SUCCESS).build());
        return x;
    }

    @Test
    @DisplayName("An evaluation that is incomplete, out of order or without its ledger event does not commit")
    void incompleteEvaluations() throws SQLException {
        Enterprise x = recordedAndOneMoreLedgerEvent();
        assertThat(inOneTransaction(x, evaluation("3", 0))).startsWith("23000").contains("does not follow");
        assertThat(inOneTransaction(x, evaluation("1", 0))).startsWith("23000").contains("does not follow");
        assertThat(inOneTransaction(x, EVALUATION.formatted("2", "'2020-01-01Z'", 0, 0, UNUSED_EVENT))).startsWith("23000").contains("older");
        assertThat(inOneTransaction(x, evaluation("2", 0))).as("nine findings are open").startsWith("23000").contains("does not continue the last one for 9");
        assertThat(inOneTransaction(x, evaluation("2", 8) + CONTINUED)).startsWith("23000").contains("has no place 9");
        assertThat(inOneTransaction(x, evaluation("2", 9) + CONTINUED + " AND rule <> 'G01'")).startsWith("23000").contains("announces");
        assertThat(inOneTransaction(x, evaluation("2", 9) + CONTINUED.replace("row_number() OVER (ORDER BY ordinal)", "ordinal - 1")))
                .startsWith("23000").contains("has no place 0");
        assertThat(inOneTransaction(x, evaluation("2", 9) + CONTINUED.replace("row_number() OVER (ORDER BY ordinal)", "1"))).startsWith("23505");
        assertThat(inOneTransaction(x, evaluation("2", 8) + CONTINUED + " AND rule <> 'G01'")).startsWith("23000").contains("for 1 finding");
        assertThat(inOneTransaction(x, evaluation("2", 9) + CONTINUED.replace("'UNCHANGED', opened_sequence", "'OPENED', 2"))).startsWith("23000")
                .contains("for 9 finding");
        assertThat(inOneTransaction(x, EVALUATION.formatted("2", "now() + interval '10 years'", 9, 9, "gen_random_uuid()") + CONTINUED))
                .startsWith("23000").contains("without its ledger event");
        assertThat(inOneTransaction(x, (evaluation("2", 9) + CONTINUED).replace(NEXT, NEXT.replace('2', '3')))).as("the event of another evaluation")
                .startsWith("23000").contains("without its ledger event");
        assertThat(inOneTransaction(x, CONTINUED.replace("SELECT 2", "SELECT 1").replace("finding_key,", "left(finding_key, 66) || 'f',")))
                .as("an event added to a finished evaluation").startsWith("23000").contains("not being recorded");
        assertThat(inOneTransaction(x, evaluation("2", 9) + CONTINUED)).as("a complete one").isEqualTo("accepted");
        assertThat(inOneTransaction(x, CONTINUED)).startsWith("23000").contains("not being recorded");
    }

    @Test
    @DisplayName("An event of a finding that was not open is not a continuation")
    void inventedContinuation() throws SQLException {
        Enterprise x = recordedAndOneMoreLedgerEvent();
        String invented = ";INSERT INTO identivyr.governance_finding_event SELECT 2, %s, 'G01:' || repeat('0', 64), 'CLOSED_ABSENT', 1, 'G01', "
                + "severity, object_source, object_type, object_id, condition, '{}' FROM identivyr.governance_finding_event "
                + "WHERE evaluation_sequence = 1 AND rule = 'G01'";
        assertThat(inOneTransaction(x, EVALUATION.formatted("2", "now() + interval '10 years'", 10, 9, UNUSED_EVENT) + CONTINUED + invented.formatted("10")))
                .startsWith("23000").contains("for 1 finding");
        // The transaction may run the check at the commit earlier; what it adds afterwards has no place left.
        String checked = evaluation("2", 9) + CONTINUED + ";SET CONSTRAINTS ALL IMMEDIATE";
        assertThat(inOneTransaction(x, checked + invented.formatted("10"))).startsWith("23000").contains("has no place 10");
        assertThat(inOneTransaction(x, checked + invented.formatted("9"))).startsWith("23505");
        assertThat(stored()).isEqualTo("1 9 2");
        assertThat(inOneTransaction(x, checked)).isEqualTo("accepted");
    }

    @Test
    @DisplayName("A finding keeps its opening while it is open, and a new one opens now")
    void theOpeningIsNotRewritten() throws SQLException {
        Enterprise x = recordedAndOneMoreLedgerEvent();
        String openedBefore = ";INSERT INTO identivyr.governance_finding_event SELECT 2, 10, 'G01:' || repeat('0', 64), 'OPENED', 1, 'G01', "
                + "severity, object_source, object_type, object_id, condition, '{}' FROM identivyr.governance_finding_event "
                + "WHERE evaluation_sequence = 1 AND rule = 'G01'";
        assertThat(inOneTransaction(x, evaluation("2", 10) + CONTINUED + openedBefore)).startsWith("23514").contains("opened_ck");
        record(x);
        String third = evaluation("3", 9) + CONTINUED.replace("SELECT 2", "SELECT 3").replace("evaluation_sequence = 1", "evaluation_sequence = 2");
        assertThat(inOneTransaction(x, third.replace("'UNCHANGED', opened_sequence", "'UNCHANGED', 2"))).startsWith("23000").contains("for 9 finding");
        assertThat(inOneTransaction(x, third)).isEqualTo("accepted");
    }

    @ParameterizedTest(name = "{0}")
    @ValueSource(strings = {"UPDATE identivyr.governance_evaluation SET rules_version = 'x'", "DELETE FROM identivyr.governance_evaluation",
        "TRUNCATE identivyr.governance_evaluation CASCADE", "UPDATE identivyr.governance_finding_event SET severity = 'LOW'",
        "DELETE FROM identivyr.governance_finding_event", "TRUNCATE identivyr.governance_finding_event"})
    @DisplayName("Neither the runtime role nor the owner changes or deletes the history")
    void theHistoryIsAppendOnly(String sql) throws SQLException {
        Enterprise x = GovernanceEvaluatorIT.divergent(DB).discover();
        record(x);
        assertThat(inOneTransaction(x, sql)).startsWith("42501").contains("permission denied");
        try (Connection migrator = DB.migrator(); Statement s = migrator.createStatement()) {
            s.execute("SET ROLE identivyr_owner");
            assertThatThrownBy(() -> s.execute(sql)).isInstanceOf(SQLException.class).hasMessageContaining("append-only");
        }
        assertThat(stored()).isEqualTo("1 9 1");
    }
}
