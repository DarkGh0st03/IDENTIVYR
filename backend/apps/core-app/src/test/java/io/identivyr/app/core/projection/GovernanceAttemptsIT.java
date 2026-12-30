package io.identivyr.app.core.projection;

import static io.identivyr.app.core.projection.ProjectionLab.grant;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.identivyr.app.core.CoreApplication;
import io.identivyr.app.core.governance.GovernanceReader;
import io.identivyr.app.core.persistence.JdbcLedger;
import io.identivyr.app.core.persistence.PlatformTestDatabase;
import io.identivyr.app.core.projection.GovernanceCommand.Result;
import io.identivyr.evidence.ChainVerifier;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.sql.Connection;
import java.sql.SQLException;
import java.sql.Statement;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.DisabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

/** FR-103: what stays of an evaluation that was refused, failed or never finished, with the command as an operator runs it. */
class GovernanceAttemptsIT {

    private static final PlatformTestDatabase DB = PlatformTestDatabase.dedicated();
    private static final String VALID = GovernanceCommand.DECLARATIONS.formatted("hr");
    /** What a person may write in a document, and no trace may repeat. */
    private static final String SENTINEL = "secret-name";
    private static final String RECORDED = "recorded SUCCESS";

    @TempDir
    private Path directory;
    private ProjectionLab lab;

    @AfterAll
    static void stop() {
        DB.close();
    }

    @BeforeEach
    void oneSource() {
        DB.superuser("SET session_replication_role = replica; DELETE FROM identivyr.governance_finding_event; "
                + "DELETE FROM identivyr.governance_evaluation");
        DB.resetLedger();
        lab = new ProjectionLab(DB).configure("hr", "hr-1", "hr-csv", null, grant("source", List.of("hr.employee"), List.of()));
        lab.now = Instant.now().minusSeconds(120);
        assertThat(lab.run("hr").object("source", "hr.employee", "e1").publish()).isEqualTo("PUBLISHED");
    }

    @AfterEach
    void theLedgerIsWhole() {
        assertThat(ChainVerifier.verify(new JdbcLedger(lab.dataSource), null, Clock.systemUTC()).findings()).isEmpty();
        assertThat(Chance.without(sql("coalesce(string_agg(payload::text || coalesce(target_id, '') || correlation_id, ''), '') FROM identivyr.ledger_event")))
                .doesNotContain(SENTINEL, "e1\"", directory.toString()).doesNotContain(DB.secrets());
    }

    private static String sql(String query) {
        return DB.superuser("SELECT " + query);
    }

    /** The events of the evaluations, in order: the end of the type, the outcome, and the reason if there is one. */
    private static List<String> trace() {
        String events = sql("coalesce(string_agg(replace(event_type, 'governance.evaluation_', '') || ' ' || outcome || coalesce(' ' || (payload::jsonb "
                + "->> 'reason'), ''), ',' ORDER BY sequence), '') FROM identivyr.ledger_event");
        return events.isEmpty() ? List.of() : List.of(events.split(","));
    }

    private static String evaluations() {
        return sql("count(*) FROM identivyr.governance_evaluation");
    }

    private Path file(String declarations) throws IOException {
        return Files.writeString(directory.resolve("declarations.json"), declarations);
    }

    private Result run(String declarations, String... more) throws IOException {
        return GovernanceCommand.run(DB, GovernanceCommand.environment(file(declarations)), more);
    }

    private List<Map<String, Object>> attempts() {
        GovernanceReader.Attempts page = new GovernanceReader(lab.dataSource, Clock.systemUTC()).attempts(Optional.empty(), 50);
        assertThat(page.next()).isEmpty();
        return page.attempts();
    }

    private void onlyAttempt(String state, String reason, Object declarations, Object evaluation) {
        assertThat(attempts()).hasSize(1);
        Map<String, Object> a = attempts().getFirst();
        assertThat(a.keySet()).containsExactly("id", "startedAt", "state", "endedAt", "reason", "declarations", "evaluation");
        assertThat(a).containsEntry("state", state).containsEntry("reason", reason).containsEntry("declarations", declarations)
                .containsEntry("evaluation", evaluation);
        assertThat(a.get("endedAt") == null).isEqualTo(state.equals("OUTCOME_NOT_RECORDED"));
        assertThat(sql("DISTINCT target_type || ' ' || target_id || ' ' || correlation_id || ' ' || record_class || ' ' || actor_type || ' ' || actor_id "
                + "FROM identivyr.ledger_event")).as("one attempt, one identifier").isEqualTo("governance_evaluation " + a.get("id") + " " + a.get("id")
                + " EVIDENCE SYSTEM identivyr-core");
    }

    private Map<String, Object> declared() {
        return Map.of("version", 1, "digest", digest(VALID));
    }

    private String digest(String declarations) {
        try {
            return io.identivyr.app.core.access.DeclarationsFile.read(file(declarations)).digest();
        } catch (IOException e) {
            throw new IllegalStateException(e);
        }
    }

    @Test
    @DisplayName("Recorded: the event of before, with a start before it and the same identifier")
    void recorded() throws Exception {
        run(VALID).is(0, "governance-evaluate recorded evaluation 1: open 0, changes {}\n", "");
        assertThat(trace()).containsExactly("started SUCCESS", RECORDED);
        onlyAttempt("RECORDED", null, declared(), 1L);
        assertThat(sql("evaluation_id FROM identivyr.governance_evaluation")).isEqualTo(attempts().getFirst().get("id").toString());
        assertThat(sql("payload FROM identivyr.ledger_event WHERE sequence = 1")).isEqualTo("{}");
        assertThat(run(VALID).status()).isZero();
        assertThat(attempts()).extracting(a -> a.get("evaluation")).as("newest first").containsExactly(2L, 1L);
        assertThat(attempts()).extracting(a -> a.get("id")).doesNotHaveDuplicates();
    }

    @Test
    @DisplayName("Refused: declarations not configured, not valid, or of another source, each with its reason and never their content")
    void refused() throws Exception {
        GovernanceCommand.run(DB, Map.of()).is(3, "", "governance-evaluate refused: declarations-file-not-configured\n");
        assertThat(trace()).containsExactly("started SUCCESS", "refused FAILURE declarations-file-not-configured");
        onlyAttempt("REFUSED", "declarations-file-not-configured", null, null);

        run("{\"id\": \"" + SENTINEL + "\", \"id\": 1}").is(3, "", "governance-evaluate refused: declarations not-json-or-repeated-key at $\n");
        assertThat(attempts().getFirst()).containsEntry("reason", "declarations-invalid").containsEntry("declarations", null);

        String another = GovernanceCommand.DECLARATIONS.formatted(SENTINEL);
        run(another).is(3, "", "governance-evaluate refused: people-source-is-not-the-authoritative-source\n");
        assertThat(attempts().getFirst()).containsEntry("state", "REFUSED").containsEntry("reason", "people-source-is-not-the-authoritative-source")
                .containsEntry("declarations", Map.of("version", 1, "digest", digest(another)));
        run(VALID, GovernanceCommand.RULE_WITHOUT_SOURCE).is(3, "",
                "governance-evaluate refused: correlation configuration:rule-source\n");
        assertThat(attempts().getFirst()).containsEntry("state", "REFUSED").containsEntry("reason", "configuration:rule-source")
                .containsEntry("declarations", declared());
        assertThat(evaluations()).isEqualTo("0");
        assertThat(trace()).hasSize(8);
        assertThat(sql("string_agg(DISTINCT key, ',' ORDER BY key) FROM identivyr.ledger_event, jsonb_object_keys(payload::jsonb) AS key"))
                .as("nothing else is in the events").isEqualTo("declarations_digest,declarations_version,reason");
    }

    @Test
    @DisplayName("Refused while another evaluation is running, and that one is not disturbed")
    void anotherIsRunning() throws Exception {
        try (Connection other = DB.app(); Statement s = other.createStatement()) {
            s.execute("SELECT pg_advisory_lock(" + 0x494456474F56524EL + ")");
            run(VALID).is(3, "", "governance-evaluate refused: another-evaluation-is-running\n");
        }
        onlyAttempt("REFUSED", "another-evaluation-is-running", declared(), null);
    }

    @Test
    @DisplayName("Failed: a file that cannot be read, an exception and an error that nobody expected; the message is in no trace")
    void failed() throws Exception {
        run(VALID);
        Result unreadable = GovernanceCommand.run(DB, GovernanceCommand.environment(directory.resolve(SENTINEL)));
        unreadable.is(1, "", "governance-evaluate failed: NoSuchFileException\n");
        assertThat(attempts().getFirst()).containsEntry("state", "FAILED").containsEntry("reason", "declarations-not-readable")
                .containsEntry("declarations", null);

        try (CutDriver driver = new CutDriver((c, sql) -> {
            if (sql.startsWith("INSERT INTO governance_evaluation")) {
                throw new IllegalStateException(SENTINEL);
            }
            return true;
        })) {
            run(VALID).is(1, "", "governance-evaluate failed: IllegalStateException\n");
        }
        assertThat(attempts().getFirst()).containsEntry("state", "FAILED").containsEntry("reason", "unexpected-error").containsEntry("declarations", declared());

        try (CutDriver driver = new CutDriver((c, sql) -> {
            if (sql.startsWith("INSERT INTO governance_evaluation")) {
                throw new OutOfMemoryError(SENTINEL);
            }
            return true;
        })) {
            assertThatThrownBy(() -> run(VALID)).isInstanceOf(OutOfMemoryError.class);
        }
        assertThat(attempts().getFirst()).containsEntry("state", "FAILED").containsEntry("reason", "unexpected-error");
        AtomicReference<String> cut = new AtomicReference<>();
        try (CutDriver driver = new CutDriver((c, sql) -> {
            if (sql.contains("source_object") && cut.compareAndSet(null, sql)) {
                throw new SQLException(SENTINEL, "57014");
            }
            return true;
        })) {
            run(VALID).is(1, "", "governance-evaluate failed: ProjectionUnavailableException\n");
        }
        assertThat(attempts().getFirst()).as("while it reads the evidence").containsEntry("state", "FAILED").containsEntry("reason", "database-error")
                .containsEntry("declarations", declared());
        assertThat(evaluations()).isEqualTo("1");
        assertThat(trace()).hasSize(10);
    }

    /** The answer to the commit does not arrive: only the database knows what happened. */
    @ParameterizedTest(name = "committed: {0}")
    @ValueSource(booleans = {true, false})
    @DisplayName("A connection lost at the commit: the trace says what the database has, and never both")
    void theOutcomeOfTheCommitIsNotKnown(boolean committed) throws Exception {
        AtomicReference<Connection> recording = new AtomicReference<>();
        try (CutDriver driver = new CutDriver((c, sql) -> {
            if (sql.startsWith("INSERT INTO governance_evaluation")) {
                recording.set(c);
            }
            if (sql.equals("commit") && c == recording.get()) {
                if (committed) {
                    c.commit();
                }
                terminate(c);
                throw new SQLException("the connection was lost", "08006");
            }
            return true;
        })) {
            run(VALID).is(1, "", "governance-evaluate failed: PSQLException\n");
        }
        assertThat(evaluations()).isEqualTo(committed ? "1" : "0");
        if (committed) {
            assertThat(trace()).containsExactly("started SUCCESS", RECORDED);
            onlyAttempt("RECORDED", null, declared(), 1L);
        } else {
            assertThat(trace()).containsExactly("started SUCCESS", "failed FAILURE database-error");
            onlyAttempt("FAILED", "database-error", declared(), null);
        }
    }

    @ParameterizedTest(name = "committed: {0}")
    @ValueSource(booleans = {true, false})
    @DisplayName("A commit still open on the server: the failure is not written, and the trace says what happens there in the end")
    void theCommitIsStillOpen(boolean committed) throws Exception {
        AtomicReference<Connection> recording = new AtomicReference<>();
        try (CutDriver driver = new CutDriver((c, sql) -> {
            if (sql.startsWith("INSERT INTO governance_evaluation")) {
                recording.set(c);
            }
            if (sql.equals("commit") && c == recording.get()) {
                throw new SQLException("no answer", "08006");
            }
            // The server has not noticed that the client went away: it keeps the transaction, and the lock of the ledger.
            return c != recording.get() || !Set.of("rollback", "setAutoCommit", "close").contains(sql);
        })) {
            run(VALID).is(1, "", "governance-evaluate failed: SQLException\n");
            onlyAttempt("OUTCOME_NOT_RECORDED", null, null, null);
        } finally {
            if (committed) {
                recording.get().commit();
            }
            recording.get().close();
        }
        if (committed) {
            onlyAttempt("RECORDED", null, declared(), 1L);
        } else {
            onlyAttempt("OUTCOME_NOT_RECORDED", null, null, null);
        }
    }

    private static void terminate(Connection c) throws SQLException {
        DB.superuser("SELECT pg_terminate_backend(" + c.unwrap(org.postgresql.PGConnection.class).getBackendPID() + ", 5000)");
    }

    /** The database ends every session and accepts no more, at a point of the evaluation, and comes back afterwards. */
    @ParameterizedTest(name = "{0}")
    @ValueSource(strings = {"SELECT evaluation_sequence", "INSERT INTO governance_evaluation", "INSERT INTO ledger_event", "commit"})
    @DisplayName("The database stops midway: the attempt says that it began, the exit status is the one of before, the next one succeeds")
    void theDatabaseStops(String point) throws Exception {
        AtomicReference<Connection> recording = new AtomicReference<>();
        try (CutDriver driver = new CutDriver((c, sql) -> {
            if (sql.startsWith("SELECT evaluation_sequence")) {
                recording.set(c);
            }
            if (sql.startsWith(point) && c == recording.get()) {
                DB.superuser("ALTER ROLE identivyr_app NOLOGIN");
                DB.superuser("SELECT pg_terminate_backend(pid, 5000) FROM pg_stat_activity WHERE usename = 'identivyr_app'");
            }
            return true;
        })) {
            Result stopped = run(VALID);
            assertThat(stopped.status()).isEqualTo(1);
            assertThat(stopped.err()).matches("governance-evaluate failed: [A-Za-z]+\n");
            assertThat(stopped.out()).isEmpty();
        } finally {
            DB.superuser("ALTER ROLE identivyr_app LOGIN");
        }
        assertThat(evaluations()).isEqualTo("0");
        assertThat(trace()).containsExactly("started SUCCESS");
        onlyAttempt("OUTCOME_NOT_RECORDED", null, null, null);
        assertThat(run(VALID).status()).isZero();
        assertThat(attempts()).extracting(a -> a.get("state")).containsExactly("RECORDED", "OUTCOME_NOT_RECORDED");
    }

    @Test
    @DisplayName("A database that does not answer from the beginning, or is not configured: no trace, and the same exit status and message as before")
    void noDatabase() throws Exception {
        for (String wrong : List.of("--spring.datasource.password=wrong", "--spring.datasource.url=jdbc:postgresql://127.0.0.1:1/none")) {
            Result valid = run(VALID, wrong);
            assertThat(valid.status()).isEqualTo(1);
            assertThat(valid.err()).isEqualTo("governance-evaluate failed: PSQLException\n");
            assertThat(valid.out().lines().filter(l -> l.contains("org.postgresql.Driver"))).as("what the driver says, once as before")
                    .hasSize(wrong.contains("127.0.0.1") ? 1 : 0);
            run("{", wrong).is(3, "", "governance-evaluate refused: declarations not-json-or-repeated-key at $\n");
            GovernanceCommand.run(DB, Map.of(), wrong).is(3, "", "governance-evaluate refused: declarations-file-not-configured\n");
        }
        // The context does not start.
        String notConfigured = "--spring.datasource.hikari.data-source-properties.sslrootcert=" + directory.resolve("none");
        assertThat(run(VALID, notConfigured).status()).isEqualTo(1);
        GovernanceCommand.run(DB, Map.of(), notConfigured).is(3, "", "governance-evaluate refused: declarations-file-not-configured\n");
        assertThat(trace()).isEmpty();
        assertThat(attempts()).isEmpty();
    }

    @Test
    @DisplayName("A ledger that only the start could not reach changes nothing of the evaluation")
    void onlyTheStartIsLost() throws Exception {
        AtomicReference<Connection> first = new AtomicReference<>();
        try (CutDriver driver = new CutDriver((c, sql) -> {
            if (first.compareAndSet(null, c)) {
                throw new SQLException("not now", "55P03");
            }
            return true;
        })) {
            run(VALID).is(0, "governance-evaluate recorded evaluation 1: open 0, changes {}\n", "");
        }
        assertThat(trace()).containsExactly(RECORDED);
    }

    @DisabledOnOs(OS.WINDOWS) // No named pipe, and no signal.
    @ParameterizedTest(name = "{0}")
    @ValueSource(strings = {"reading the declarations", "evaluating", "recording"})
    @DisplayName("SIGKILL: the attempt says that it began and no more, nothing of it is recorded, and the next one succeeds")
    void killed(String point) throws Exception {
        Path declarations = directory.resolve("pipe");
        Process process;
        try (Connection locks = DB.migrator(); Connection ledger = DB.app(); Statement tables = locks.createStatement(); Statement l = ledger.createStatement()) {
            locks.setAutoCommit(false);
            if (point.startsWith("reading")) {
                // Nobody writes in it: whoever opens it waits.
                assertThat(new ProcessBuilder("mkfifo", declarations.toString()).start().waitFor()).isZero();
            } else {
                declarations = file(VALID);
                tables.execute("SET ROLE identivyr_owner");
                tables.execute("LOCK TABLE identivyr.source_object IN ACCESS EXCLUSIVE MODE");
            }
            process = start(declarations);
            await("the start", process, () -> trace().equals(List.of("started SUCCESS")));
            if (!point.startsWith("reading")) {
                await("the evaluation", process, () -> waiting("relation"));
            }
            if (point.equals("recording")) {
                l.execute("SELECT pg_advisory_lock(" + 0x4944564C45444752L + ")");
                locks.rollback();
                await("the ledger", process, () -> waiting("advisory"));
            }
            process.destroyForcibly();
            assertThat(process.waitFor(30, TimeUnit.SECONDS)).isTrue();
            assertThat(process.exitValue()).as("by the signal").isEqualTo(137);
        }
        await("the end of its session", null, () -> sql("count(*) FROM pg_locks WHERE locktype = 'advisory'").equals("0"));
        assertThat(evaluations()).isEqualTo("0");
        assertThat(trace()).containsExactly("started SUCCESS");
        onlyAttempt("OUTCOME_NOT_RECORDED", null, null, null);
        assertThat(run(VALID).out()).contains("recorded evaluation 1");
        assertThat(attempts()).extracting(a -> a.get("state")).containsExactly("RECORDED", "OUTCOME_NOT_RECORDED");
    }

    private static boolean waiting(String lock) {
        return sql("count(*) FROM pg_stat_activity WHERE usename = 'identivyr_app' AND wait_event_type = 'Lock' AND wait_event = '" + lock + "'").equals("1");
    }

    private interface Condition {
        boolean met();
    }

    private void await(String what, Process process, Condition condition) throws Exception {
        long end = System.nanoTime() + Duration.ofSeconds(60).toNanos();
        while (!condition.met()) {
            assertThat(process == null || process.isAlive()).as("%s: the command has ended: %s", what,
                    process == null ? "" : Files.readString(directory.resolve("log"))).isTrue();
            assertThat(System.nanoTime()).as(what).isLessThan(end);
            Thread.sleep(50);
        }
    }

    /** The command in a process of its own, as {@code maintenance.py} runs it. */
    private Process start(Path declarations) throws IOException {
        List<String> command = new ArrayList<>(List.of(Path.of(System.getProperty("java.home"), "bin", "java").toString(), "-XX:TieredStopAtLevel=1",
                "-cp", System.getProperty("java.class.path"), CoreApplication.class.getName(), "governance-evaluate"));
        command.addAll(GovernanceCommand.arguments(DB));
        ProcessBuilder builder = new ProcessBuilder(command).redirectErrorStream(true).redirectOutput(directory.resolve("log").toFile());
        builder.environment().putAll(GovernanceCommand.environment(declarations));
        return builder.start();
    }
}
