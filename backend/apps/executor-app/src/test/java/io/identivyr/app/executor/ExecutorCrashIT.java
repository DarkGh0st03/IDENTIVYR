package io.identivyr.app.executor;

import static io.identivyr.app.executor.ExecutorHarness.operation;
import static org.assertj.core.api.Assertions.assertThat;

import io.identivyr.approval.AttemptOutcome;
import io.identivyr.approval.RoleBindingDeletion;
import java.nio.file.Files;
import java.sql.Connection;
import java.time.Duration;
import java.util.List;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

/**
 * Gate 3, ST20: the executor runs as a real process and is killed (SIGKILL) at every step. The steps are reached by
 * holding the authority, the cluster or the database, so the executor has no code for these tests. Whatever the step,
 * a later run ends with one deletion at most and with an outcome that was observed.
 */
class ExecutorCrashIT {

    private ExecutorHarness lab;
    private RoleBindingDeletion operation;

    @BeforeEach
    void start() throws Exception {
        lab = new ExecutorHarness();
        operation = operation();
        lab.authority.approve(operation);
        lab.cluster.put(operation);
        // Longer than the time to reach a step and kill: the executor must not give up by itself first.
        lab.set("authority.timeout", "PT60S");
        lab.set("kubernetes.timeout", "PT60S");
        lab.set("executor.quiet-period", "PT60S");
    }

    @AfterEach
    void stop() {
        lab.close();
    }

    /** After the crash: short waits, and runs until nothing is left. */
    private void recover() throws Exception {
        lab.set("kubernetes.timeout", "PT2S");
        lab.set("executor.quiet-period", "PT2S");
        long end = System.nanoTime() + Duration.ofSeconds(30).toNanos();
        while (lab.execute().status() != 0) {
            assertThat(System.nanoTime()).as("%s", lab.log).isLessThan(end);
            Thread.sleep(300);
        }
        // One more: a finished operation stays finished.
        assertThat(lab.execute().status()).isZero();
        assertThat(lab.cluster.has(operation)).isFalse();
        assertThat(lab.cluster.deleted).containsExactly(operation.uid());
    }

    @ParameterizedTest(name = "{0}, killed at \"{2}\", after its effect: {3}")
    @CsvSource(delimiter = '|', textBlock = """
            authority | asking for work             | GET /service/v1/work       | false | CLAIMED APPLYING APPLIED
            authority | grant not issued yet        | PUT /service/v1/operations | false | CLAIMED APPLYING APPLIED
            authority | grant issued, not received  | PUT /service/v1/operations | true  | CLAIMED APPLYING APPLIED
            cluster   | grant used, target not read | GET /api/v1/namespaces/    | false | CLAIMED UNKNOWN NOT_APPLIED,CLAIMED APPLYING APPLIED
            cluster   | target being read           | GET /apis/                 | false | CLAIMED UNKNOWN NOT_APPLIED,CLAIMED APPLYING APPLIED
            cluster   | deletion sent, not done     | DELETE                     | false | CLAIMED APPLYING UNKNOWN NOT_APPLIED,CLAIMED APPLYING APPLIED
            cluster   | deletion done, not known    | DELETE                     | true  | CLAIMED APPLYING UNKNOWN FOUND_ABSENT
            """)
    @DisplayName("Killed while waiting for the authority or the cluster")
    void killedAtARequest(String server, String step, String request, boolean afterEffect, String histories) throws Exception {
        var hold = (server.equals("authority") ? lab.authority : lab.cluster).holdAt(request, afterEffect);
        Process process = lab.start();
        hold.await();
        ExecutorHarness.kill(process);
        if (!step.equals("deletion sent, not done")) {
            hold.release(); // That request stays held until the end, as one that never arrived.
        }
        recover();
        assertThat(lab.history(operation)).as(step).containsExactly(histories.split(","));
        hold.release();
    }

    @Test
    @DisplayName("Told to stop (SIGTERM) with a deletion under way: gone at once, with no event and nothing else to say")
    void toldToStop() throws Exception {
        var hold = lab.cluster.holdAt("DELETE", true);
        Process process = lab.start();
        hold.await();
        process.destroy();
        assertThat(process.waitFor(20, TimeUnit.SECONDS)).isTrue();
        assertThat(Files.readString(lab.directory.resolve("process.log"))).contains("APPLYING").doesNotContain("io.identivyr.command");
        hold.release();
        recover();
        assertThat(lab.history(operation)).containsExactly("CLAIMED APPLYING UNKNOWN FOUND_ABSENT");
    }

    @ParameterizedTest(name = "killed while recording {0}")
    @CsvSource({"CLAIMED,0,1", "APPLYING,0,1", "APPLIED,1,1"})
    @DisplayName("Killed while the ledger is being written: before the commit, the step did not happen")
    void killedWhileRecording(String state, int deletionsBefore, int deletionsAfter) throws Exception {
        try (Connection _ = blockLedger(state)) {
            Process process = lab.start();
            awaitBlocked(process);
            ExecutorHarness.kill(process);
            assertThat(lab.cluster.deletionsSent()).isEqualTo(deletionsBefore);
            // The session that waits, and not the one that holds the lock: with the lock free, the statement would still be committed.
            assertThat(lab.database.superuser("SELECT pg_terminate_backend(pid, 30000) FROM pg_locks"
                    + " WHERE locktype = 'advisory' AND objid = 42 AND NOT granted")).isEqualTo("t");
        } finally {
            unblockLedger();
        }
        recover();
        assertThat(lab.cluster.deletionsSent()).isEqualTo(deletionsAfter);
        assertThat(lab.history(operation)).isEqualTo(switch (state) {
            case "CLAIMED" -> List.of("CLAIMED APPLYING APPLIED");
            case "APPLYING" -> List.of("CLAIMED UNKNOWN NOT_APPLIED", "CLAIMED APPLYING APPLIED");
            default -> List.of("CLAIMED APPLYING UNKNOWN FOUND_ABSENT");
        });
    }

    @ParameterizedTest(name = "outcome stored by the authority: {0}")
    @CsvSource({"false", "true"})
    @DisplayName("Killed while reporting: the outcome is reported again, the deletion is not repeated")
    void killedWhileReporting(boolean stored) throws Exception {
        // The requests to an attempt: the grant, the grant again before the deletion, the outcome.
        var grant = lab.authority.holdAt("PUT /service/v1/operations", true);
        Process process = lab.start();
        grant.await();
        var again = lab.authority.holdAt("PUT /service/v1/operations", true);
        grant.release();
        again.await();
        var report = lab.authority.holdAt("PUT /service/v1/operations", stored);
        again.release();
        report.await();
        ExecutorHarness.kill(process);
        report.release();
        recover();
        assertThat(lab.history(operation)).containsExactly("CLAIMED APPLYING APPLIED");
        assertThat(lab.authority.reports(operation).getFirst()).containsOnly(AttemptOutcome.APPLIED);
    }

    @Test
    @DisplayName("Killed while the authority is asked again: nothing was sent, and the next runs carry it out once")
    void killedWhileConfirming() throws Exception {
        var grant = lab.authority.holdAt("PUT /service/v1/operations", true);
        Process process = lab.start();
        grant.await();
        var again = lab.authority.holdAt("PUT /service/v1/operations", true);
        grant.release();
        again.await();
        ExecutorHarness.kill(process);
        again.release();
        assertThat(lab.cluster.deletionsSent()).isZero();
        recover();
        assertThat(lab.history(operation)).containsExactly("CLAIMED APPLYING UNKNOWN NOT_APPLIED", "CLAIMED APPLYING APPLIED");
        assertThat(lab.cluster.deletionsSent()).isOne();
    }

    @Test
    @DisplayName("Gate 5: two processes started together, repeatedly: one deletion each time")
    void twoProcesses() throws Exception {
        for (int round = 0; round < 3; round++) {
            RoleBindingDeletion next = operation();
            lab.authority.approve(next);
            lab.cluster.put(next);
            Process a = lab.start();
            Process b = lab.start();
            assertThat(a.waitFor(60, TimeUnit.SECONDS) && b.waitFor(60, TimeUnit.SECONDS)).isTrue();
            assertThat(List.of(a.exitValue(), b.exitValue())).as(Files.readString(lab.directory.resolve("process.log")))
                    .contains(0).isSubsetOf(0, ExecutorCommands.LEDGER_UNAVAILABLE);
            assertThat(lab.history(next)).containsExactly("CLAIMED APPLYING APPLIED");
        }
        assertThat(lab.cluster.deletionsSent()).isEqualTo(4);
        assertThat(lab.cluster.deleted).doesNotHaveDuplicates().hasSize(4);
    }

    /** Makes the ledger wait when it records {@code state}: a trigger that needs a lock which this connection holds. */
    private Connection blockLedger(String state) throws Exception {
        lab.database.superuser("CREATE FUNCTION executor.test_block() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN"
                + " PERFORM pg_advisory_xact_lock_shared(42); RETURN NULL; END $$;"
                + " CREATE TRIGGER test_block AFTER INSERT OR UPDATE ON executor.attempt FOR EACH ROW WHEN (NEW.state = '" + state
                + "' AND NEW.acknowledged IS NULL) EXECUTE FUNCTION executor.test_block()");
        Connection connection = lab.database.connect("identivyr_executor", lab.database.password);
        try (var s = connection.createStatement()) {
            s.execute("SELECT pg_advisory_lock(42)");
        }
        return connection;
    }

    private void awaitBlocked(Process process) throws Exception {
        long end = System.nanoTime() + Duration.ofSeconds(30).toNanos();
        while (!lab.database.superuser("SELECT count(*) FROM pg_locks WHERE locktype = 'advisory' AND objid = 42 AND NOT granted").equals("1")) {
            assertThat(process.isAlive() && System.nanoTime() < end).as("the executor reached the ledger").isTrue();
        }
    }

    private void unblockLedger() {
        lab.database.superuser("DROP TRIGGER IF EXISTS test_block ON executor.attempt; DROP FUNCTION IF EXISTS executor.test_block()");
    }
}
