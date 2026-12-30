package io.identivyr.app.core.projection;

import static io.identivyr.app.core.projection.ProjectionLab.grant;
import static org.assertj.core.api.Assertions.assertThat;

import io.identivyr.app.core.persistence.PlatformTestDatabase;
import io.identivyr.app.core.projection.GovernanceCommand.Result;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.time.Instant;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/** M3-B: the {@code governance-evaluate} command as an operator runs it: configuration, exit status and output. */
class GovernanceEvaluateIT {

    static final PlatformTestDatabase DB = PlatformTestDatabase.dedicated();
    private static final String EMPTY = GovernanceCommand.DECLARATIONS;

    @TempDir
    private Path directory;

    @AfterAll
    static void stop() {
        DB.close();
    }

    private Result run(String declarations, String... more) throws Exception {
        Path file = directory.resolve("declarations.json");
        Files.writeString(file, declarations);
        return GovernanceCommand.run(DB, GovernanceCommand.environment(file), more);
    }

    private static String evaluations() {
        return DB.superuser("SELECT count(*) FROM identivyr.governance_evaluation");
    }

    @Test
    @DisplayName("0 recorded, 4 recorded without a source that exceeds a limit, 3 refused, 1 failed; a refusal records nothing and does not repeat the declarations")
    void theExitStatusSaysWhatHappened() throws Exception {
        GovernanceCommand.run(DB, Map.of()).is(3, "", "governance-evaluate refused: declarations-file-not-configured\n",
                "event.outcome", "failure", "event.reason", "declarations-file-not-configured");
        ProjectionLab lab = new ProjectionLab(DB).configure("hr", "hr-1", "hr-csv", null, grant("source", List.of("hr.employee"), List.of()));
        lab.now = Instant.now().minusSeconds(120);
        assertThat(lab.run("hr").object("source", "hr.employee", "e1").publish()).isEqualTo("PUBLISHED");
        run(EMPTY.formatted("secret-name")).is(3, "", "governance-evaluate refused: people-source-is-not-the-authoritative-source\n",
                "event.outcome", "failure", "event.reason", "people-source-is-not-the-authoritative-source");
        run(EMPTY.formatted("hr").replace("\"clusters\": []", "\"clusters\": [\"secret-name\"]")).is(3, "", "governance-evaluate refused: declared-source-unknown\n",
                "event.outcome", "failure", "event.reason", "declared-source-unknown");
        run("{\"id\": \"secret-name\", \"id\": 1}").is(3, "", "governance-evaluate refused: declarations not-json-or-repeated-key at $\n",
                "event.outcome", "failure", "event.reason", "declarations-invalid");
        assertThat(evaluations()).isEqualTo("0");

        run(EMPTY.formatted("hr")).is(0, "governance-evaluate recorded evaluation 1: open 0, changes {}\n", "",
                "event.outcome", "success", "identivyr.evaluation.sequence", "1", "identivyr.counts.open", "0", "identivyr.counts.not-published", "0");
        assertThat(evaluations()).isEqualTo("1");
        assertThat(DB.superuser("SELECT count(*) FROM identivyr.ledger_event WHERE event_type = 'governance.evaluation_recorded'")).isEqualTo("1");

        openFindings(lab);

        lab.run("hr").object("source", "hr.employee", "e1").delivered().receive();
        Result waiting = run(EMPTY.formatted("hr"));
        assertThat(waiting.status()).isZero();
        assertThat(waiting.event().counts()).containsEntry("not-published", 1L);
        assertThat(waiting.out()).contains("recorded evaluation 5").contains("received and not published yet, so not evaluated: hr;");

        Result failed = run(EMPTY.formatted("hr"), "--spring.datasource.password=wrong");
        assertThat(failed.status()).isEqualTo(1);
        assertThat(failed.err()).startsWith("governance-evaluate failed: ").doesNotContain("wrong", "password");
        assertThat(failed.event().event()).containsEntry("event.reason", "command-failed").containsKey("error.type");
        assertThat(evaluations()).isEqualTo("5");
    }

    /** Three service accounts without an owner, then one of them deleted: neither number is the other, and neither is zero. */
    private void openFindings(ProjectionLab lab) throws Exception {
        List<String> types = List.of("k8s.service-account", "k8s.role-binding", "k8s.binding-subject");
        lab.configure("k8s", "k8s-1", "kubernetes", "uid-a", grant(GovernanceEvaluatorIT.NS, types, List.of("k8s.has-subject")));
        String k8s = "--identivyr.observation-ingest.clients[0].connector-instances[1].";
        String[] cluster = {k8s + "id=k8s-1", k8s + "source=k8s", k8s + "connector-type=kubernetes", k8s + "source-identity=uid-a",
                k8s + "modes=FULL,INCREMENTAL", k8s + "consistency=POINT_IN_TIME",
                k8s + "capabilities=FULL_DISCOVERY,INCREMENTAL_DISCOVERY,POINT_IN_TIME_READ", k8s + "grants[0].partitions=" + GovernanceEvaluatorIT.NS,
                k8s + "grants[0].object-types=" + String.join(",", types), k8s + "grants[0].relationship-types=k8s.has-subject"};
        String declarations = EMPTY.formatted("hr").replace("\"clusters\": []", "\"clusters\": [\"k8s\"]");
        serviceAccounts(lab, "sa-1", "sa-2", "sa-3");
        Result opened = run(declarations, cluster);
        assertThat(opened.out()).contains("evaluation 2: open 3, changes {OPENED=3}");
        lab.advance(Duration.ofSeconds(30));
        serviceAccounts(lab, "sa-1", "sa-2");
        Result closed = run(declarations, cluster);
        assertThat(closed.out()).contains("evaluation 3: open 2, changes {CLOSED_ABSENT=1, UNCHANGED=2}");
        assertThat(closed.event().counts()).containsEntry("open", 2L).containsEntry("changes", 3L);

        String[] bounded = Arrays.copyOf(cluster, cluster.length + 1);
        bounded[cluster.length] = "--identivyr.access.loading.max-items=2";
        Result without = run(declarations, bounded);
        assertThat(without.status()).isEqualTo(4);
        assertThat(without.out()).contains("evaluation 4: open 4, changes {NOT_VERIFIABLE=2, OPENED=2}")
                .endsWith("governance-evaluate: over a limit, so not judged or not all judged: k8s (too-many-items)\n");
        assertThat(without.event().event()).containsEntry("event.outcome", "failure").containsEntry("event.reason", "sources-over-bound");
        assertThat(without.event().counts()).containsEntry("over-bound", 1L);
    }

    private static void serviceAccounts(ProjectionLab lab, String... names) {
        ProjectionLab.Run run = lab.run("k8s");
        for (String name : names) {
            run.observed(GovernanceEvaluatorIT.NS, "k8s.service-account", name, Map.of("namespace", "a", "name", name));
        }
        assertThat(run.publish()).isEqualTo("PUBLISHED");
    }
}
