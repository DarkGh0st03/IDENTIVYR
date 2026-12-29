package io.identivyr.app.core.projection;

import static io.identivyr.app.core.projection.ProjectionLab.grant;
import static org.assertj.core.api.Assertions.assertThat;

import io.identivyr.app.core.governance.GovernanceEvaluate;
import io.identivyr.app.core.persistence.PlatformTestDatabase;
import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/** M3-B: the {@code governance-evaluate} command as an operator runs it: configuration, exit status and output. */
class GovernanceEvaluateIT {

    static final PlatformTestDatabase DB = PlatformTestDatabase.dedicated();
    private static final String EMPTY = """
            {"schema": "identivyr.governance-declarations/v1", "id": "cmd", "version": 1, "people": "%s", "directories": [], "clusters": [],
             "nonHumanOwners": [], "roleBindings": [], "privilegedGroups": [], "exceptions": []}""";

    private static final String NS = GovernanceEvaluatorIT.NS;

    @TempDir
    private Path directory;

    private record Result(int status, String out, String err) {
    }

    @AfterAll
    static void stop() {
        DB.close();
    }

    private Result run(String declarations, String... more) throws Exception {
        Path file = directory.resolve("declarations.json");
        Files.writeString(file, declarations);
        return run(Map.of("IDENTIVYR_GOVERNANCE_DECLARATIONS", file.toString()), more);
    }

    private static Result run(Map<String, String> environment, String... more) {
        String i = "--identivyr.observation-ingest.clients[0].";
        String hr = i + "connector-instances[0].";
        List<String> args = new java.util.ArrayList<>(List.of("--spring.datasource.url=" + DB.jdbcUrl(), "--spring.datasource.username=identivyr_app",
                "--spring.datasource.password=" + DB.appPassword(), "--spring.datasource.hikari.data-source-properties.sslrootcert="
                + PlatformTestDatabase.CERTIFICATE.file(), i + "identity=" + ProjectionLab.PEER, hr + "id=hr-1", hr + "source=hr",
                hr + "connector-type=hr-csv", hr + "modes[0]=FULL", hr + "capabilities[0]=FULL_DISCOVERY", hr + "grants[0].partitions[0]=source",
                hr + "grants[0].object-types[0]=hr.employee", "--identivyr.identity.authoritative-source=hr", "--identivyr.identity.laboratory=true"));
        args.addAll(List.of(more));
        PrintStream out = System.out;
        PrintStream err = System.err;
        ByteArrayOutputStream o = new ByteArrayOutputStream();
        ByteArrayOutputStream e = new ByteArrayOutputStream();
        try {
            System.setOut(new PrintStream(o, true, StandardCharsets.UTF_8));
            System.setErr(new PrintStream(e, true, StandardCharsets.UTF_8));
            int status = GovernanceEvaluate.run(args.toArray(String[]::new), environment);
            return new Result(status, o.toString(StandardCharsets.UTF_8), e.toString(StandardCharsets.UTF_8));
        } finally {
            System.setOut(out);
            System.setErr(err);
        }
    }

    private static String evaluations() {
        return DB.superuser("SELECT count(*) FROM identivyr.governance_evaluation");
    }

    @Test
    @DisplayName("0 recorded, 4 recorded without a source that exceeds a limit, 3 refused, 1 failed; a refusal records nothing and does not repeat the declarations")
    void theExitStatusSaysWhatHappened() throws Exception {
        assertThat(run(Map.of())).isEqualTo(new Result(3, "", "governance-evaluate refused: declarations-file-not-configured\n"));
        ProjectionLab lab = new ProjectionLab(DB).configure("hr", "hr-1", "hr-csv", null, grant("source", List.of("hr.employee"), List.of()));
        lab.now = Instant.now().minusSeconds(120);
        assertThat(lab.run("hr").object("source", "hr.employee", "e1").publish()).isEqualTo("PUBLISHED");
        assertThat(run(EMPTY.formatted("secret-name"))).isEqualTo(
                new Result(3, "", "governance-evaluate refused: people-source-is-not-the-authoritative-source\n"));
        assertThat(run(EMPTY.formatted("hr").replace("\"clusters\": []", "\"clusters\": [\"secret-name\"]"))).isEqualTo(
                new Result(3, "", "governance-evaluate refused: declared-source-unknown\n"));
        assertThat(run("{\"id\": \"secret-name\", \"id\": 1}")).isEqualTo(
                new Result(3, "", "governance-evaluate refused: declarations not-json-or-repeated-key at $\n"));
        assertThat(evaluations()).isEqualTo("0");

        assertThat(run(EMPTY.formatted("hr"))).isEqualTo(new Result(0, "governance-evaluate recorded evaluation 1: open 0, changes {}\n", ""));
        assertThat(evaluations()).isEqualTo("1");
        assertThat(DB.superuser("SELECT count(*) FROM identivyr.ledger_event WHERE event_type = 'governance.evaluation_recorded'")).isEqualTo("1");

        String cluster = "--identivyr.observation-ingest.clients[0].connector-instances[1].";
        String[] limited = {cluster + "id=k8s-1", cluster + "source=k8s", cluster + "connector-type=kubernetes", cluster + "source-identity=uid-a",
                cluster + "modes[0]=FULL", cluster + "capabilities[0]=FULL_DISCOVERY", cluster + "grants[0].partitions[0]=" + NS,
                cluster + "grants[0].object-types[0]=k8s.service-account", "--identivyr.access.loading.max-items=2"};
        lab.configure("k8s", "k8s-1", "kubernetes", "uid-a", grant(NS, List.of("k8s.service-account"), List.of()));
        ProjectionLab.Run three = lab.run("k8s");
        for (String name : List.of("s1", "s2", "s3")) {
            three.observed(NS, "k8s.service-account", name, Map.of("namespace", "a", "name", name));
        }
        assertThat(three.publish()).isEqualTo("PUBLISHED");
        Result without = run(EMPTY.formatted("hr").replace("\"clusters\": []", "\"clusters\": [\"k8s\"]"), limited);
        assertThat(without.status()).isEqualTo(4);
        assertThat(without.out()).contains("recorded evaluation 2")
                .endsWith("governance-evaluate: over a limit, so not judged or not all judged: k8s (too-many-items)\n");

        lab.run("hr").object("source", "hr.employee", "e1").delivered().receive();
        Result waiting = run(EMPTY.formatted("hr"));
        assertThat(waiting.status()).isZero();
        assertThat(waiting.out()).contains("recorded evaluation 3").contains("received and not published yet, so not evaluated: hr;");

        Result failed = run(EMPTY.formatted("hr"), "--spring.datasource.password=wrong");
        assertThat(failed.status()).isEqualTo(1);
        assertThat(failed.err()).startsWith("governance-evaluate failed: ").doesNotContain("wrong", "password");
        assertThat(evaluations()).isEqualTo("3");
    }
}
