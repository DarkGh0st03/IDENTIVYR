package io.identivyr.app.executor;

import static org.assertj.core.api.Assertions.assertThat;

import io.identivyr.platform.security.DatabaseChannel;
import io.identivyr.platform.security.commands.CommandEvent;
import io.identivyr.platform.security.commands.CommandEvent.WhenStopped;
import io.identivyr.testsupport.CommandOutput;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.function.ToIntFunction;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/** NFR-021: the event of the executor's commands that are not a pass. {@link ExecutorHarness} holds each pass to its rules. */
class ExecutorCommandsEventIT {

    private static final String SENTINEL = "sentinel-value";

    @Test
    @DisplayName("migrate: 0 with the number of migrations, 1 not applied, 2 without its configuration")
    void migrate(@TempDir Path secrets) throws IOException {
        ExecutorTestDatabase database = ExecutorTestDatabase.shared();
        Map<String, String> environment = Map.of("IDENTIVYR_EXECUTOR_DB_URL", database.url(), "IDENTIVYR_EXECUTOR_MIGRATION_SECRETS_DIR", secrets.toString());
        assertThat(run("migrate", 2, err -> ExecutorCommands.migrate(Map.of(), err, err)).event()).containsEntry("event.reason", "configuration-error");
        assertThat(run("migrate", 2, err -> ExecutorCommands.migrate(environment, err, err)).event()).containsEntry("event.reason", "configuration-error");
        Files.writeString(secrets.resolve(DatabaseChannel.CERTIFICATE_FILE), ExecutorTestDatabase.CERTIFICATE.certificate());
        Files.writeString(secrets.resolve(ExecutorCommands.MIGRATION_PASSWORD), SENTINEL);
        assertThat(run("migrate", 1, err -> ExecutorCommands.migrate(environment, err, err)).event())
                .containsEntry("event.reason", "migration-failed").containsKey("error.type");
        Files.writeString(secrets.resolve(ExecutorCommands.MIGRATION_PASSWORD), database.migratorPassword);
        CommandOutput applied = run("migrate", 0, err -> ExecutorCommands.migrate(environment, err, err));
        assertThat(applied.text()).contains("migrate: 0 migration(s) applied now");
        assertThat(applied.counts()).isEqualTo(Map.of("migrations", 0L));
    }

    @Test
    @DisplayName("abandon names the operation; what is not an operation's id is not repeated")
    void abandon() throws Exception {
        try (ExecutorHarness lab = new ExecutorHarness()) {
            UUID unknown = UUID.randomUUID();
            var run = lab.abandon(unknown);
            assertThat(run.status()).isOne();
            assertThat(run.event().event()).containsEntry("event.reason", "not-in-state-unknown");
            assertThat(run.event().get("identivyr.operation.id")).hasToString("[\"" + unknown + "\"]");
            Map<String, String> environment = lab.environment();
            assertThat(run("abandon", 2, err -> ExecutorCommands.abandon(SENTINEL, environment, err, err)).event())
                    .containsEntry("event.reason", "configuration-error").doesNotContainKey("identivyr.operation.id");
        }
    }

    @Test
    @DisplayName("What cannot be noted of a pass leaves out a part of the event, and changes neither the status nor the exception")
    void noteFails() {
        UUID operation = UUID.randomUUID();
        List<String> lines = Arrays.asList("operation " + operation + " attempt 1 (" + UUID.randomUUID() + "): APPLIED", null);
        ByteArrayOutputStream bytes = new ByteArrayOutputStream();
        int status = CommandEvent.record(ExecutorCommands.class, "identivyr-executor", "execute", WhenStopped.SAY_NOTHING,
                new PrintStream(bytes, true, StandardCharsets.UTF_8), event -> {
                    ExecutorCommands.note(lines, event);
                    return 3;
                });
        assertThat(status).isEqualTo(3);
        CommandOutput output = CommandOutput.of(status, bytes.toString(StandardCharsets.UTF_8));
        assertThat(output.counts()).isEqualTo(Map.of("applied", 1L, "operations", 1L));
        assertThat(output.event()).doesNotContainKey("error.type");
    }

    @Test
    @DisplayName("An unknown command, run as a process, has an event that does not repeat it")
    void unknownCommand() throws Exception {
        Process process = new ProcessBuilder(Path.of(System.getProperty("java.home"), "bin", "java").toString(), "-cp",
                System.getProperty("java.class.path"), ExecutorApplication.class.getName(), SENTINEL).redirectErrorStream(true).start();
        String printed = new String(process.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
        CommandOutput output = CommandOutput.of(process.waitFor(), printed);
        assertThat(output.status()).isEqualTo(2);
        assertThat(output.text()).contains("unknown command; use execute, abandon or migrate");
        assertThat(output.event()).containsEntry("event.action", "unknown").containsEntry("event.reason", "unknown-command");
        assertThat(output.line()).doesNotContain(SENTINEL);
    }

    private static CommandOutput run(String action, int status, ToIntFunction<PrintStream> command) {
        ByteArrayOutputStream bytes = new ByteArrayOutputStream();
        assertThat(command.applyAsInt(new PrintStream(bytes, true, StandardCharsets.UTF_8))).isEqualTo(status);
        CommandOutput output = CommandOutput.of(status, bytes.toString(StandardCharsets.UTF_8));
        assertThat(output.event()).containsEntry("event.action", action).containsEntry("service.name", "identivyr-executor");
        assertThat(output.line()).doesNotContain(SENTINEL, "jdbc:");
        return output;
    }
}
