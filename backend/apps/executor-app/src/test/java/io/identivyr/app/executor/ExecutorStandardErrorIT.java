package io.identivyr.app.executor;

import static org.assertj.core.api.Assertions.assertThat;

import io.identivyr.approval.AttemptOutcome;
import io.identivyr.approval.RoleBindingDeletion;
import io.identivyr.testsupport.CommandOutput;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

/**
 * NFR-021: the executor as a real process, with a standard error that cannot be written. What it deletes, records,
 * reports and prints on standard output is the same as with one that can.
 */
@EnabledOnOs(OS.LINUX)
class ExecutorStandardErrorIT {

    @ParameterizedTest(name = "{0}")
    @CsvSource(delimiter = '|', textBlock = """
            open          | exec "$@" 2> "$DIR/err"
            closed        | exec "$@" 2>&-
            on a full disk | exec "$@" 2> /dev/full
            nobody reads  | { head -c 65536 /dev/zero >&2; exec "$@"; } 2> >(exec sleep 60)
            read slowly   | { head -c 65536 /dev/zero >&2; exec "$@"; } 2> >(sleep 8; exec cat > /dev/null)
            """)
    @DisplayName("Whatever happens to standard error, the same deletion, ledger, report and standard output")
    void sameResult(String standardError, String start) throws Exception {
        try (ExecutorHarness lab = new ExecutorHarness()) {
            RoleBindingDeletion operation = ExecutorHarness.operation();
            lab.authority.approve(operation);
            lab.cluster.put(operation);
            Path out = lab.directory.resolve("out");
            ProcessBuilder builder = new ProcessBuilder("bash", "-c", start, "bash",
                    Path.of(System.getProperty("java.home"), "bin", "java").toString(), "-XX:TieredStopAtLevel=1", "-cp",
                    System.getProperty("java.class.path"), ExecutorApplication.class.getName(), "execute").redirectOutput(out.toFile());
            builder.environment().putAll(lab.environment());
            builder.environment().put("DIR", lab.directory.toString());
            // The JVM would itself wait to say that it read them.
            builder.environment().keySet().removeAll(List.of("JAVA_TOOL_OPTIONS", "_JAVA_OPTIONS", "JDK_JAVA_OPTIONS"));
            Process process = builder.start();
            try {
                assertThat(process.waitFor(40, TimeUnit.SECONDS)).as("it ends by itself").isTrue();
            } finally {
                process.destroyForcibly();
            }

            assertThat(process.exitValue()).isZero();
            assertThat(lab.cluster.deleted).containsExactly(operation.uid());
            assertThat(lab.cluster.deletionsSent()).isEqualTo(1);
            assertThat(lab.history(operation)).containsExactly("CLAIMED APPLYING APPLIED");
            assertThat(lab.authority.reports(operation).getFirst()).containsExactly(AttemptOutcome.APPLIED);
            // Flyway's own lines, with their times, are not the command's.
            String printed = String.join("\n", Files.readAllLines(out).stream().filter(l -> l.startsWith("execute: ")).toList());
            String attempt = "execute: operation " + operation.operationId() + " attempt 1 (GRANT): ";
            assertThat(printed.replaceAll("\\((?!" + operation.operationId() + ")[0-9a-f-]{36}\\)", "(GRANT)"))
                    .isEqualTo(attempt + "APPLYING\n" + attempt + "deletion ACKNOWLEDGED\n" + attempt + "APPLIED\nexecute: DONE");
            if (standardError.equals("open")) {
                CommandOutput output = CommandOutput.of(0, Files.readString(lab.directory.resolve("err")));
                assertThat(output.text()).isEmpty();
                assertThat(output.get("identivyr.operation.id")).isEqualTo(List.of(operation.operationId().toString()));
            }
        }
    }
}
