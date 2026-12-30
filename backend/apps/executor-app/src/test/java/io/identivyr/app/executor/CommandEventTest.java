package io.identivyr.app.executor;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.identivyr.platform.security.commands.CommandEvent;
import io.identivyr.platform.security.commands.CommandEvent.WhenStopped;
import io.identivyr.testsupport.CommandOutput;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.locks.LockSupport;
import java.util.function.ToIntFunction;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.RepeatedTest;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.NullSource;
import org.junit.jupiter.params.provider.ValueSource;

/** NFR-021 and NFR-005: the event of a command, whatever the command does and wherever its standard error goes. */
@Timeout(120)
class CommandEventTest {

    private static final String SENTINEL = "sentinel of a secret";

    private enum How { WELL }

    /** A class whose name holds words that must not be repeated. */
    private static final class LedgerProtectedException extends IllegalStateException {

        private static final long serialVersionUID = 1L;

        LedgerProtectedException() {
            super(SENTINEL, new IOException(SENTINEL));
        }
    }

    private static int record(PrintStream err, ToIntFunction<CommandEvent> body) {
        return CommandEvent.record(CommandEventTest.class, "identivyr-test", "try", WhenStopped.SAY_SO, err, body);
    }

    private static CommandOutput output(int status, ToIntFunction<CommandEvent> body) {
        ByteArrayOutputStream bytes = new ByteArrayOutputStream();
        assertThat(record(new PrintStream(bytes, true, StandardCharsets.UTF_8), body)).isEqualTo(status);
        return CommandOutput.of(status, bytes.toString(StandardCharsets.UTF_8));
    }

    @Test
    @DisplayName("One line of JSON with what the command said of itself; the duration is that of the command")
    void theEvent() {
        UUID run = UUID.randomUUID();
        CommandOutput output = output(0, event -> {
            event.run(run).evaluation(7).connector("kubernetes").outcome(How.WELL).count("objects", 12).add("applied").add("applied");
            sleep(300);
            return 0;
        });
        assertThat(output.text()).isEmpty();
        assertThat(output.event()).containsEntry("event.outcome", "success").containsEntry("event.action", "try")
                .containsEntry("identivyr.run.id", run.toString()).containsEntry("identivyr.outcome", "WELL");
        assertThat(output.get("process.pid")).hasToString(Long.toString(ProcessHandle.current().pid()));
        assertThat(output.counts()).isEqualTo(Map.of("objects", 12L, "applied", 2L));
        assertThat(((Number) output.get("event.duration")).longValue()).isBetween(300_000_000L, 30_000_000_000L);
    }

    @ParameterizedTest
    @NullSource
    @ValueSource(strings = {SENTINEL, "", "a\"b", "a\nb", "https://user:secret@host/", "é"})
    @DisplayName("What is not a code is not repeated")
    void onlyCodes(String text) {
        CommandOutput output = output(1, event -> {
            event.reason(text).count(text, 1).add(text);
            return 1;
        });
        assertThat(output.get("event.reason")).isEqualTo("other");
        assertThat(output.counts()).isEqualTo(Map.of("other", 2L));
        assertThat(output.line()).doesNotContain("sentinel", "secret");
        ByteArrayOutputStream bytes = new ByteArrayOutputStream();
        record(new PrintStream(bytes, true, StandardCharsets.UTF_8), event -> event.connector(text) == null ? 0 : 1);
        assertThat(bytes.toString(StandardCharsets.UTF_8)).contains("\"connector\":\"other\"");
    }

    @Test
    @DisplayName("What the command throws is thrown again, the same; the event has its Java class and not its name or text")
    void thrown() {
        for (Throwable thrown : new Throwable[] {new LedgerProtectedException(), new StackOverflowError(SENTINEL)}) {
            ByteArrayOutputStream bytes = new ByteArrayOutputStream();
            assertThatThrownBy(() -> record(new PrintStream(bytes, true, StandardCharsets.UTF_8), event -> {
                if (thrown instanceof Error e) {
                    throw e;
                }
                throw (RuntimeException) thrown;
            })).isSameAs(thrown);
            CommandOutput output = CommandOutput.of(1, bytes.toString(StandardCharsets.UTF_8));
            assertThat(output.get("error.type")).isEqualTo(thrown instanceof Error ? "java.lang.StackOverflowError" : "java.lang.IllegalStateException");
            assertThat(output.line()).doesNotContain("sentinel");
        }
    }

    @Test
    @DisplayName("An unknown end is neither a success nor a failure, whatever the status")
    void unknown() {
        assertThat(output(3, event -> event.unknown() == null ? 0 : 3).get("event.outcome")).isEqualTo("unknown");
        assertThat(output(3, event -> 3).get("event.outcome")).isEqualTo("failure");
    }

    @Test
    @DisplayName("Many operations: the first fifty by name, all of them counted, and still one write to a pipe")
    void manyOperations() {
        UUID twice = UUID.randomUUID();
        CommandOutput output = output(0, event -> {
            event.operation(twice).operation(twice);
            for (int i = 0; i < 199; i++) {
                event.operation(UUID.randomUUID());
            }
            return 0;
        });
        assertThat((List<?>) output.get("identivyr.operation.id")).hasSize(50);
        assertThat(output.counts()).isEqualTo(Map.of("operations", 200L));
    }

    @Test
    @DisplayName("A standard error that fails, is closed, or that nobody reads changes nothing but the event")
    void noStandardError() {
        PrintStream closed = new PrintStream(new ByteArrayOutputStream());
        closed.close();
        assertThat(record(closed, event -> 5)).isEqualTo(5);
        assertThat(record(new PrintStream(new OutputStream() {
            @Override
            public void write(int b) throws IOException {
                throw new IllegalStateException(SENTINEL);
            }
        }), event -> 5)).isEqualTo(5);

        CountDownLatch never = new CountDownLatch(1);
        long start = System.nanoTime();
        assertThat(record(new PrintStream(new OutputStream() {
            @Override
            public void write(int b) {
                try {
                    never.await();
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                }
            }
        }), event -> 5)).isEqualTo(5);
        assertThat(Duration.ofNanos(System.nanoTime() - start)).isBetween(Duration.ofMillis(900), Duration.ofSeconds(20));
        never.countDown();
    }

    @Test
    @DisplayName("A command that ends interrupted still says so, and stays interrupted")
    void interrupted() {
        try {
            output(1, event -> {
                Thread.currentThread().interrupt();
                return 1;
            });
            assertThat(Thread.currentThread().isInterrupted()).isTrue();
        } finally {
            Thread.interrupted();
        }
    }

    // --- In a process of its own ---------------------------------------------------------------------

    /** Arguments: whether a signal is answered, what to do, and for how long. */
    static final class Command {

        private Command() {
        }

        public static void main(String[] args) {
            System.exit(CommandEvent.record(Command.class, "identivyr-test", "try", WhenStopped.valueOf(args[0]), System.err, event -> {
                System.out.println("begun");
                sleep(Long.parseLong(args[2]));
                if (args[1].equals("throw")) {
                    throw new IllegalStateException("in the trace");
                }
                System.out.println("ended");
                return 4;
            }));
        }
    }

    private static Process start(String... arguments) throws IOException {
        return start(Command.class, arguments);
    }

    private static Process start(Class<?> program, String... arguments) throws IOException {
        List<String> command = new java.util.ArrayList<>(List.of(Path.of(System.getProperty("java.home"), "bin", "java").toString(),
                "-XX:TieredStopAtLevel=1", "-cp", System.getProperty("java.class.path"), program.getName()));
        command.addAll(List.of(arguments));
        ProcessBuilder builder = new ProcessBuilder(command);
        return builder.start();
    }

    private static String read(java.io.InputStream in) throws IOException {
        // What the JVM says of the options in its environment is not the command's.
        return new String(in.readAllBytes(), StandardCharsets.UTF_8).replaceAll("(?m)^Picked up .*\\R", "");
    }

    @Test
    @DisplayName("An event that cannot be made is no event: the status is that of the command")
    void noEvent() {
        ByteArrayOutputStream bytes = new ByteArrayOutputStream();
        // A primitive type has no package, which the event needs for the version.
        int status = CommandEvent.record(int.class, "identivyr-test", "try", WhenStopped.SAY_SO, new PrintStream(bytes, true, StandardCharsets.UTF_8), event -> 4);
        assertThat(status).isEqualTo(4);
        assertThat(bytes.toByteArray()).isEmpty();
    }

    /** Counts without end. Outside the test, because it runs in a process of its own. */
    static final class Counting {

        public static void main(String[] args) {
            System.exit(CommandEvent.record(Counting.class, "identivyr-test", "try", WhenStopped.SAY_SO, System.err, event -> {
                for (int i = 0;; i++) {
                    event.count("n" + i, i); // Always a new name: enough of them for the writing to take a while.
                    if (i == 5000) {
                        System.out.println("begun");
                    } else if (i > 5000) {
                        LockSupport.parkNanos(1000);
                    }
                }
            }));
        }
    }

    @RepeatedTest(10)
    @DisplayName("SIGTERM to a command that is counting: the event is not lost")
    void stoppedWhileCounting() throws Exception {
        Process process = start(Counting.class);
        assertThat(process.getInputStream().read()).isEqualTo('b');
        process.toHandle().destroy();
        assertThat(read(process.getErrorStream())).contains("\"logger\":\"io.identivyr.command\"").endsWith("}\n");
        assertThat(process.waitFor(20, TimeUnit.SECONDS)).isTrue();
    }

    @Test
    @DisplayName("System.exit after the command writes no second event; standard output has none")
    void endedByItself() throws Exception {
        Process process = start("SAY_SO", "return", "0");
        assertThat(read(process.getInputStream())).isEqualTo("begun" + System.lineSeparator() + "ended" + System.lineSeparator());
        assertThat(CommandOutput.of(4, read(process.getErrorStream())).text()).isEmpty();
        assertThat(process.waitFor()).isEqualTo(4);
    }

    @Test
    @DisplayName("An unexpected exception: the event, then the trace and the status of today")
    void endedByAnException() throws Exception {
        Process process = start("SAY_SO", "throw", "0");
        CommandOutput output = CommandOutput.of(1, read(process.getErrorStream()));
        assertThat(output.text()).startsWith("Exception in thread \"main\" java.lang.IllegalStateException: in the trace");
        assertThat(process.waitFor()).isEqualTo(1);
    }

    @ParameterizedTest
    @ValueSource(longs = {0, 50, 85, 90, 95, 100, 103, 106, 110, 115, 120, 130, 200})
    @DisplayName("SIGTERM at any moment, also while the command ends: one event, never two")
    void stopped(long after) throws Exception {
        Process process = start("SAY_SO", "return", "100");
        assertThat(process.getInputStream().read()).isEqualTo('b');
        Thread.sleep(after);
        process.toHandle().destroy(); // Process.destroy would close the streams too.
        CommandOutput output = CommandOutput.find(read(process.getErrorStream()));
        assertThat(process.waitFor(20, TimeUnit.SECONDS)).isTrue();
        if (output.get("process.exit_code") == null) {
            assertThat(output.event()).containsEntry("event.outcome", "unknown").containsEntry("event.reason", "interrupted")
                    .containsEntry("message", "try was stopped");
        } else {
            assertThat(output.status()).isEqualTo(4);
            assertThat(output.event()).containsEntry("event.outcome", "failure").doesNotContainKey("event.reason");
        }
    }

    @Test
    @DisplayName("SIGTERM to a command that must not outlive it: nothing, and the process is gone")
    void stoppedInSilence() throws Exception {
        Process process = start("SAY_NOTHING", "return", "60000");
        assertThat(process.getInputStream().read()).isEqualTo('b');
        process.toHandle().destroy(); // Process.destroy would close the streams too.
        assertThat(process.waitFor(20, TimeUnit.SECONDS)).isTrue();
        assertThat(read(process.getErrorStream())).isEmpty();
    }

    private static void sleep(long millis) {
        try {
            Thread.sleep(millis);
        } catch (InterruptedException e) {
            throw new IllegalStateException(e);
        }
    }
}
