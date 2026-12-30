package io.identivyr.platform.security.commands;

import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.function.ToIntFunction;
import java.util.regex.Pattern;
import org.springframework.boot.json.JsonWriter;

/**
 * What a command says to a machine when it ends: one JSON object on one line of standard error, with the names of the
 * Elastic Common Schema as in the logs of the services (NFR-021), and with how long the command took (NFR-005).
 *
 * <p>It holds no free text: only identifiers, numbers, and codes written in the program. There is no way to give it a
 * name that was observed, a secret, or the message of an exception. It never changes what the command does: the exit
 * status is that of the command also when the line cannot be written, and a standard error that nobody reads holds the
 * end up for {@link #WRITE_LIMIT_MILLIS} at most.
 *
 * <p>A process that is killed, or that ends before the command begins, writes nothing.
 */
public final class CommandEvent {

    static final long WRITE_LIMIT_MILLIS = 1000;
    static final int MAX_OPERATIONS = 50;
    static final String LOGGER = "io.identivyr.command";
    private static final Pattern CODE = Pattern.compile("[A-Za-z0-9.:-]{1,64}");
    private static final JsonWriter<Map<String, Object>> JSON = JsonWriter.standard();

    /** Whether an order to stop (SIGTERM) is answered with an event. */
    public enum WhenStopped {
        /** An event that says {@code interrupted}. */
        SAY_SO,
        /** Nothing: the process must not live one moment longer to say it. */
        SAY_NOTHING
    }

    private final Class<?> program;
    private final String service;
    private final String command;
    private final Instant start = Instant.now();
    private final long startNanos = System.nanoTime();
    private final AtomicBoolean said = new AtomicBoolean();
    private final CountDownLatch written = new CountDownLatch(1);
    private final Map<String, Object> ids = new LinkedHashMap<>();
    private final Set<String> operations = new LinkedHashSet<>();
    private final Map<String, Long> counts = new LinkedHashMap<>();
    private String outcome;
    private String connector;
    private String reason;
    private String error;
    private boolean unknown;

    private CommandEvent(Class<?> program, String service, String command) {
        this.program = program;
        this.service = service;
        this.command = command;
    }

    /**
     * Runs a command, then writes its event. What the command throws is thrown again, after an event with status 1,
     * which is that of a Java process that ends so.
     *
     * @param program a class of the program, for its version
     * @param service the name that the program's logs have
     */
    public static int record(Class<?> program, String service, String command, WhenStopped whenStopped, PrintStream err,
            ToIntFunction<CommandEvent> body) {
        CommandEvent event = new CommandEvent(program, service, command);
        Thread stopped = whenStopped == WhenStopped.SAY_SO ? event.onStop(err) : null;
        int status;
        try {
            status = body.applyAsInt(event);
        } catch (RuntimeException | Error e) {
            event.failed(e);
            event.say(1, err);
            release(stopped);
            throw e;
        }
        event.say(status, err);
        release(stopped);
        return status;
    }

    /** The command's own word for how it ended. */
    public synchronized CommandEvent outcome(Enum<?> value) {
        outcome = value.name();
        return this;
    }

    /** A code written in the program that says why; what does not look like one is not repeated. */
    public synchronized CommandEvent reason(String code) {
        reason = code(code);
        return this;
    }

    /**
     * What went wrong, never its text: the nearest class of the Java platform. The names of our own classes are not a
     * closed list, and the tests of SG-2 look for some of their words in the output of the executor.
     */
    public synchronized CommandEvent failed(Throwable e) {
        Class<?> type = e.getClass();
        while (!type.getName().startsWith("java.")) {
            type = type.getSuperclass();
        }
        error = type.getName();
        return this;
    }

    /** The command cannot say whether what it asked for was done. */
    public synchronized CommandEvent unknown() {
        unknown = true;
        return this;
    }

    public synchronized CommandEvent connector(String type) {
        connector = code(type);
        return this;
    }

    public synchronized CommandEvent run(UUID id) {
        ids.put("run", Map.of("id", id.toString()));
        return this;
    }

    public synchronized CommandEvent evaluation(long sequence) {
        ids.put("evaluation", Map.of("sequence", sequence));
        return this;
    }

    /** Each operation once. The event names the first {@value #MAX_OPERATIONS}, so that it is one write to a pipe, and counts them all. */
    public synchronized CommandEvent operation(UUID id) {
        operations.add(id.toString());
        return this;
    }

    public synchronized CommandEvent count(String name, long value) {
        counts.put(code(name), value);
        return this;
    }

    /** One more of these. */
    public synchronized CommandEvent add(String name) {
        counts.merge(code(name), 1L, Long::sum);
        return this;
    }

    private static String code(String value) {
        return value != null && CODE.matcher(value).matches() ? value : "other";
    }

    private Thread onStop(PrintStream err) {
        Thread thread = new Thread(() -> say(null, err), "command-event-stopped");
        try {
            Runtime.getRuntime().addShutdownHook(thread);
            return thread;
        } catch (IllegalStateException e) {
            return null; // Already stopping.
        }
    }

    private static void release(Thread stopped) {
        if (stopped != null) {
            try {
                Runtime.getRuntime().removeShutdownHook(stopped);
            } catch (IllegalStateException e) {
                // Already stopping: the event was said once.
            }
        }
    }

    /**
     * Once: the end of the command and an order to stop can come together, and the first of them says it. The other
     * waits for the line too, or the process could be gone before it is written. Whatever happens here is not the command's.
     */
    private void say(Integer status, PrintStream err) {
        boolean interrupted = Thread.interrupted(); // It would end the wait before the line is written.
        try {
            if (said.compareAndSet(false, true)) {
                write(status, err);
            }
            written.await(WRITE_LIMIT_MILLIS, TimeUnit.MILLISECONDS);
        } catch (InterruptedException e) {
            interrupted = true;
        } catch (RuntimeException | Error e) {
            written.countDown(); // No event.
        }
        if (interrupted) {
            Thread.currentThread().interrupt();
        }
    }

    private void write(Integer status, PrintStream err) {
        byte[] line = (JSON.writeToString(document(status)) + "\n").getBytes(StandardCharsets.UTF_8);
        // A thread that does not keep the process alive: a full pipe would hold this one for ever.
        Thread writer = new Thread(() -> {
            try {
                err.write(line, 0, line.length);
                err.flush();
            } finally {
                written.countDown();
            }
        }, "command-event");
        writer.setDaemon(true);
        writer.start();
    }

    /** @param status null if the command was stopped: only then is it interrupted, not if it had just ended */
    private synchronized Map<String, Object> document(Integer status) {
        if (status == null) {
            reason("interrupted").unknown();
        }
        long nanos = System.nanoTime() - startNanos;
        Instant end = start.plusNanos(nanos);
        boolean success = status != null && status == 0;

        Map<String, Object> document = new LinkedHashMap<>();
        document.put("@timestamp", end.toString());
        document.put("log", ordered("level", unknown ? "WARN" : success ? "INFO" : "ERROR", "logger", LOGGER));
        document.put("process", ordered("pid", ProcessHandle.current().pid(), "exit_code", status));
        document.put("service", ordered("name", service, "version", program.getPackage().getImplementationVersion()));
        document.put("message", command + (status == null ? " was stopped" : " ended with exit status " + status));
        document.put("event", ordered("kind", "event", "action", command, "start", start.toString(), "end", end.toString(),
                "duration", nanos, "outcome", unknown ? "unknown" : success ? "success" : "failure", "reason", reason));
        if (error != null) {
            document.put("error", Map.of("type", error));
        }
        Map<String, Object> own = ordered("outcome", outcome, "connector", connector);
        own.putAll(ids);
        if (!operations.isEmpty()) {
            own.put("operation", Map.of("id", operations.stream().limit(MAX_OPERATIONS).toList()));
            counts.put("operations", (long) operations.size());
        }
        if (!counts.isEmpty()) {
            own.put("counts", new LinkedHashMap<>(counts)); // It is written while a command that was stopped still counts.
        }
        if (!own.isEmpty()) {
            document.put("identivyr", own);
        }
        document.put("ecs", Map.of("version", "8.11"));
        return document;
    }

    /** Names and values in turn, without those that have no value. */
    private static Map<String, Object> ordered(Object... namesAndValues) {
        Map<String, Object> map = new LinkedHashMap<>();
        for (int i = 0; i < namesAndValues.length; i += 2) {
            if (namesAndValues[i + 1] != null) {
                map.put((String) namesAndValues[i], namesAndValues[i + 1]);
            }
        }
        return map;
    }
}
