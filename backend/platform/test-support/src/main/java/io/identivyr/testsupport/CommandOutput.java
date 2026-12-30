package io.identivyr.testsupport;

import static org.assertj.core.api.Assertions.assertThat;

import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import java.util.function.IntSupplier;
import java.util.regex.Pattern;
import net.minidev.json.parser.JSONParser;
import net.minidev.json.parser.ParseException;

/**
 * What a command printed: the lines for a person, and the one event for a machine. The event is held to a closed list of
 * fields, each with the form of its values, so that a text that comes from anywhere else is a failure of the test.
 *
 * @param event the fields by their path, such as {@code event.outcome}
 */
public record CommandOutput(String text, Map<String, Object> event, String line) {

    /** What the tests of SG-2 look for in the output of the executor. The event must never be what they find. */
    private static final List<String> WORDS_OF_THE_GATE = List.of("ledger", "sqlite", "another executor", "protect");
    private static final String INSTANT = "\\d{4}-\\d\\d-\\d\\dT\\d\\d:\\d\\d:\\d\\d(\\.\\d{1,9})?Z";
    private static final String UUID = "[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}";
    private static final String CODE = "[a-z][a-z0-9.:-]{0,63}";
    private static final Map<String, String> FIELDS = Map.ofEntries(
            Map.entry("@timestamp", INSTANT), Map.entry("log.level", "INFO|WARN|ERROR"), Map.entry("log.logger", "io\\.identivyr\\.command"),
            Map.entry("process.pid", "\\d+"), Map.entry("process.exit_code", "\\d"), Map.entry("service.name", "identivyr-[a-z-]+"),
            Map.entry("service.version", "[0-9][0-9A-Za-z.-]*"), Map.entry("message", "[a-z-]+ (was stopped|ended with exit status \\d)"),
            Map.entry("event.kind", "event"), Map.entry("event.action", "[a-z-]+"), Map.entry("event.start", INSTANT), Map.entry("event.end", INSTANT),
            Map.entry("event.duration", "\\d+"), Map.entry("event.outcome", "success|failure|unknown"), Map.entry("event.reason", CODE),
            Map.entry("error.type", "java\\.[a-z.]+\\.[A-Za-z]+"), Map.entry("identivyr.outcome", "[A-Z_]+"),
            Map.entry("identivyr.connector", "hr-csv|kubernetes|postgresql|active-directory|keycloak|midpoint"), Map.entry("identivyr.run.id", UUID),
            Map.entry("identivyr.evaluation.sequence", "\\d+"), Map.entry("identivyr.operation.id", "\\[\"" + UUID + "\"(,\"" + UUID + "\")*]"),
            Map.entry("ecs.version", "8\\.11"));
    private static final Pattern COUNT = Pattern.compile("identivyr\\.counts\\.[a-z-]+");

    /** Exactly one event, on a line of its own, small enough to be one write to a pipe. */
    public static CommandOutput of(int status, String printed) {
        CommandOutput output = find(printed);
        assertThat(output.event).as(printed).containsEntry("process.exit_code", status).containsEntry("message",
                output.event.get("event.action") + " ended with exit status " + status);
        assertThat(output.event.get("event.outcome")).as(printed).isIn(status == 0 ? List.of("success") : List.of("failure", "unknown"));
        return output;
    }

    /** The same, of a process whose end is not that of the command. */
    public static CommandOutput find(String printed) {
        List<String> lines = printed.lines().filter(l -> l.contains("\"logger\":\"io.identivyr.command\"")).toList();
        assertThat(lines).as(printed).hasSize(1);
        String line = lines.getFirst();
        assertThat(printed).contains(line + "\n");
        assertThat(line.getBytes(StandardCharsets.UTF_8)).hasSizeLessThan(4096);
        if (line.contains("identivyr-executor")) {
            assertThat(line.toLowerCase(java.util.Locale.ROOT)).doesNotContain(WORDS_OF_THE_GATE);
        }

        Map<String, Object> event = new TreeMap<>();
        try {
            flatten("", (Map<?, ?>) new JSONParser(JSONParser.MODE_RFC4627).parse(line), event);
        } catch (ParseException e) {
            throw new AssertionError("not JSON: " + line, e);
        }
        event.forEach((field, value) -> {
            String form = COUNT.matcher(field).matches() ? "\\d+" : FIELDS.get(field);
            assertThat(form).as("a field that is not in the list: %s", field).isNotNull();
            assertThat(value.toString()).as(field).matches(form);
        });
        assertThat(event).containsKeys("@timestamp", "log.level", "process.pid", "service.name", "event.action", "event.start", "event.end",
                "event.duration", "event.outcome", "ecs.version");
        assertThat(event.get("log.level")).isEqualTo(Map.of("success", "INFO", "unknown", "WARN", "failure", "ERROR").get(event.get("event.outcome")));
        assertThat(java.time.Duration.between(java.time.Instant.parse((String) event.get("event.start")), java.time.Instant.parse((String) event.get("event.end"))))
                .hasNanos(((Number) event.get("event.duration")).longValue());
        return new CommandOutput(printed.replace(line + "\n", ""), event, line);
    }

    /** Runs a command that prints to the streams of the process. The text is that of both. */
    public static CommandOutput capture(IntSupplier command) {
        ByteArrayOutputStream bytes = new ByteArrayOutputStream();
        int status = CommandStreams.run(bytes, bytes, command);
        return of(status, bytes.toString(StandardCharsets.UTF_8));
    }

    public int status() {
        return ((Number) event.get("process.exit_code")).intValue();
    }

    public Object get(String field) {
        return event.get(field);
    }

    /** The counts by name. */
    public Map<String, Long> counts() {
        Map<String, Long> counts = new TreeMap<>();
        event.forEach((field, value) -> {
            if (COUNT.matcher(field).matches()) {
                counts.put(field.substring("identivyr.counts.".length()), ((Number) value).longValue());
            }
        });
        return counts;
    }

    private static void flatten(String prefix, Map<?, ?> values, Map<String, Object> into) {
        values.forEach((k, v) -> {
            if (v instanceof Map<?, ?> m) {
                flatten(prefix + k + ".", m, into);
            } else {
                into.put(prefix + k, v);
            }
        });
    }
}
