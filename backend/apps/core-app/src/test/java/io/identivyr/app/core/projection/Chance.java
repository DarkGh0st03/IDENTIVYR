package io.identivyr.app.core.projection;

import java.util.regex.Pattern;

/**
 * What differs at every execution in an audit event or in the log, and says nothing of what was observed: SHA-256 digests, instants and
 * the number of the process. A short value such as {@code e7001} or {@code 20012} can stand in them by chance, so a test that looks for
 * observed content takes them out first. Everything else stays, also what only resembles them.
 */
final class Chance {

    private static final Pattern VALUES = Pattern.compile("(?<![0-9A-Za-z])(?:[0-9a-f]{64}"
            + "|[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\\.[0-9]{1,9})?Z"
            + "|(?<=\"pid\":)[0-9]+|(?<=with PID )[0-9]+)(?![0-9A-Za-z])");

    private Chance() {
    }

    static String without(String text) {
        return VALUES.matcher(text).replaceAll("#");
    }
}
