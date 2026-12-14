package io.identivyr.evidence;

import java.util.regex.Pattern;

/**
 * What an event is about.
 *
 * @param type kind of target, lower case, for example {@code ledger} or {@code admin_session}
 * @param id identifier of the target within its kind
 */
public record Target(String type, String id) {

    private static final Pattern TYPE = Pattern.compile("[a-z][a-z0-9_]{0,63}");

    public Target {
        Text.requireMatch(type, TYPE, "target type");
        Text.require(id, "target id", 256);
    }
}
