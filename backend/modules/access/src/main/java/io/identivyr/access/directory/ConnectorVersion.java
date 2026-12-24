package io.identivyr.access.directory;

import java.util.Arrays;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Which versions of the Active Directory connector can be believed about memberships (ADR-040 §4). One before {@value #FIRST_SOUND}
 * took a member list that it may not read for an empty one, and a member for another account of nearly the same name, and
 * recorded both as completely read. Nothing in such a run tells which of its memberships are wrong, so it supports no answer.
 */
final class ConnectorVersion {

    static final String FIRST_SOUND = "0.2.0";
    /** On every UNKNOWN that a new complete discovery with a later connector would decide. */
    static final String SUPERSEDED = "evidence-from-superseded-connector";

    private static final int[] FIRST = {0, 2, 0};
    private static final Pattern NUMBERS = Pattern.compile("([0-9]{1,9})\\.([0-9]{1,9})\\.([0-9]{1,9})(-.+)?(\\+.*)?");

    private ConnectorVersion() {
    }

    /** A version that is not known or cannot be compared is too old, and so is a preliminary one of the first sound version. */
    static boolean sound(String version) {
        Matcher m = NUMBERS.matcher(version == null ? "" : version);
        if (!m.matches()) {
            return false;
        }
        int c = Arrays.compare(new int[] {Integer.parseInt(m.group(1)), Integer.parseInt(m.group(2)), Integer.parseInt(m.group(3))}, FIRST);
        return c > 0 || c == 0 && m.group(4) == null;
    }
}
