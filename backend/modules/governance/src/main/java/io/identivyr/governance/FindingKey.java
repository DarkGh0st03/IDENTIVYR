package io.identivyr.governance;

import io.identivyr.access.EntityRef;
import java.util.Objects;
import java.util.regex.Pattern;

/**
 * What a finding is about, stable across evaluations: the rule, the source and the native id of the object, and
 * of the related object where the rule is about a pair (a member and its group, a person and a pair of groups). No run, no time, no name.
 */
public record FindingKey(String value) implements Comparable<FindingKey> {

    static final Pattern PATTERN = Pattern.compile("G(0[1-9]|10):[0-9a-f]{64}");

    public FindingKey {
        if (value == null || !PATTERN.matcher(value).matches()) {
            throw new IllegalArgumentException("not a finding key");
        }
    }

    /** {@code related} is null where the rule is about one object. */
    public static FindingKey of(Rule rule, EntityRef object, EntityRef related) {
        Objects.requireNonNull(rule, "rule");
        Objects.requireNonNull(object, "object");
        return new FindingKey(rule + ":" + new Canonical("idv-governance-key/1").value(rule).ref(object).ref(related).hex());
    }

    public Rule rule() {
        return Rule.valueOf(value.substring(0, 3));
    }

    @Override
    public int compareTo(FindingKey other) {
        return value.compareTo(other.value);
    }
}
