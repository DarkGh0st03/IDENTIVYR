package io.identivyr.observation;

import java.nio.charset.StandardCharsets;
import java.util.Collections;
import java.util.Map;
import java.util.TreeMap;
import java.util.regex.Pattern;

/**
 * The attribute values a source asserted for one object in one observation: a sorted map from
 * attribute name to text. An attribute that is absent was not asserted by the source in that
 * observation (for example an empty termination date); absence is not a value.
 *
 * <p>Typed interpretation (dates, flags) belongs to each object type's schema, not to the
 * observation. Values never hold secret material ({@link SecretValuePolicy}).
 */
public record Facts(Map<String, String> values) {

    public static final int MAX_ATTRIBUTES = 64;
    public static final int MAX_VALUE_LENGTH = 1024;
    static final Pattern NAME = Pattern.compile("[a-z][a-z0-9_]{0,63}");

    public Facts {
        Checks.present(values, "facts");
        if (values.size() > MAX_ATTRIBUTES) {
            throw new InvalidObservationException("facts exceed " + MAX_ATTRIBUTES + " attributes");
        }
        TreeMap<String, String> sorted = new TreeMap<>();
        values.forEach((name, value) -> {
            Checks.match(name, NAME, "attribute name");
            Checks.text(value, "value of attribute " + name, MAX_VALUE_LENGTH);
            SecretValuePolicy.check(name, value);
            sorted.put(name, value);
        });
        values = Collections.unmodifiableSortedMap(sorted);
    }

    public static Facts of(Map<String, String> values) {
        return new Facts(values);
    }

    /**
     * Canonical encoding, the input of the fact digest that decides whether an observation changes
     * an object's current version: for each attribute in name order, the name, the value's length in
     * UTF-16 code units, a colon and the value, each attribute ending with a newline. Unambiguous,
     * because names cannot contain {@code =} and every value is length-prefixed.
     */
    public byte[] canonicalBytes() {
        StringBuilder out = new StringBuilder();
        values.forEach((name, value) -> out.append(name).append('=').append(value.length()).append(':')
                .append(value).append('\n'));
        return out.toString().getBytes(StandardCharsets.UTF_8);
    }

    @Override
    public String toString() {
        return "Facts" + values.keySet();
    }
}
