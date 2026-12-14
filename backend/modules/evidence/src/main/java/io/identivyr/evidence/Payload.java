package io.identivyr.evidence;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.TreeMap;
import java.util.regex.Pattern;

/**
 * Minimized, structured event payload with one canonical JSON form.
 *
 * <p>The payload carries only the facts an event needs beyond its fixed fields (SR-028). Its shape
 * is restricted so that it has exactly one serialization, which is what the hash chain covers:
 *
 * <ul>
 *   <li>a JSON object whose keys match {@code [a-z][a-zA-Z0-9_]{0,63}}, sorted by code point (the
 *       keys are ASCII, so code point, UTF-16 and byte order agree);
 *   <li>values: strings, integers within ±(2<sup>53</sup>−1) (exact in every JSON implementation),
 *       booleans, lists of these, and nested payloads; no {@code null} (omit the key instead) and no
 *       floating-point numbers;
 *   <li>strings without control characters or unpaired surrogates; only {@code "} and {@code \} are
 *       escaped; every other character is written as itself in UTF-8;
 *   <li>no whitespace between tokens.
 * </ul>
 *
 * <p>The result is a subset of the JSON Canonicalization Scheme (RFC 8785): every canonical payload
 * is also its own JCS form.
 *
 * <p>Secret exclusion (SR-027, ST25): keys that name a credential (for example {@code password},
 * {@code token}, {@code apiKey}) and values that look like a bearer token, a JWT or a PEM block are
 * rejected, so that an event cannot carry them by mistake. This is a safety net, not a classifier:
 * callers must still put only minimized facts into payloads.
 */
public final class Payload {

    /** Largest canonical form, in UTF-8 bytes. The database enforces the same limit. */
    public static final int MAX_BYTES = 16 * 1024;
    static final int MAX_DEPTH = 4;
    static final int MAX_ENTRIES = 64;
    static final int MAX_STRING_LENGTH = 1024;
    static final int MAX_LIST_SIZE = 64;
    static final long MAX_SAFE_INTEGER = (1L << 53) - 1;

    private static final Pattern KEY = Pattern.compile("[a-z][a-zA-Z0-9_]{0,63}");
    private static final List<String> SECRET_KEY_PARTS = List.of(
            "password", "passwd", "passphrase", "secret", "token", "authorization", "cookie",
            "credential", "privatekey", "apikey", "accesskey", "bearer");
    private static final List<String> SECRET_KEYS = List.of("otp", "totp", "otpcode", "pin", "jwt");
    private static final Pattern SECRET_VALUE = Pattern.compile(
            "(?i)(\\bbearer\\s+\\S)|(eyJ[A-Za-z0-9_-]{6,}\\.[A-Za-z0-9_-]{6,}\\.)|(-----BEGIN [A-Z ]+-----)");

    private static final Payload EMPTY = new Payload(new TreeMap<>());

    private final Map<String, Object> entries;
    private final String canonicalJson;

    private Payload(TreeMap<String, Object> entries) {
        this.entries = Collections.unmodifiableMap(entries);
        this.canonicalJson = render(this.entries);
        if (utf8Length(canonicalJson) > MAX_BYTES) {
            throw new IllegalArgumentException("payload exceeds " + MAX_BYTES + " bytes");
        }
        if (depth(this.entries) > MAX_DEPTH) {
            throw new IllegalArgumentException("payload nesting exceeds " + MAX_DEPTH + " levels");
        }
    }

    public static Payload empty() {
        return EMPTY;
    }

    public static Builder builder() {
        return new Builder();
    }

    /** The canonical JSON form; the exact text that is stored and hashed. */
    public String canonicalJson() {
        return canonicalJson;
    }

    /** Read-only view of the entries, sorted by key. */
    public Map<String, Object> entries() {
        return entries;
    }

    public boolean isEmpty() {
        return entries.isEmpty();
    }

    @Override
    public boolean equals(Object other) {
        return other instanceof Payload p && p.canonicalJson.equals(canonicalJson);
    }

    @Override
    public int hashCode() {
        return canonicalJson.hashCode();
    }

    @Override
    public String toString() {
        return canonicalJson;
    }

    /** Builds a payload; every value is validated when it is added. */
    public static final class Builder {

        private final TreeMap<String, Object> entries = new TreeMap<>();

        private Builder() {
        }

        public Builder put(String key, String value) {
            return add(key, string(key, value));
        }

        public Builder put(String key, long value) {
            return add(key, integer(key, value));
        }

        public Builder put(String key, boolean value) {
            return add(key, value);
        }

        public Builder put(String key, Payload value) {
            if (value == null) {
                throw new IllegalArgumentException("payload value of '" + key + "' is null");
            }
            return add(key, value);
        }

        /** Adds a list of strings, integers ({@link Integer} or {@link Long}), booleans or payloads. */
        public Builder put(String key, List<?> values) {
            if (values == null) {
                throw new IllegalArgumentException("payload value of '" + key + "' is null");
            }
            if (values.size() > MAX_LIST_SIZE) {
                throw new IllegalArgumentException("payload list '" + key + "' exceeds " + MAX_LIST_SIZE + " items");
            }
            List<Object> copy = new ArrayList<>(values.size());
            for (Object value : values) {
                copy.add(element(key, value));
            }
            return add(key, Collections.unmodifiableList(copy));
        }

        public Payload build() {
            return new Payload(new TreeMap<>(entries));
        }

        private Builder add(String key, Object value) {
            if (key == null || !KEY.matcher(key).matches()) {
                throw new IllegalArgumentException("payload key must match " + KEY.pattern());
            }
            String normalized = key.toLowerCase(Locale.ROOT).replace("_", "");
            for (String part : SECRET_KEY_PARTS) {
                if (normalized.contains(part) || SECRET_KEYS.contains(normalized)) {
                    throw new IllegalArgumentException(
                            "payload key '" + key + "' names a credential; credentials never enter the ledger");
                }
            }
            if (entries.containsKey(key)) {
                throw new IllegalArgumentException("duplicate payload key '" + key + "'");
            }
            if (entries.size() >= MAX_ENTRIES) {
                throw new IllegalArgumentException("payload exceeds " + MAX_ENTRIES + " entries");
            }
            entries.put(key, value);
            return this;
        }

        private static Object element(String key, Object value) {
            return switch (value) {
                case null -> throw new IllegalArgumentException("payload list '" + key + "' contains null");
                case String s -> string(key, s);
                case Long l -> integer(key, l);
                case Integer i -> integer(key, i.longValue());
                case Boolean b -> b;
                case Payload p -> p;
                default -> throw new IllegalArgumentException(
                        "payload list '" + key + "' contains an unsupported value type " + value.getClass().getSimpleName());
            };
        }

        private static String string(String key, String value) {
            if (value == null) {
                throw new IllegalArgumentException("payload value of '" + key + "' is null; omit the key instead");
            }
            if (value.length() > MAX_STRING_LENGTH) {
                throw new IllegalArgumentException("payload value of '" + key + "' exceeds " + MAX_STRING_LENGTH + " characters");
            }
            Text.requireWellFormed(value, "payload value of '" + key + "'");
            if (SECRET_VALUE.matcher(value).find()) {
                throw new IllegalArgumentException(
                        "payload value of '" + key + "' looks like a credential; credentials never enter the ledger");
            }
            return value;
        }

        private static Long integer(String key, long value) {
            if (value > MAX_SAFE_INTEGER || value < -MAX_SAFE_INTEGER) {
                throw new IllegalArgumentException("payload integer '" + key + "' is outside ±(2^53-1)");
            }
            return value;
        }
    }

    // --- Canonical rendering -------------------------------------------------------------------

    private static String render(Map<String, Object> entries) {
        StringBuilder out = new StringBuilder();
        renderObject(entries, out);
        return out.toString();
    }

    private static void renderObject(Map<String, Object> entries, StringBuilder out) {
        out.append('{');
        boolean first = true;
        for (Map.Entry<String, Object> entry : entries.entrySet()) {
            if (!first) {
                out.append(',');
            }
            first = false;
            renderString(entry.getKey(), out);
            out.append(':');
            renderValue(entry.getValue(), out);
        }
        out.append('}');
    }

    private static void renderValue(Object value, StringBuilder out) {
        switch (value) {
            case String s -> renderString(s, out);
            case Long l -> out.append(l.longValue());
            case Boolean b -> out.append(b.booleanValue());
            case Payload p -> renderObject(p.entries, out);
            case List<?> list -> {
                out.append('[');
                for (int i = 0; i < list.size(); i++) {
                    if (i > 0) {
                        out.append(',');
                    }
                    renderValue(list.get(i), out);
                }
                out.append(']');
            }
            default -> throw new IllegalStateException("unexpected payload value " + value.getClass());
        }
    }

    private static void renderString(String value, StringBuilder out) {
        out.append('"');
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            if (c == '"' || c == '\\') {
                out.append('\\');
            }
            out.append(c);
        }
        out.append('"');
    }

    private static int depth(Map<String, Object> entries) {
        int max = 0;
        for (Object value : entries.values()) {
            max = Math.max(max, depthOf(value));
        }
        return 1 + max;
    }

    private static int depthOf(Object value) {
        if (value instanceof Payload p) {
            return depth(p.entries);
        }
        if (value instanceof List<?> list) {
            int max = 0;
            for (Object item : list) {
                max = Math.max(max, depthOf(item));
            }
            return max;
        }
        return 0;
    }

    static int utf8Length(String value) {
        int bytes = 0;
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            if (c < 0x80) {
                bytes += 1;
            } else if (c < 0x800) {
                bytes += 2;
            } else if (Character.isHighSurrogate(c)) {
                bytes += 4;
                i++;
            } else {
                bytes += 3;
            }
        }
        return bytes;
    }
}
