package io.identivyr.approval;

import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Map;
import java.util.TreeMap;

/**
 * The one JSON form of operations and grants: a flat object of printable ASCII strings and non-negative
 * integers up to 2<sup>53</sup>−1, keys sorted, no whitespace, only {@code "} and {@code \} escaped. Every
 * such text is its own form under the JSON Canonicalization Scheme (RFC 8785).
 *
 * <p>{@link #read} accepts exactly what {@link #write} produces: a text that parses but is not canonical
 * (another key order, whitespace, a duplicate key, another escape) is refused, so one digest never stands
 * for two readings.
 */
final class CanonicalJson {

    static final int MAX_BYTES = 8 * 1024;
    private static final long MAX_INTEGER = (1L << 53) - 1;

    private final String text;
    private int at;

    private CanonicalJson(String text) {
        this.text = text;
    }

    static byte[] write(Map<String, Object> values) {
        StringBuilder out = new StringBuilder("{");
        for (Map.Entry<String, Object> e : new TreeMap<>(values).entrySet()) {
            if (out.length() > 1) {
                out.append(',');
            }
            string(out, e.getKey());
            out.append(':');
            switch (e.getValue()) {
                case String s -> string(out, s);
                case Long n when n >= 0 && n <= MAX_INTEGER -> out.append(n.longValue());
                case null, default -> throw new IllegalArgumentException("unsupported value of " + e.getKey());
            }
        }
        return out.append('}').toString().getBytes(StandardCharsets.US_ASCII);
    }

    static Map<String, Object> read(byte[] bytes) {
        if (bytes == null || bytes.length > MAX_BYTES) {
            throw new IllegalArgumentException("document is missing or exceeds " + MAX_BYTES + " bytes");
        }
        Map<String, Object> values = new CanonicalJson(new String(bytes, StandardCharsets.US_ASCII)).object();
        if (!Arrays.equals(write(values), bytes)) {
            throw new IllegalArgumentException("document is not in canonical form");
        }
        return values;
    }

    private static void string(StringBuilder out, String value) {
        out.append('"');
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            if (c < 0x20 || c > 0x7e) {
                throw new IllegalArgumentException("only printable ASCII is supported");
            }
            if (c == '"' || c == '\\') {
                out.append('\\');
            }
            out.append(c);
        }
        out.append('"');
    }

    /**
     * A lenient reading: duplicates, trailing text and the like are not looked for here, because {@link #read}
     * compares the whole text with what {@link #write} makes of the values.
     */
    private Map<String, Object> object() {
        Map<String, Object> values = new TreeMap<>();
        expect('{');
        do {
            String key = string();
            expect(':');
            Object value = peek() == '"' ? string() : integer();
            values.put(key, value);
        } while (next() == ',');
        return values;
    }

    private String string() {
        expect('"');
        StringBuilder out = new StringBuilder();
        for (char c = next(); c != '"'; c = next()) {
            out.append(c == '\\' ? next() : c);
        }
        return out.toString();
    }

    private Long integer() {
        int start = at;
        while (peek() >= '0' && peek() <= '9') {
            at++;
        }
        return Long.valueOf(text.substring(start, at));
    }

    private void expect(char c) {
        if (next() != c) {
            throw malformed();
        }
    }

    private char next() {
        char c = peek();
        at++;
        return c;
    }

    private char peek() {
        if (at >= text.length()) {
            throw malformed();
        }
        return text.charAt(at);
    }

    private static IllegalArgumentException malformed() {
        return new IllegalArgumentException("document is not in canonical form");
    }
}
