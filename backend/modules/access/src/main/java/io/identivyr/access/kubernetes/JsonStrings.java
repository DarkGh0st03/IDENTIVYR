package io.identivyr.access.kubernetes;

import java.util.ArrayList;
import java.util.Collection;
import java.util.List;
import java.util.Optional;

/** A JSON array of strings, and nothing else: how the connector records the lists of a rule. */
final class JsonStrings {

    private final String text;
    private int at;

    private JsonStrings(String text) {
        this.text = text;
    }

    static String write(Collection<String> values) {
        StringBuilder out = new StringBuilder("[");
        for (String v : values) {
            out.append(out.length() == 1 ? "\"" : ",\"");
            for (char c : v.toCharArray()) {
                if (c == '"' || c == '\\') {
                    out.append('\\').append(c);
                } else if (c < 0x20 || c == 0x7f) {
                    out.append(String.format("\\u%04x", (int) c));
                } else {
                    out.append(c);
                }
            }
            out.append('"');
        }
        return out.append(']').toString();
    }

    /** Empty if the text is anything but one array of strings: the caller must not read it as an empty list. */
    static Optional<List<String>> read(String text) {
        try {
            return Optional.of(new JsonStrings(text).array());
        } catch (IllegalArgumentException | StringIndexOutOfBoundsException e) {
            return Optional.empty();
        }
    }

    private List<String> array() {
        List<String> out = new ArrayList<>();
        expect('[');
        if (peek() == ']') {
            at++;
        } else {
            out.add(string());
            while (peek() == ',') {
                at++;
                out.add(string());
            }
            expect(']');
        }
        if (!text.substring(at).isBlank()) {
            throw new IllegalArgumentException("text after the array");
        }
        return List.copyOf(out);
    }

    private String string() {
        expect('"');
        StringBuilder out = new StringBuilder();
        while (true) {
            char c = text.charAt(at++);
            if (c == '"') {
                return out.toString();
            }
            if (c < 0x20) {
                throw new IllegalArgumentException("a control character in a string");
            }
            out.append(c == '\\' ? escaped() : c);
        }
    }

    private char escaped() {
        char c = text.charAt(at++);
        return switch (c) {
            case '"', '\\', '/' -> c;
            case 'b' -> '\b';
            case 'f' -> '\f';
            case 'n' -> '\n';
            case 'r' -> '\r';
            case 't' -> '\t';
            case 'u' -> {
                String hex = text.substring(at, at + 4);
                if (!hex.chars().allMatch(d -> Character.digit(d, 16) >= 0 && d < 0x80)) {
                    throw new IllegalArgumentException("an escape that is not hexadecimal");
                }
                at += 4;
                yield (char) Integer.parseInt(hex, 16);
            }
            default -> throw new IllegalArgumentException("an unknown escape");
        };
    }

    private char peek() {
        while (" \t\r\n".indexOf(text.charAt(at)) >= 0) {
            at++;
        }
        return text.charAt(at);
    }

    private void expect(char c) {
        if (peek() != c) {
            throw new IllegalArgumentException("not an array of strings");
        }
        at++;
    }
}
