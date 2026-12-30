package io.identivyr.app.readplane.connector.midpoint;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import tools.jackson.core.JacksonException;
import tools.jackson.core.JsonParser;
import tools.jackson.core.JsonToken;
import tools.jackson.databind.json.JsonMapper;

/**
 * The fields that an answer may hold, by name and at any depth. The reader's rights name every field that midPoint gives it,
 * so a field that is not here means that the rights are not those expected: it is refused, not left out, and its value is
 * never read ({@link UnexpectedFieldException}).
 *
 * @param fields the fields wanted, or known and left out
 * @param use what becomes of the value
 */
record Shape(Map<String, Shape> fields, Use use) {

    enum Use {
        /** The value is wanted. */
        TAKE,
        /** A name, wanted without its translations: midPoint writes one that has them as an object, and any other as text. */
        NAME,
        /** Only that the field is there is wanted: its value becomes the text {@code present}. */
        NOTE,
        /** The field is known and its value is skipped. */
        SKIP
    }

    /** An answer holds a field that nobody asked for. Neither its name nor its value is said: a name can be somebody's. */
    static final class UnexpectedFieldException extends Exception {
        private static final long serialVersionUID = 1L;
    }

    static final String PRESENT = "present";
    private static final Shape TRANSLATED = Shape.of("orig", "-norm", "-lang", "-translation");
    private static final JsonMapper JSON = JsonMapper.builder().build();
    /** What midPoint writes on any object for whoever parses it. */
    private static final Set<String> SYNTAX = Set.of("@ns", "@type", "@id");

    /**
     * Fields by path: {@code a.b} is the field {@code b} of {@code a}, an object or a list of objects. A path that starts with
     * {@code -} is known and skipped, one that starts with {@code ?} is only noted, one that starts with {@code ~} is a name, and the
     * field {@code *} is any other.
     */
    static Shape of(String... paths) {
        Shape out = new Shape(new LinkedHashMap<>(), Use.TAKE);
        for (String path : paths) {
            Use use = switch (path.charAt(0)) {
                case '-' -> Use.SKIP;
                case '?' -> Use.NOTE;
                case '~' -> Use.NAME;
                default -> Use.TAKE;
            };
            Shape at = out;
            String[] names = (use == Use.TAKE ? path : path.substring(1)).split("\\.");
            for (int i = 0; i < names.length; i++) {
                Use here = i == names.length - 1 ? use : Use.TAKE;
                at = at.fields.computeIfAbsent(names[i], n -> new Shape(new LinkedHashMap<>(), here));
            }
        }
        return out;
    }

    /** The fields of one object. midPoint writes a list of one as the one itself, so every field may be asked for as a list. */
    record Selected(Map<String, List<Object>> values) {

        /** The only value; empty if there is none, or more than one. */
        Optional<String> text(String name) {
            List<Object> v = values.getOrDefault(name, List.of());
            return v.size() == 1 && v.getFirst() instanceof String s && !s.isEmpty() ? Optional.of(s) : Optional.empty();
        }

        List<String> texts(String name) {
            return values.getOrDefault(name, List.of()).stream().filter(String.class::isInstance).map(String.class::cast).toList();
        }

        List<Selected> objects(String name) {
            return values.getOrDefault(name, List.of()).stream().filter(Selected.class::isInstance).map(Selected.class::cast).toList();
        }

        /** The only object of this name; one without fields if there is none, or more than one. */
        Selected object(String name) {
            List<Selected> all = objects(name);
            return all.size() == 1 ? all.getFirst() : new Selected(Map.of());
        }

        boolean has(String name) {
            return values.containsKey(name);
        }
    }

    /** An answer that is one object, or empty if it is anything else. */
    Optional<Selected> read(byte[] body) throws UnexpectedFieldException {
        try (JsonParser p = JSON.createParser(body)) {
            if (p.nextToken() != JsonToken.START_OBJECT) {
                return Optional.empty();
            }
            Selected out = read(p);
            return p.nextToken() == null ? Optional.of(out) : Optional.empty();
        } catch (JacksonException e) {
            return Optional.empty();
        }
    }

    private Selected read(JsonParser p) throws UnexpectedFieldException {
        Map<String, List<Object>> out = new LinkedHashMap<>();
        while (p.nextToken() == JsonToken.PROPERTY_NAME) {
            String name = p.currentName();
            Shape shape = fields.get(name);
            if (shape == null && SYNTAX.contains(name)) {
                shape = new Shape(Map.of(), Use.SKIP);
            }
            if (shape == null) {
                shape = fields.get("*");
                name = "*";
            }
            if (shape == null) {
                throw new UnexpectedFieldException();
            }
            JsonToken value = p.nextToken();
            if (shape.use == Use.SKIP || shape.use == Use.NOTE) {
                p.skipChildren();
                if (shape.use == Use.NOTE) {
                    out.put(name, List.of(PRESENT));
                }
                continue;
            }
            List<Object> values = new ArrayList<>();
            if (value == JsonToken.START_ARRAY) {
                while (p.nextToken() != JsonToken.END_ARRAY) {
                    shape.value(p, values);
                }
            } else {
                shape.value(p, values);
            }
            if (out.put(name, values) != null) {
                // A name twice in one object: which one counts is not known.
                throw new UnexpectedFieldException();
            }
        }
        return new Selected(out);
    }

    private void value(JsonParser p, List<Object> values) throws UnexpectedFieldException {
        if (p.currentToken() == JsonToken.START_OBJECT && !fields.isEmpty()) {
            values.add(read(p));
        } else if (p.currentToken() == JsonToken.START_OBJECT && use == Use.NAME) {
            values.add(TRANSLATED.read(p).text("orig").orElseThrow(UnexpectedFieldException::new));
        } else if (p.currentToken().isScalarValue() && fields.isEmpty()) {
            if (p.currentToken() != JsonToken.VALUE_NULL) {
                values.add(p.getString());
            }
        } else {
            // Text where an object was expected, or the reverse.
            throw new UnexpectedFieldException();
        }
    }
}
