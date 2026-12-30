package io.identivyr.app.readplane.connector.keycloak;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import tools.jackson.core.JacksonException;
import tools.jackson.core.JsonParser;
import tools.jackson.core.JsonToken;
import tools.jackson.databind.json.JsonMapper;

/**
 * The fields wanted from a JSON object, by name and at any depth. Everything else in an answer is skipped by the parser
 * and never becomes a value: names, email addresses and free attributes of people, and the free attributes of clients,
 * where someone may have written a secret under a name that Keycloak does not mask.
 */
record Shape(Map<String, Shape> fields) {

    private static final JsonMapper JSON = JsonMapper.builder().build();
    private static final Shape VALUE = new Shape(Map.of());

    /** Field names; {@code a.b} is the field {@code b} of {@code a}, an object or a list of objects; {@code *} is any name. */
    static Shape of(String... paths) {
        Map<String, Shape> fields = new LinkedHashMap<>();
        for (String path : paths) {
            int dot = path.indexOf('.');
            String name = dot < 0 ? path : path.substring(0, dot);
            Shape inner = dot < 0 ? VALUE : of(path.substring(dot + 1));
            fields.merge(name, inner, Shape::with);
        }
        return new Shape(fields);
    }

    private Shape with(Shape other) {
        Map<String, Shape> both = new LinkedHashMap<>(fields);
        other.fields.forEach((name, inner) -> both.merge(name, inner, Shape::with));
        return new Shape(both);
    }

    /** The wanted fields of one object. A value is text, a number or a boolean, as text; a list holds values or objects. */
    record Selected(Map<String, Object> values) {

        Optional<String> text(String name) {
            return values.get(name) instanceof String s && !s.isEmpty() ? Optional.of(s) : Optional.empty();
        }

        boolean isTrue(String name) {
            return "true".equals(values.get(name));
        }

        Selected object(String name) {
            return values.get(name) instanceof Selected s ? s : new Selected(Map.of());
        }

        /** The objects of a list; none if the field is not there. */
        List<Selected> objects(String name) {
            return values.get(name) instanceof List<?> l ? l.stream().filter(Selected.class::isInstance).map(Selected.class::cast).toList() : List.of();
        }

        /** The first text of a list, as Keycloak writes the settings of a component. */
        Optional<String> first(String name) {
            return values.get(name) instanceof List<?> l && !l.isEmpty() && l.getFirst() instanceof String s && !s.isEmpty()
                    ? Optional.of(s) : Optional.empty();
        }
    }

    /** The objects of an answer that is a list, or empty if it is not a list of objects. */
    Optional<List<Selected>> list(byte[] body) {
        try (JsonParser p = JSON.createParser(body)) {
            if (p.nextToken() != JsonToken.START_ARRAY) {
                return Optional.empty();
            }
            List<Selected> out = new ArrayList<>();
            while (p.nextToken() == JsonToken.START_OBJECT) {
                out.add(read(p));
            }
            return p.currentToken() == JsonToken.END_ARRAY && p.nextToken() == null ? Optional.of(out) : Optional.empty();
        } catch (JacksonException e) {
            return Optional.empty();
        }
    }

    /** An answer that is one object, or empty if it is anything else. */
    Optional<Selected> object(byte[] body) {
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

    private Selected read(JsonParser p) {
        Map<String, Object> out = new LinkedHashMap<>();
        while (p.nextToken() == JsonToken.PROPERTY_NAME) {
            Shape wanted = fields.getOrDefault(p.currentName(), fields.get("*"));
            String name = wanted == null ? null : p.currentName();
            JsonToken value = p.nextToken();
            if (wanted == null) {
                p.skipChildren();
            } else if (value == JsonToken.START_OBJECT) {
                if (wanted.fields.isEmpty()) {
                    p.skipChildren();
                } else {
                    out.put(name, wanted.read(p));
                }
            } else if (value == JsonToken.START_ARRAY) {
                List<Object> items = new ArrayList<>();
                while (p.nextToken() != JsonToken.END_ARRAY) {
                    if (p.currentToken() == JsonToken.START_OBJECT && !wanted.fields.isEmpty()) {
                        items.add(wanted.read(p));
                    } else if (p.currentToken().isScalarValue() && p.currentToken() != JsonToken.VALUE_NULL) {
                        items.add(p.getString());
                    } else {
                        p.skipChildren();
                    }
                }
                out.put(name, items);
            } else if (value != JsonToken.VALUE_NULL) {
                out.put(name, p.getString());
            }
        }
        return new Selected(out);
    }
}
