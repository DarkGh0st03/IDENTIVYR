package io.identivyr.app.core.access;

import java.io.IOException;
import java.io.InputStream;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import java.util.regex.Pattern;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

/**
 * Checks a document against the part of JSON Schema 2020-12 that the product's schemas use, without a library. A keyword it
 * does not know is an error, never ignored.
 */
public final class JsonSchema {

    private static final Set<String> NOTES = Set.of("$schema", "$id", "$defs", "title", "description");
    private final JsonNode root;

    private JsonSchema(JsonNode root) {
        this.root = root;
    }

    public static JsonSchema load(String name) {
        try (InputStream in = JsonSchema.class.getResourceAsStream("/schemas/" + name)) {
            return new JsonSchema(JsonMapper.shared().readTree(in));
        } catch (IOException e) {
            throw new IllegalStateException(e);
        }
    }

    /** What is wrong, by place; empty if the document is valid. */
    public List<String> errors(JsonNode document) {
        List<String> out = new ArrayList<>();
        check(root, document, "$", out);
        return out;
    }

    private boolean valid(JsonNode schema, JsonNode value) {
        List<String> out = new ArrayList<>();
        check(schema, value, "$", out);
        return out.isEmpty();
    }

    private void check(JsonNode schema, JsonNode value, String at, List<String> out) {
        if (schema.isBoolean()) {
            must(schema.asBoolean(), at, "is not allowed", out);
            return;
        }
        schema.properties().forEach(k -> {
            JsonNode rule = k.getValue();
            switch (k.getKey()) {
                case "$ref" -> check(root.at(rule.asString().substring(1)), value, at, out);
                case "type" -> must(rule.isArray() ? rule.valueStream().anyMatch(t -> is(value, t.asString())) : is(value, rule.asString()),
                        at, "is not " + rule, out);
                case "const" -> must(rule.equals(value), at, "is not " + rule, out);
                case "enum" -> must(rule.valueStream().anyMatch(value::equals), at, "is not in " + rule, out);
                case "pattern" -> must(!value.isString() || Pattern.compile(rule.asString()).matcher(value.asString()).find(), at, "is not like " + rule, out);
                case "minimum" -> must(!value.isNumber() || value.asLong() >= rule.asLong(), at, "is too small", out);
                case "minLength" -> must(!value.isString() || value.asString().length() >= rule.asInt(), at, "is too short", out);
                case "minItems" -> must(!value.isArray() || value.size() >= rule.asInt(), at, "has too few items", out);
                case "maxItems" -> must(!value.isArray() || value.size() <= rule.asInt(), at, "has too many items", out);
                case "items" -> {
                    if (value.isArray()) {
                        for (int i = 0; i < value.size(); i++) {
                            check(rule, value.get(i), at + "[" + i + "]", out);
                        }
                    }
                }
                case "required" -> rule.forEach(r -> must(!value.isObject() || value.has(r.asString()), at, "has no " + r, out));
                case "properties" -> rule.properties().forEach(p -> {
                    if (value.has(p.getKey())) {
                        check(p.getValue(), value.get(p.getKey()), at + "." + p.getKey(), out);
                    }
                });
                case "additionalProperties" -> value.properties().forEach(p -> {
                    if (!schema.has("properties") || !schema.get("properties").has(p.getKey())) {
                        check(rule, p.getValue(), at + "." + p.getKey(), out);
                    }
                });
                case "oneOf" -> must(rule.valueStream().filter(s -> valid(s, value)).count() == 1, at, "is not exactly one of the cases", out);
                case "allOf" -> rule.forEach(s -> check(s, value, at, out));
                case "anyOf" -> must(rule.valueStream().anyMatch(s -> valid(s, value)), at, "is none of the cases", out);
                default -> {
                    if (!NOTES.contains(k.getKey())) {
                        throw new IllegalStateException("keyword not supported: " + k.getKey());
                    }
                }
            }
        });
    }

    private static boolean is(JsonNode value, String type) {
        return switch (type) {
            case "object" -> value.isObject();
            case "array" -> value.isArray();
            case "string" -> value.isString();
            case "integer" -> value.isIntegralNumber();
            case "boolean" -> value.isBoolean();
            case "null" -> value.isNull();
            default -> throw new IllegalStateException("type not supported: " + type);
        };
    }

    private static void must(boolean ok, String at, String problem, List<String> out) {
        if (!ok) {
            out.add(at + " " + problem);
        }
    }
}
