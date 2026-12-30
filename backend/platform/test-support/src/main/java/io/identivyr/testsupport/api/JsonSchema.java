package io.identivyr.testsupport.api;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.net.URI;
import java.net.URISyntaxException;
import java.net.URL;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.DateTimeException;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.regex.Pattern;
import java.util.stream.IntStream;
import java.util.stream.Stream;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

/**
 * Checks a document against the part of JSON Schema 2020-12 that the product's schemas, the descriptions of its APIs and the official
 * schema of OpenAPI 3.1 use, without a library. A keyword it does not know is an error, never ignored. The formats {@code date-time},
 * {@code duration} and {@code uuid} are checked; {@code date-time} is a time as the product writes it, in UTC.
 */
public final class JsonSchema {

    private static final Set<String> NOTES = Set.of("$schema", "$id", "$defs", "$comment", "$dynamicAnchor", "title", "description", "default",
            "examples", "deprecated", "then", "else");
    private static final Map<URI, JsonNode> FILES = new ConcurrentHashMap<>();

    /** A place in a file. */
    private record Place(URI file, String pointer) {

        JsonNode node() {
            JsonNode node = JsonSchema.file(file).at(pointer);
            if (node.isMissingNode()) {
                throw new IllegalStateException("nothing at " + this);
            }
            return node;
        }

        Place child(String... names) {
            StringBuilder out = new StringBuilder(pointer);
            for (String name : names) {
                out.append('/').append(name.replace("~", "~0").replace("/", "~1"));
            }
            return new Place(file, out.toString());
        }

        Place to(String reference) {
            if (reference.startsWith("#")) {
                return new Place(file, URI.create(reference).getFragment()); // also in a file of a jar, whose address resolves nothing
            }
            URI target = file.resolve(reference);
            String fragment = target.getFragment() == null ? "" : target.getFragment();
            try {
                return new Place(new URI(target.getScheme(), target.getSchemeSpecificPart(), null), fragment);
            } catch (URISyntaxException e) {
                throw new IllegalStateException(e);
            }
        }
    }

    /**
     * @param problems what is wrong, by place in the document; empty if it is valid
     * @param used the parts of the schemas that the document used, each a property that was there, or was absent and may be, or, where there are several, the type that a value had
     */
    public record Result(List<String> problems, Set<String> used) {
    }

    /** What one schema says of one value. */
    private static final class Verdict {

        private final List<String> problems = new ArrayList<>();
        private final Set<String> used = new HashSet<>();
        private final Set<String> properties = new HashSet<>();

        void must(boolean ok, String at, String problem) {
            if (!ok) {
                problems.add(at + " " + problem);
            }
        }

        /** Of another schema on the same value. */
        void add(Verdict other) {
            problems.addAll(other.problems);
            used.addAll(other.used);
            properties.addAll(other.properties);
        }

        /** Of a schema on a part of the value. */
        void addPart(Verdict other) {
            problems.addAll(other.problems);
            used.addAll(other.used);
        }

        boolean valid() {
            return problems.isEmpty();
        }
    }

    private final Place root;

    private JsonSchema(Place root) {
        this.root = root;
    }

    /** A schema that the application has among its resources. */
    public static JsonSchema load(String name) {
        return resource("/schemas/" + name);
    }

    static JsonSchema resource(String path) {
        URL url = JsonSchema.class.getResource(path);
        if (url == null) {
            throw new IllegalStateException("no resource " + path);
        }
        return new JsonSchema(new Place(URI.create(url.toString()), ""));
    }

    static JsonSchema of(Path file, String pointer) {
        return new JsonSchema(new Place(file.toAbsolutePath().normalize().toUri(), pointer));
    }

    static JsonNode file(URI uri) {
        return FILES.computeIfAbsent(uri, u -> {
            try (var in = u.getScheme().equals("file") ? Files.newInputStream(Path.of(u)) : u.toURL().openStream()) {
                return JsonMapper.shared().readTree(in);
            } catch (IOException e) {
                throw new UncheckedIOException(e);
            }
        });
    }

    /** What is wrong, by place; empty if the document is valid. */
    public List<String> errors(JsonNode document) {
        return check(document).problems();
    }

    public Result check(JsonNode document) {
        Verdict v = check(root, document, "$");
        return new Result(List.copyOf(v.problems), Set.copyOf(v.used));
    }

    /**
     * Everything that a document can use of this schema: see {@link Result#used}. Of the values of an {@code enum} only null is among
     * it. Reading it all also shows that every reference leads somewhere and every keyword is known.
     */
    Set<String> parts() {
        Set<String> out = new HashSet<>();
        parts(root, out, new HashSet<>());
        return out;
    }

    private static void parts(Place at, Set<String> out, Set<Place> done) {
        JsonNode schema = at.node();
        if (!done.add(at) || schema.isBoolean()) {
            return;
        }
        schema.properties().forEach(k -> {
            String keyword = k.getKey();
            switch (keyword) {
                case "$ref" -> parts(at.to(k.getValue().asString()), out, done);
                case "properties" -> k.getValue().properties().forEach(p -> {
                    if (!p.getValue().isBoolean()) { // false: it must not be there
                        out.add(name(at.child(keyword, p.getKey())));
                        if (optional(schema, p.getKey())) {
                            out.add(name(at.child(keyword, p.getKey())) + " as absent");
                        }
                        parts(at.child(keyword, p.getKey()), out, done);
                    }
                });
                case "items", "additionalProperties", "if", "then", "else" -> parts(at.child(keyword), out, done);
                case "allOf", "anyOf", "oneOf" -> {
                    for (int i = 0; i < k.getValue().size(); i++) {
                        if (!keyword.equals("allOf")) {
                            out.add(name(at.child(keyword, String.valueOf(i))));
                        }
                        parts(at.child(keyword, String.valueOf(i)), out, done);
                    }
                }
                case "type" -> {
                    if (k.getValue().isArray()) {
                        k.getValue().forEach(t -> out.add(name(at) + " as " + t.asString()));
                    }
                }
                case "enum" -> k.getValue().valueStream().filter(JsonNode::isNull).forEach(v -> out.add(name(at) + " as null"));
                default -> {
                    if (!SIMPLE.contains(keyword) && !NOTES.contains(keyword)) {
                        throw new IllegalStateException("keyword not supported: " + keyword + " at " + at);
                    }
                }
            }
        });
    }

    /**
     * The places where a value may have something that this schema does not say, so that nobody would notice it: an object with other fields
     * than those described, a list whose items are not described, a schema that says nothing. A map says so with a schema for its values.
     */
    Set<String> open() {
        Set<String> out = new HashSet<>();
        open(root, out, new HashSet<>());
        return out;
    }

    private static void open(Place at, Set<String> out, Set<Place> done) {
        JsonNode schema = at.node();
        if (!done.add(at) || schema.isBoolean() && !schema.asBoolean()) {
            return;
        }
        boolean closed = closed(at);
        boolean map = !schema.has("properties") && schema.path("additionalProperties").isObject();
        boolean list = types(schema).contains("array") && schema.path("maxItems").asInt(1) > 0;
        if ((schema.has("properties") || types(schema).contains("object")) && !closed && !map || list && !schema.has("items")
                || SAYING_WHAT.stream().noneMatch(schema::has)) {
            out.add(name(at));
        }
        if (schema.has("$ref")) {
            open(at.to(schema.get("$ref").asString()), out, done);
        }
        schema.path("properties").propertyNames().forEach(p -> open(at.child("properties", p), out, done));
        for (String keyword : List.of("items", "additionalProperties")) {
            if (schema.has(keyword)) {
                open(at.child(keyword), out, done);
            }
        }
        // In a closed schema an alternative only narrows fields that are described, and looked at, outside it.
        for (String keyword : List.of("allOf", "anyOf", "oneOf")) {
            for (int i = 0; i < schema.path(keyword).size(); i++) {
                Place part = at.child(keyword, String.valueOf(i));
                if (!closed || closed(part)) {
                    open(part, out, done);
                }
            }
        }
    }

    private static final Set<String> SAYING_WHAT = Set.of("$ref", "type", "const", "enum", "properties", "allOf", "anyOf", "oneOf");

    private static List<String> types(JsonNode schema) {
        JsonNode type = schema.path("type");
        return type.isArray() ? type.valueStream().map(JsonNode::asString).toList() : List.of(type.asString(""));
    }

    /** Whether an object may have no other fields than those of this schema, or of one that it always includes. */
    private static boolean closed(Place at) {
        JsonNode schema = at.node();
        return Stream.of("additionalProperties", "unevaluatedProperties").map(schema::path).anyMatch(n -> n.isBoolean() && !n.asBoolean())
                || schema.has("$ref") && closed(at.to(schema.get("$ref").asString()))
                || IntStream.range(0, schema.path("allOf").size()).anyMatch(i -> closed(at.child("allOf", String.valueOf(i))));
    }

    private static final Set<String> SIMPLE = Set.of("const", "pattern", "format", "minimum", "maximum", "minLength", "maxLength", "minItems",
            "maxItems", "uniqueItems", "required", "propertyNames", "minProperties", "maxProperties", "contains");

    private static String name(Place at) {
        String file = at.file().getPath() == null ? at.file().toString() : at.file().getPath();
        return file.substring(file.lastIndexOf('/') + 1) + "#" + at.pointer();
    }

    private static Verdict check(Place at, JsonNode value, String where) {
        Verdict out = new Verdict();
        JsonNode schema = at.node();
        if (schema.isBoolean()) {
            out.must(schema.asBoolean(), where, "is not allowed");
            return out;
        }
        for (Map.Entry<String, JsonNode> k : schema.properties()) {
            if (!k.getKey().equals("unevaluatedProperties")) {
                keyword(at, schema, k.getKey(), k.getValue(), value, where, out);
            }
        }
        // Last, because it is about what the others say.
        if (schema.has("unevaluatedProperties")) {
            Set<String> known = Set.copyOf(out.properties);
            value.properties().stream().filter(p -> !known.contains(p.getKey())).forEach(p -> {
                out.addPart(check(at.child("unevaluatedProperties"), p.getValue(), where + "." + p.getKey()));
                out.properties.add(p.getKey());
            });
        }
        return out;
    }

    private static void keyword(Place at, JsonNode schema, String keyword, JsonNode rule, JsonNode value, String where, Verdict out) {
        switch (keyword) {
            case "$ref" -> out.add(check(at.to(rule.asString()), value, where));
            case "$dynamicRef" -> out.add(check(anchor(at, rule.asString().substring(1)), value, where));
            case "type" -> {
                List<String> types = rule.isArray() ? rule.valueStream().map(JsonNode::asString).toList() : List.of(rule.asString());
                List<String> found = types.stream().filter(t -> is(value, t)).toList();
                out.must(!found.isEmpty(), where, "is not " + rule);
                if (rule.isArray()) {
                    found.forEach(t -> out.used.add(name(at) + " as " + t));
                }
            }
            case "const" -> out.must(rule.equals(value), where, "is not " + rule);
            case "enum" -> {
                out.must(rule.valueStream().anyMatch(value::equals), where, "is not in " + rule);
                if (value.isNull()) {
                    out.used.add(name(at) + " as null");
                }
            }
            case "pattern" -> out.must(!value.isString() || Pattern.compile(rule.asString()).matcher(value.asString()).find(), where, "is not like " + rule);
            case "format" -> out.must(!value.isString() || format(rule.asString(), value.asString()), where, "is no " + rule.asString());
            case "minimum" -> out.must(!value.isNumber() || value.decimalValue().compareTo(rule.decimalValue()) >= 0, where, "is too small");
            case "maximum" -> out.must(!value.isNumber() || value.decimalValue().compareTo(rule.decimalValue()) <= 0, where, "is too large");
            case "minLength" -> out.must(!value.isString() || length(value) >= rule.asInt(), where, "is too short");
            case "maxLength" -> out.must(!value.isString() || length(value) <= rule.asInt(), where, "is too long");
            case "minItems" -> out.must(!value.isArray() || value.size() >= rule.asInt(), where, "has too few items");
            case "maxItems" -> out.must(!value.isArray() || value.size() <= rule.asInt(), where, "has too many items");
            case "uniqueItems" -> out.must(!rule.asBoolean() || !value.isArray() || value.valueStream().distinct().count() == value.size(), where,
                    "has an item twice");
            case "minProperties" -> out.must(!value.isObject() || value.size() >= rule.asInt(), where, "has too few fields");
            case "maxProperties" -> out.must(!value.isObject() || value.size() <= rule.asInt(), where, "has too many fields");
            case "contains" -> out.must(!value.isArray() || value.valueStream().anyMatch(v -> check(at.child(keyword), v, where).valid()), where, "has no such item");
            case "items" -> {
                if (value.isArray()) {
                    for (int i = 0; i < value.size(); i++) {
                        out.addPart(check(at.child(keyword), value.get(i), where + "[" + i + "]"));
                    }
                }
            }
            case "required" -> rule.forEach(r -> out.must(!value.isObject() || value.has(r.asString()), where, "has no " + r));
            case "properties" -> rule.properties().stream().filter(p -> value.isObject()).forEach(p -> {
                Place property = at.child(keyword, p.getKey());
                if (!value.has(p.getKey())) {
                    if (optional(schema, p.getKey())) {
                        out.used.add(name(property) + " as absent");
                    }
                    return;
                }
                out.used.add(name(property));
                out.addPart(check(property, value.get(p.getKey()), where + "." + p.getKey()));
                out.properties.add(p.getKey());
            });
            case "patternProperties" -> rule.properties().forEach(p -> value.properties().stream()
                    .filter(f -> Pattern.compile(p.getKey()).matcher(f.getKey()).find()).forEach(f -> {
                        out.addPart(check(at.child(keyword, p.getKey()), f.getValue(), where + "." + f.getKey()));
                        out.properties.add(f.getKey());
                    }));
            case "additionalProperties" -> value.properties().stream().filter(f -> !named(schema, f.getKey())).forEach(f -> {
                out.addPart(check(at.child(keyword), f.getValue(), where + "." + f.getKey()));
                out.properties.add(f.getKey());
            });
            case "propertyNames" -> value.properties().forEach(f -> out.addPart(check(at.child(keyword),
                    JsonMapper.shared().getNodeFactory().stringNode(f.getKey()), where + "." + f.getKey() + " (its name)")));
            case "allOf" -> cases(at, keyword, rule, value, where).forEach(out::add);
            case "anyOf", "oneOf" -> {
                List<Verdict> all = cases(at, keyword, rule, value, where);
                List<Verdict> valid = all.stream().filter(Verdict::valid).toList();
                for (int i = 0; i < all.size(); i++) {
                    if (all.get(i).valid()) {
                        out.used.add(name(at.child(keyword, String.valueOf(i))));
                    }
                }
                if (valid.isEmpty()) {
                    // The case that fits best says what is wrong.
                    all.stream().min(Comparator.comparingInt(v -> v.problems.size())).ifPresent(v -> out.problems.addAll(v.problems));
                }
                out.must(!valid.isEmpty(), where, "is none of the cases");
                out.must(keyword.equals("anyOf") || valid.size() < 2, where, "is more than one of the cases");
                valid.forEach(out::add);
            }
            case "not" -> out.must(!check(at.child(keyword), value, where).valid(), where, "is what it must not be");
            case "if" -> {
                Verdict condition = check(at.child(keyword), value, where);
                if (condition.valid()) {
                    out.add(condition);
                }
                String then = condition.valid() ? "then" : "else";
                if (schema.has(then)) {
                    out.add(check(at.child(then), value, where));
                }
            }
            case "dependentSchemas" -> rule.properties().stream().filter(p -> value.isObject() && value.has(p.getKey()))
                    .forEach(p -> out.add(check(at.child(keyword, p.getKey()), value, where)));
            default -> {
                if (!NOTES.contains(keyword)) {
                    throw new IllegalStateException("keyword not supported: " + keyword + " at " + at);
                }
            }
        }
    }

    private static boolean optional(JsonNode schema, String field) {
        return schema.path("required").valueStream().noneMatch(r -> r.asString().equals(field));
    }

    private static List<Verdict> cases(Place at, String keyword, JsonNode rule, JsonNode value, String where) {
        List<Verdict> out = new ArrayList<>();
        for (int i = 0; i < rule.size(); i++) {
            out.add(check(at.child(keyword, String.valueOf(i)), value, where));
        }
        return out;
    }

    /** One file has one schema with the anchor, so that a dynamic reference is a plain one. */
    private static Place anchor(Place at, String anchor) {
        return new Place(at.file(), "").node().get("$defs").properties().stream()
                .filter(d -> d.getValue().path("$dynamicAnchor").asString("").equals(anchor)).findFirst()
                .map(d -> new Place(at.file(), "").child("$defs", d.getKey())).orElseThrow();
    }

    private static boolean named(JsonNode schema, String field) {
        return schema.path("properties").has(field) || schema.path("patternProperties").properties().stream()
                .anyMatch(p -> Pattern.compile(p.getKey()).matcher(field).find());
    }

    private static int length(JsonNode text) {
        return text.asString().codePointCount(0, text.asString().length());
    }

    private static boolean format(String format, String value) {
        try {
            return switch (format) {
                case "date-time" -> value.endsWith("Z") && Instant.parse(value) != null;
                case "duration" -> Duration.parse(value) != null;
                case "uuid" -> UUID.fromString(value).toString().equals(value);
                case "uri", "uri-reference" -> URI.create(value) != null;
                case "regex" -> Pattern.compile(value) != null;
                case "media-range" -> true;
                default -> throw new IllegalStateException("format not supported: " + format);
            };
        } catch (DateTimeException | IllegalArgumentException e) {
            return false;
        }
    }

    private static boolean is(JsonNode value, String type) {
        return switch (type) {
            case "object" -> value.isObject();
            case "array" -> value.isArray();
            case "string" -> value.isString();
            case "integer" -> value.isIntegralNumber();
            case "number" -> value.isNumber();
            case "boolean" -> value.isBoolean();
            case "null" -> value.isNull();
            default -> throw new IllegalStateException("type not supported: " + type);
        };
    }
}
