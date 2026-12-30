package io.identivyr.testsupport.api;

import io.identivyr.testsupport.api.JsonSchema.Result;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.springframework.web.util.UriUtils;
import tools.jackson.core.JacksonException;
import tools.jackson.core.StreamReadFeature;
import tools.jackson.databind.DeserializationFeature;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;
import tools.jackson.databind.node.ObjectNode;

/**
 * An OpenAPI 3.1 description of one application (NFR-018), and what it says of a request and its answer. Of OpenAPI it knows what the
 * descriptions of this product use; {@link #parts} reads all of it, so that anything else fails.
 */
public final class ApiDescription {

    private static final JsonMapper JSON = JsonMapper.builder().enable(StreamReadFeature.STRICT_DUPLICATE_DETECTION)
            .enable(DeserializationFeature.FAIL_ON_TRAILING_TOKENS).build();
    /** Headers that say something to the client of an API. The others are the same for every answer. */
    static final Set<String> HEADERS = Set.of("WWW-Authenticate", "Retry-After", "Location");
    /** Our own word: the answer has a body in some cases and none in others, which its description says. */
    private static final String MAY_BE_ABSENT = "x-body-may-be-absent";
    /** Our own word: where a browser that is not signed in is sent to sign in, before it is known whether anything is there. */
    private static final String SIGN_IN_FIRST = "x-sign-in-first";
    private static final Set<String> METHODS = Set.of("get", "put", "post", "delete", "options", "head", "patch", "trace");
    private static final Set<String> READ_ONLY = Set.of("GET", "HEAD", "OPTIONS");
    /** What an address that is not described may answer: nothing is there, or nothing is said about it. */
    private static final Set<Integer> NOTHING_THERE = Set.of(400, 401, 403, 404, 405, 429, 503);

    /** A part of the description, after its reference if it is one. */
    private record Located(JsonNode node, String pointer) {
    }

    /** @param names the names of the parameters in the path, in order */
    record Operation(String route, Pattern path, List<String> names, JsonNode node, String pointer, boolean services) {
    }

    /**
     * One request and its answer.
     *
     * @param query the parameters of the URL
     * @param read the parameters that the application asked for
     * @param services whether it came to the port for services, which asks for a client certificate
     * @param headers of the answer: the names of {@link #HEADERS} that it has, with their value
     */
    record Exchange(boolean services, String method, String path, Map<String, List<String>> query, Set<String> read, byte[] body, int status,
            String contentType, Map<String, String> headers, byte[] answer) {
    }

    private final Path file;
    private final JsonNode root;
    private final Map<String, Operation> operations = new TreeMap<>();

    private ApiDescription(Path file) {
        this.file = file;
        this.root = JsonSchema.file(file.toAbsolutePath().normalize().toUri());
        Set<String> certificates = new TreeSet<>();
        root.path("components").path("securitySchemes").properties().stream()
                .filter(s -> s.getValue().path("type").asString("").equals("mutualTLS")).forEach(s -> certificates.add(s.getKey()));
        root.path("paths").properties().forEach(path -> path.getValue().properties().stream().filter(m -> METHODS.contains(m.getKey())).forEach(m -> {
            List<String> names = Pattern.compile("\\{([^}]+)}").matcher(path.getKey()).results().map(r -> r.group(1)).toList();
            Pattern pattern = Pattern.compile("\\Q" + path.getKey().replaceAll("\\{[^}]+}", "\\\\E([^/]+)\\\\Q") + "\\E");
            String route = m.getKey().toUpperCase(Locale.ROOT) + " " + path.getKey();
            boolean services = m.getValue().path("security").valueStream().anyMatch(s -> certificates.containsAll(s.propertyNames()) && !s.isEmpty());
            operations.put(route, new Operation(route, pattern, names, m.getValue(), pointer("paths", path.getKey(), m.getKey()), services));
        }));
    }

    public static ApiDescription read(Path file) {
        return new ApiDescription(file);
    }

    /** What is wrong with it by the official schema of OpenAPI 3.1, which leaves the schemas inside it to {@link #parts}. */
    public List<String> errors() {
        return JsonSchema.resource("/openapi/oas-3.1-schema-2022-10-07.json").errors(root);
    }

    /** Method and path of every operation, as the application writes them. */
    public Set<String> routes() {
        return new TreeSet<>(operations.keySet());
    }

    /** The names of the parameters of one place, {@code query} or {@code path}. */
    public Set<String> parameters(String route, String in) {
        Set<String> out = new TreeSet<>();
        parameters(operations.get(route)).stream().filter(p -> p.node().get("in").asString().equals(in))
                .forEach(p -> out.add(p.node().get("name").asString()));
        return out;
    }

    /** The schema of a parameter, after its reference if it is one. */
    public JsonNode parameter(String route, String name) {
        return parameters(operations.get(route)).stream().filter(p -> p.node().get("name").asString().equals(name)).findFirst()
                .map(p -> located(p.pointer() + "/schema").node()).orElseThrow();
    }

    /** The values of each schema that is only a list of names. */
    public Map<String, Set<String>> enumerations() {
        Map<String, Set<String>> out = new TreeMap<>();
        root.path("components").path("schemas").properties().stream().filter(s -> s.getValue().has("enum")).forEach(s -> {
            Set<String> values = new TreeSet<>();
            s.getValue().get("enum").forEach(v -> values.add(v.asString()));
            out.put(s.getKey(), values);
        });
        return out;
    }

    /** Whether a query parameter is mandatory. */
    public boolean required(String route, String name) {
        return parameters(operations.get(route)).stream().map(Located::node).filter(p -> p.get("name").asString().equals(name))
                .anyMatch(p -> p.path("required").asBoolean(false));
    }

    public Set<Integer> statuses(String route) {
        Set<Integer> out = new TreeSet<>();
        operations.get(route).node().get("responses").propertyNames().forEach(s -> out.add(Integer.valueOf(s)));
        return out;
    }

    /** Whether the answer is a page for people, whose content is not described. */
    boolean page(String route) {
        return operations.get(route).node().path("tags").valueStream().anyMatch(t -> t.asString().equals("pages"));
    }

    /** What {@link ShowsApi} can name: the {@link #parts} of every route, and each status as {@code GET /path 200}. */
    public Set<String> all() {
        Set<String> out = new TreeSet<>();
        operations.keySet().forEach(route -> out.addAll(all(route)));
        return out;
    }

    Set<String> all(String route) {
        if (!operations.containsKey(route)) {
            throw new IllegalArgumentException("the description has no route " + route);
        }
        Set<String> out = parts(route);
        statuses(route).forEach(status -> out.add(route + " " + status));
        return out;
    }

    /** Everything that the answers of a route can use of the description, see {@link JsonSchema#parts}. An error has one field, always. */
    public Set<String> parts(String route) {
        Set<String> out = new TreeSet<>();
        Operation operation = operations.get(route);
        operation.node().get("responses").propertyNames().stream().filter(status -> status.charAt(0) < '4').forEach(status -> {
            Located response = located(operation.pointer() + "/responses/" + status);
            response.node().path("content").propertyNames().stream().filter(ApiDescription::json)
                    .forEach(type -> out.addAll(schema(response.pointer() + pointer("content", type, "schema")).parts()));
        });
        return named(out);
    }

    /**
     * Where the bodies of the requests and of all the answers, errors included, could have something that is not described, see
     * {@link JsonSchema#open}: there the comparison would say nothing. Schemas in files of their own are included.
     */
    public Set<String> open() {
        Set<String> out = new TreeSet<>();
        for (Operation operation : operations.values()) {
            List<String> bodies = new ArrayList<>(List.of(operation.pointer() + "/requestBody"));
            operation.node().get("responses").propertyNames().forEach(status -> bodies.add(located(operation.pointer() + "/responses/" + status).pointer()));
            for (String body : bodies) {
                root.at(body).path("content").propertyNames()
                        .forEach(type -> out.addAll(schema(body + pointer("content", type, "schema")).open()));
            }
        }
        return out;
    }

    /** The schemas in files of their own have their own tests. */
    private Set<String> named(Set<String> parts) {
        Set<String> out = new TreeSet<>();
        String own = file.getFileName() + "#";
        parts.stream().filter(p -> p.startsWith(own)).forEach(p -> out.add(p.substring(own.length()).replaceFirst("^/components/schemas/", "")));
        return out;
    }

    /** The schemas of the bodies of the requests: every reference leads somewhere and every keyword is known. */
    public Set<String> requestParts(String route) {
        Operation operation = operations.get(route);
        Set<String> out = new TreeSet<>();
        operation.node().path("requestBody").path("content").propertyNames()
                .forEach(type -> out.addAll(schema(operation.pointer() + "/requestBody" + pointer("content", type, "schema")).parts()));
        return out;
    }

    /**
     * Bodies that differ from a good one by one field, and whether the description permits each: every field left out, every field null, and
     * one field more in every object. The tests of the route send them all: what is permitted must not be refused, and the rest must be.
     */
    public Map<String, Boolean> variants(String route, String good) {
        Operation operation = operations.get(route);
        JsonSchema schema = schema(operation.pointer() + "/requestBody" + pointer("content", "application/json", "schema"));
        JsonNode body = JSON.readTree(good);
        if (!schema.errors(body).isEmpty()) {
            throw new IllegalArgumentException(route + ": the body to start from is not as described: " + schema.errors(body));
        }
        List<JsonNode> bodies = new ArrayList<>();
        vary(body, body, bodies);
        Map<String, Boolean> out = new LinkedHashMap<>();
        bodies.forEach(b -> out.put(b.toString(), schema.errors(b).isEmpty()));
        return out;
    }

    /** Changes {@code node}, a part of {@code body}, in one way at a time and puts it back as it was. */
    private static void vary(JsonNode body, JsonNode node, List<JsonNode> out) {
        if (node instanceof ObjectNode object) {
            for (String name : List.copyOf(object.propertyNames())) {
                JsonNode value = object.get(name);
                vary(body, value, out);
                object.putNull(name);
                out.add(body.deepCopy());
                object.remove(name);
                out.add(body.deepCopy());
                object.set(name, value);
            }
            object.put("notDescribed", "x");
            out.add(body.deepCopy());
            object.remove("notDescribed");
        } else if (node.isArray()) {
            node.forEach(item -> vary(body, item, out));
        }
    }

    /** The names that a form sends. */
    public Set<String> requestFields(String route) {
        Set<String> out = new TreeSet<>();
        operations.get(route).node().path("requestBody").path("content").path("application/x-www-form-urlencoded").path("schema").path("properties")
                .propertyNames().forEach(out::add);
        return out;
    }

    Optional<Operation> operation(boolean services, String method, String path) {
        String described = method.equals("HEAD") ? "GET" : method; // the server answers the first as the second
        return operations.values().stream().filter(o -> o.services() == services && o.route().startsWith(described + " ") && o.path().matcher(path).matches())
                // A name goes before a parameter: evaluations/latest is not evaluations/{sequence}.
                .min(Comparator.comparingInt(o -> o.names().size()));
    }

    /** What is wrong with the exchange, by the description. */
    Result judge(Exchange e) {
        Optional<Operation> found = operation(e.services(), e.method(), e.path());
        List<String> problems = new ArrayList<>();
        Set<String> used = new TreeSet<>();
        if (found.isEmpty()) {
            if (!NOTHING_THERE.contains(e.status()) && !signInFirst(e) && !onlyTheMethods(e)) {
                problems.add("the route is not described and answers " + e.status());
            }
            return new Result(problems, used);
        }
        Operation operation = found.get();
        if (e.method().equals("HEAD")) {
            // As a GET, whose answer has a body only if the application wrote one. It shows nothing of the description.
            return new Result(compared(operation, e, new TreeSet<>()).problems(), used);
        }
        return compared(operation, e, used);
    }

    private boolean signInFirst(Exchange e) {
        JsonNode rule = root.path(SIGN_IN_FIRST);
        return !rule.isMissingNode() && READ_ONLY.contains(e.method()) && !e.services() && e.status() == 302 && e.answer().length == 0
                && Pattern.matches(rule.get("addresses").asString(), e.path())
                && Pattern.matches(rule.get("location").asString(), e.headers().getOrDefault("Location", ""));
    }

    /** OPTIONS on an address that is described: the server names its methods, and nothing else. */
    private boolean onlyTheMethods(Exchange e) {
        return e.method().equals("OPTIONS") && e.status() == 200 && e.answer().length == 0
                && operations.values().stream().anyMatch(o -> o.services() == e.services() && o.path().matcher(e.path()).matches());
    }

    private Result compared(Operation operation, Exchange e, Set<String> used) {
        List<String> problems = new ArrayList<>();
        used.add(operation.route() + " " + e.status());
        if (!page(operation.route())) { // what protects the pages reads parameters of its own
            parameters(operation, e, problems);
        }
        body(operation, e, problems);
        if (!operation.node().path("responses").has(String.valueOf(e.status()))) {
            problems.add("the status " + e.status() + " is not described");
            return new Result(problems, used);
        }
        Located response = located(operation.pointer() + "/responses/" + e.status());
        for (String name : HEADERS) {
            JsonNode header = response.node().path("headers").path(name);
            String value = e.headers().get(name);
            if (value != null && header.isMissingNode()) {
                problems.add("the header " + name + " is not described");
            } else if (value == null && header.path("required").asBoolean(false)) {
                problems.add("the header " + name + " is missing");
            } else if (value != null) {
                schema(response.pointer() + pointer("headers", name, "schema")).errors(typed(header.get("schema"), value)).forEach(p -> problems.add("the header " + name + ": " + p));
            }
        }
        JsonNode content = response.node().path("content");
        boolean mayBeAbsent = e.method().equals("HEAD") || response.node().path(MAY_BE_ABSENT).asBoolean(false);
        if (content.isEmpty() || (e.answer().length == 0 && mayBeAbsent)) {
            if (e.answer().length != 0) {
                problems.add("there is a body, and none is described");
            }
            return new Result(problems, used);
        }
        String type = e.contentType() == null ? "" : e.contentType().replaceAll(";.*", "").trim();
        if (!content.has(type)) {
            problems.add("the content type '" + type + "' is not described");
        } else if (json(type)) {
            try {
                Result result = schema(response.pointer() + pointer("content", type, "schema")).check(JSON.readTree(e.answer()));
                problems.addAll(result.problems());
                used.addAll(named(result.used()));
            } catch (JacksonException wrong) {
                problems.add("the body is not JSON");
            }
        }
        return new Result(problems, used);
    }

    private void parameters(Operation operation, Exchange e, List<String> problems) {
        List<Located> described = parameters(operation);
        Set<String> query = parameters(operation.route(), "query");
        boolean answered = e.status() < 300;
        for (String name : e.read()) {
            if (!query.contains(name)) {
                problems.add("the application reads the parameter " + name + ", which is not described");
            }
        }
        if (!answered) {
            return;
        }
        Matcher path = operation.path().matcher(e.path());
        path.matches();
        for (Located located : described) {
            JsonNode parameter = located.node();
            String name = parameter.get("name").asString();
            List<String> values = parameter.get("in").asString().equals("path") ? List.of(UriUtils.decode(path.group(operation.names().indexOf(name) + 1), StandardCharsets.UTF_8))
                    : e.query().getOrDefault(name, List.of());
            if (query.contains(name) && !e.read().contains(name)) {
                problems.add("the application answers without reading the parameter " + name);
            }
            if (values.isEmpty() && parameter.path("required").asBoolean(false)) {
                problems.add("the application answers without the parameter " + name);
            }
            if (values.size() > 1) {
                problems.add("the application answers with the parameter " + name + " twice");
            }
            for (String value : values) {
                schema(located.pointer() + "/schema").errors(typed(parameter.get("schema"), value)).forEach(p -> problems.add("the application accepts the parameter " + name + ": " + p));
            }
        }
        e.query().keySet().stream().filter(name -> !query.contains(name))
                .forEach(name -> problems.add("the application answers with the parameter " + name + ", which is not described"));
    }

    private void body(Operation operation, Exchange e, List<String> problems) {
        if (e.status() >= 300 || operation.node().path("requestBody").path("content").path("application/json").isMissingNode()) {
            return;
        }
        try {
            schema(operation.pointer() + "/requestBody" + pointer("content", "application/json", "schema")).errors(JSON.readTree(e.body()))
                    .forEach(p -> problems.add("the application accepts a request whose body is not as described: " + p));
        } catch (JacksonException wrong) {
            problems.add("the application accepts a request whose body is not JSON");
        }
    }

    private List<Located> parameters(Operation operation) {
        List<Located> out = new ArrayList<>();
        for (int i = 0; i < operation.node().path("parameters").size(); i++) {
            out.add(located(operation.pointer() + "/parameters/" + i));
        }
        return out;
    }

    private Located located(String pointer) {
        JsonNode node = root.at(pointer);
        return node.has("$ref") ? located(node.get("$ref").asString().substring(1)) : new Located(node, pointer);
    }

    private JsonSchema schema(String pointer) {
        return JsonSchema.of(file, pointer);
    }

    private static boolean json(String type) {
        return type.equals("application/json");
    }

    /** A value of a URL or of a header, as the schema means it. */
    private JsonNode typed(JsonNode schema, String value) {
        JsonNode meant = schema.has("$ref") ? root.at(schema.get("$ref").asString().substring(1)) : schema;
        return meant.path("type").asString("").equals("integer") && value.matches("-?[0-9]{1,30}")
                ? JSON.getNodeFactory().numberNode(new BigInteger(value)) : JSON.getNodeFactory().stringNode(value);
    }

    private static String pointer(String... names) {
        StringBuilder out = new StringBuilder();
        for (String name : names) {
            out.append('/').append(name.replace("~", "~0").replace("/", "~1"));
        }
        return out.toString();
    }
}
