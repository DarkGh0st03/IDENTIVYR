package io.identivyr.app.core.projection;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;
import tools.jackson.databind.JsonNode;

/**
 * The fields of the answers of one request, with the types seen in them. A field that some objects lack ends in {@code ?}, the elements
 * of a list are {@code []}, and keys that are data ({@link #DATA}) are {@code *}.
 */
final class AnswerShape {

    /** Objects whose keys are data or codes, not fields. */
    private static final Set<String> DATA = Set.of("epochs", "facts", "outcomeByCurrency", "outcomeBySource", "nativeKinds",
            "operatorIndications", "identityFindings");

    private final Map<String, Set<String>> types = new TreeMap<>();
    private final Map<String, Integer> objects = new HashMap<>();
    private final Map<String, Integer> present = new HashMap<>();

    AnswerShape add(JsonNode answer) {
        walk("", answer, false);
        return this;
    }

    private void walk(String path, JsonNode node, boolean data) {
        types.computeIfAbsent(path, p -> new TreeSet<>()).add(type(node));
        if (node.isArray()) {
            node.forEach(element -> walk(path + "[]", element, false));
        } else if (node.isObject()) {
            objects.merge(path, 1, Integer::sum);
            for (Map.Entry<String, JsonNode> field : node.properties()) {
                String child = (path.isEmpty() ? "" : path + ".") + (data ? "*" : field.getKey());
                present.merge(child, 1, Integer::sum);
                walk(child, field.getValue(), data || DATA.contains(field.getKey()));
            }
        }
    }

    private static String type(JsonNode n) {
        return n.isNull() ? "null" : n.isString() ? "string" : n.isBoolean() ? "boolean" : n.isIntegralNumber() ? "integer"
                : n.isNumber() ? "number" : n.isArray() ? "array" : "object";
    }

    /** Field to types, joined by {@code |}. */
    Map<String, String> fields() {
        Map<String, String> out = new TreeMap<>();
        types.forEach((path, t) -> {
            int dot = path.lastIndexOf('.');
            boolean field = !path.isEmpty() && !path.endsWith("[]") && !path.endsWith("*");
            boolean sometimes = field && present.get(path) < objects.get(dot < 0 ? "" : path.substring(0, dot));
            out.put(path + (sometimes ? "?" : ""), String.join("|", t));
        });
        return out;
    }

    /** What a client written for {@code before} could no longer read. More fields are not among it. */
    static List<String> incompatibilities(Map<String, String> before, Map<String, String> now) {
        List<String> out = new ArrayList<>();
        before.forEach((key, oldTypes) -> {
            boolean optional = key.endsWith("?");
            String field = optional ? key.substring(0, key.length() - 1) : key;
            String types = now.getOrDefault(field, now.get(field + "?"));
            if (types == null) {
                out.add("field removed: " + field);
                return;
            }
            if (!optional && !now.containsKey(field)) {
                out.add("field not always present any more: " + field);
            }
            Set<String> then = new TreeSet<>(List.of(oldTypes.split("\\|")));
            Set<String> today = new TreeSet<>(List.of(types.split("\\|")));
            Set<String> lost = new TreeSet<>(then);
            lost.removeAll(today);
            lost.remove("null");
            if (!then.containsAll(today) || !lost.isEmpty()) {
                out.add("type changed: " + field + ", from " + oldTypes + " to " + types);
            }
        });
        return out;
    }
}
