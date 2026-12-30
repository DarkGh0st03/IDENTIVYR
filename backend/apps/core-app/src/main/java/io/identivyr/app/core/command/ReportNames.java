package io.identivyr.app.core.command;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * The names of the fields of a report, as the administration API writes names. The table is given: a field that is not in it and
 * is written with an underscore is a defect, not another spelling.
 */
public final class ReportNames {

    private final Map<String, String> names;

    public ReportNames(Map<String, String> names) {
        this.names = Map.copyOf(names);
    }

    @SuppressWarnings("unchecked")
    public Map<String, Object> named(Map<String, Object> document) {
        return (Map<String, Object>) value(document);
    }

    private Object value(Object value) {
        if (value instanceof List<?> list) {
            return list.stream().map(this::value).toList();
        }
        if (!(value instanceof Map<?, ?> map)) {
            return value;
        }
        Map<String, Object> out = new LinkedHashMap<>();
        map.forEach((key, v) -> {
            String name = names.getOrDefault((String) key, (String) key);
            if (name.contains("_")) {
                throw new IllegalStateException("no name for the field " + key);
            }
            out.put(name, value(v));
        });
        return out;
    }
}
