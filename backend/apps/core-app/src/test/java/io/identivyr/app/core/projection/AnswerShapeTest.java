package io.identivyr.app.core.projection;

import static org.assertj.core.api.Assertions.assertThat;

import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;
import tools.jackson.databind.json.JsonMapper;

class AnswerShapeTest {

    private static final String BEFORE = "{\"id\":\"a\",\"count\":1,\"next\":null,\"items\":[{\"n\":1,\"x\":true},{\"n\":2}],\"facts\":{\"k\":\"v\"}}";

    private static Map<String, String> shape(String... answers) {
        AnswerShape shape = new AnswerShape();
        for (String a : answers) {
            shape.add(JsonMapper.shared().readTree(a));
        }
        return shape.fields();
    }

    private static List<String> change(String from, String to) {
        assertThat(BEFORE).contains(from);
        return AnswerShape.incompatibilities(shape(BEFORE), shape(BEFORE.replace(from, to)));
    }

    @Test
    void fieldsAndTypes() {
        assertThat(shape(BEFORE, BEFORE.replace("null", "\"c\""))).containsExactlyInAnyOrderEntriesOf(Map.of("", "object", "id", "string",
                "count", "integer", "next", "null|string", "items", "array", "items[]", "object", "items[].n", "integer", "items[].x?", "boolean",
                "facts", "object", "facts.*", "string"));
    }

    @Test
    void whatAClientCannotReadAnyMore() {
        assertThat(change("\"id\":\"a\",", "")).containsExactly("field removed: id");
        assertThat(change("\"id\"", "\"key\"")).containsExactly("field removed: id");
        assertThat(change("\"count\":1", "\"count\":\"1\"")).containsExactly("type changed: count, from integer to string");
        assertThat(change("\"count\":1", "\"count\":null")).containsExactly("type changed: count, from integer to null");
        assertThat(change("\"next\":null", "\"next\":3")).containsExactly("type changed: next, from null to integer");
        assertThat(change("{\"n\":2}", "{}")).containsExactly("field not always present any more: items[].n");
        assertThat(change("\"k\":\"v\"", "\"k\":[]")).containsExactly("type changed: facts.*, from string to array");
    }

    @Test
    void whatMayBeAdded() {
        assertThat(change("\"id\":\"a\"", "\"id\":\"a\",\"more\":{\"y\":1}")).isEmpty();
        assertThat(change("{\"n\":2}", "{\"n\":2,\"x\":false}")).isEmpty();
        assertThat(change("\"k\":\"v\"", "\"other\":\"v\"")).isEmpty();
    }
}
