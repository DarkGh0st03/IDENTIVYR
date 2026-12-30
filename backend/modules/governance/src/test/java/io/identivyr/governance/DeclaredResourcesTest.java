package io.identivyr.governance;

import static io.identivyr.governance.World.map;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.catchThrowableOfType;

import java.util.Arrays;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.TreeSet;
import org.junit.jupiter.api.Test;

/** The optional part of the declarations that gives classes to resources (FR-010). */
class DeclaredResourcesTest {

    private static Map<String, Object> secret(String namespace, String name, Object... classes) {
        return map("source", "k8s", "type", "Secret", "namespace", namespace, "name", name, "classes", Arrays.asList(classes));
    }

    private static Declarations decode(Object... resources) {
        World w = new World();
        w.server();
        w.declarations.put("resources", Arrays.asList(resources));
        return Declarations.decode(w.declarations);
    }

    private static void refused(String code, String path, Object... resources) {
        InvalidDeclarationsException e = catchThrowableOfType(InvalidDeclarationsException.class, () -> decode(resources));
        assertThat(e).as(code + " " + path).isNotNull();
        assertThat(List.of(e.code(), e.path())).isEqualTo(List.of(code, "$.resources" + path));
    }

    private static Map<String, Object> with(Map<String, Object> o, String key, Object value) {
        Map<String, Object> out = new HashMap<>(o);
        out.put(key, value);
        return out;
    }

    @Test
    void eachTypeHasItsOwnPlace() {
        List<DeclaredResource> read = decode(secret("a", "db", "personal-data", "critical"), secret("b", "db", "ordinary"),
                map("source", "k8s", "type", "ConfigMap", "namespace", "a", "name", "db", "classes", List.of("ordinary")),
                map("source", "k8s", "type", "PersistentVolumeClaim", "namespace", "a", "name", "db", "classes", List.of("ordinary")),
                map("source", "k8s", "type", "PersistentVolumeClaimTemplate", "namespace", "a", "name", "db", "classes", List.of("ordinary")),
                map("source", "k8s", "type", "k8s.namespace", "name", "a", "classes", List.of("critical")),
                map("source", "pg", "type", "pg.database", "name", "app", "classes", List.of("critical")),
                map("source", "pg", "type", "pg.schema", "database", "app", "name", "s", "classes", List.of("critical")),
                map("source", "pg", "type", "pg.relation", "database", "app", "schema", "s", "name", "People", "classes", List.of("personal-data")),
                map("source", "pg", "type", "pg.relation", "database", "app", "schema", "t", "name", "People", "classes", List.of("ordinary")))
                .resources();
        assertThat(read).hasSize(10);
        assertThat(read.getFirst()).isEqualTo(new DeclaredResource("k8s", "Secret", List.of("a"), "db", new TreeSet<>(List.of("critical", "personal-data"))));
        assertThat(read.get(5).place()).isEmpty();
        assertThat(read.get(8).place()).containsExactly("app", "s");
        assertThat(read.get(8).name()).isEqualTo("People");
    }

    @Test
    void withoutThePartNothingChanges() {
        World w = new World();
        String digest = Declarations.decode(w.declarations).digest();
        assertThat(Declarations.decode(w.declarations).resources()).isEmpty();
        w.declarations.put("resources", List.of(secret("a", "db", "critical")));
        assertThat(Declarations.decode(w.declarations).digest()).isNotEqualTo(digest);
        assertThat(w.evaluate().assessments()).isEqualTo(new World().evaluate().assessments());
    }

    @Test
    void whatIsWrongIsRefused() {
        Map<String, Object> good = secret("a", "db", "critical");
        refused("not-an-object", "[0]", "x");
        refused("missing-key", "[0].namespace", with(good, "namespace", null));
        refused("missing-key", "[0].classes", with(good, "classes", null));
        refused("unknown-key", "[0]", with(good, "note", "x"));
        refused("unknown-key", "[0]", with(good, "type", "k8s.namespace"));
        refused("unknown-key", "[0]", with(good, "type", "Pod"));
        refused("outside-perimeter", "[0]", with(good, "source", "ad"));
        refused("outside-perimeter", "[0]", with(good, "source", "pg"));
        refused("outside-perimeter", "[0]", map("source", "k8s", "type", "pg.database", "name", "x", "classes", List.of("critical")));
        refused("outside-perimeter", "[0]", map("source", "pg", "type", "pg.role", "name", "x", "classes", List.of("critical")));
        refused("no-class", "[0].classes", secret("a", "db"));
        refused("not-a-list", "[0].classes", with(good, "classes", "critical"));
        refused("unknown-value", "[0].classes[1]", secret("a", "db", "critical", "secret"));
        refused("duplicate", "[0].classes[1]", secret("a", "db", "critical", "critical"));
        refused("ordinary-with-another-class", "[0].classes", secret("a", "db", "critical", "ordinary"));
        refused("duplicate", "[1]", good, secret("a", "db", "ordinary"));
        refused("invalid-text", "[0].name", secret("a", " db", "critical"));
    }
}
