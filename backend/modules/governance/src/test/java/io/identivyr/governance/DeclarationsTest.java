package io.identivyr.governance;

import static io.identivyr.governance.World.VIEW;
import static io.identivyr.governance.World.map;
import static io.identivyr.governance.World.sa;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.catchThrowableOfType;

import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import java.util.function.Consumer;
import org.junit.jupiter.api.Test;
import tools.jackson.core.StreamReadFeature;
import tools.jackson.core.JacksonException;
import tools.jackson.databind.json.JsonMapper;

class DeclarationsTest {

    static final JsonMapper JSON = JsonMapper.builder().enable(StreamReadFeature.STRICT_DUPLICATE_DETECTION).build();
    private static final String KEY = "G03:" + "a".repeat(64);
    private static final String CONDITION = "b".repeat(64);

    /** One valid entry of every kind. */
    private static World full() {
        World w = new World();
        w.owner(World.serviceAccount("x"), "a", "robot", "E1");
        w.owner(World.user("x"), "", "Svc", "E1");
        w.approve("rb", VIEW, sa("x"));
        w.privileged("Admins", "Root");
        w.list("exceptions").add(exception(KEY, CONDITION, "2027-01-01T00:00:00Z"));
        w.rule(Rule.G03, true, Severity.MEDIUM);
        w.rule(Rule.G01, false, null);
        return w;
    }

    private static Map<String, Object> exception(String key, String condition, String expiresAt) {
        return map("findingKey", key, "condition", condition, "reason", "r", "approvedBy", "a", "expiresAt", expiresAt);
    }

    @Test
    void aValidDocumentIsRead() {
        Declarations d = Declarations.decode(full().declarations);
        assertThat(d.id()).isEqualTo("test");
        assertThat(d.version()).isEqualTo(1);
        assertThat(d.people()).isEqualTo("hr");
        assertThat(d.directories()).containsExactly("ad");
        assertThat(d.clusters()).containsExactly("k8s");
        assertThat(d.owner(World.serviceAccount("any"), "a", "robot")).isEqualTo(World.E1);
        assertThat(d.owner(World.user("any"), "", "SVC")).isEqualTo(World.E1);
        assertThat(d.approved("k8s", "a", "rb").subjects()).containsExactly(sa("x"));
        assertThat(d.approved("k8s", "b", "rb")).isNull();
    }

    @Test
    void theDigestIsOfTheContentAndNotOfItsLayout() {
        String digest = Declarations.decode(full().declarations).digest();
        assertThat(Declarations.decode(new TreeMap<>(full().declarations)).digest()).isEqualTo(digest);
        for (Consumer<World> change : List.<Consumer<World>>of(w -> w.declarations.put("version", 2), w -> w.declarations.put("id", "other"),
                w -> w.privileged("more"), w -> w.list("exceptions").clear(), w -> w.list("directories").add("ad2"),
                w -> w.list("rules").clear(), w -> w.declarations.remove("rules"), w -> entry(w, "rules", 1).put("enabled", true))) {
            World w = full();
            change.accept(w);
            assertThat(Declarations.decode(w.declarations).digest()).isNotEqualTo(digest);
        }
    }

    @Test
    void anInvalidDocumentIsRefusedWhole() {
        refused("not-an-object", "$", w -> null);
        refused("not-an-object", "$", w -> List.of());
        root("unknown-schema", "$.schema", "schema", "identivyr.governance-declarations/v2");
        root("invalid-text", "$.id", "id", " ");
        root("invalid-text", "$.id", "id", " x");
        root("invalid-text", "$.id", "id", "a\nb");
        root("invalid-text", "$.id", "id", "a\ud800");
        root("invalid-text", "$.id", "id", 7);
        root("invalid-text", "$.id", "id", "x".repeat(1025));
        root("invalid-version", "$.version", "version", 0);
        root("invalid-version", "$.version", "version", "1");
        root("invalid-version", "$.version", "version", 1.5);
        root("source-with-two-roles", "$", "people", "ad");
        root("source-with-two-roles", "$", "people", "k8s");
        root("source-with-two-roles", "$", "clusters", List.of("ad"));
        root("not-a-list", "$.directories", "directories", "ad");
        root("duplicate", "$.directories[1]", "directories", List.of("ad", "ad"));
        root("invalid-text", "$.clusters[0]", "clusters", List.of(""));
        root("unknown-key", "$", "comment", "x");
        for (String key : new World().declarations.keySet()) {
            refused("missing-key", "$." + key, w -> {
                w.declarations.remove(key);
                return w.declarations;
            });
        }
        refused("unknown-key", "$", w -> Map.of(1, "x"));
    }

    /** The document of before FR-078: no key {@code rules}, and nothing else than before. */
    @Test
    void theRulesAreOptional() {
        Declarations without = Declarations.decode(new World().declarations);
        // Every rule is on by default except G10, which is off until a credential policy is declared.
        assertThat(Rule.values()).filteredOn(r -> r != Rule.G10).allMatch(without::enabled);
        assertThat(without.enabled(Rule.G10)).isFalse();
        assertThat(Rule.values()).allMatch(r -> without.severity(r, Severity.HIGH) == Severity.HIGH);
        // Computed with the build of M3-D: a document that was valid before keeps its digest.
        assertThat(without.digest()).isEqualTo("053806c4a6bbb21ada983885eac315e71371b77b31f6f141362a190ae1e9ac99");

        Declarations d = Declarations.decode(full().declarations);
        assertThat(Rule.values()).filteredOn(r -> !d.enabled(r)).containsExactly(Rule.G01, Rule.G10);
        assertThat(d.severity(Rule.G03, Severity.HIGH)).isEqualTo(Severity.MEDIUM);
        assertThat(d.severity(Rule.G01, Severity.HIGH)).isEqualTo(Severity.HIGH);
        World w = full();
        w.rule(Rule.G02, true, null);
        assertThat(Declarations.decode(w.declarations).enabled(Rule.G02)).isTrue();
        assertThat(Declarations.decode(w.declarations).severity(Rule.G02, Severity.MEDIUM)).isEqualTo(Severity.MEDIUM);
    }

    @Test
    void theConfigurationOfARuleIsChecked() {
        root("missing-key", "$.rules", "rules", null);
        root("not-a-list", "$.rules", "rules", Map.of());
        at("rules", "unknown-value", ".rule", e -> e.put("rule", "G11"));
        at("rules", "unknown-value", ".rule", e -> e.put("rule", "g03"));
        at("rules", "unknown-value", ".severity", e -> e.put("severity", "CRITICAL"));
        at("rules", "not-a-boolean", ".enabled", e -> e.put("enabled", "false"));
        at("rules", "invalid-text", ".reason", e -> e.put("reason", " "));
        at("rules", "invalid-text", ".approvedBy", e -> e.put("approvedBy", ""));
        at("rules", "severity-of-a-disabled-rule", "", e -> e.put("enabled", false));
        at("rules", "rule-always-enabled", "", e -> {
            e.put("rule", "G05");
            e.put("enabled", false);
            e.remove("severity");
        });
        refused("duplicate", "$.rules[2]", w -> {
            w.rule(Rule.G01, true, null);
            return w.declarations;
        });
    }

    @Test
    void everyEntryIsChecked() {
        // Every key of every kind of entry: missing, null and of the wrong type.
        for (String list : List.of("nonHumanOwners", "roleBindings", "privilegedGroups", "exceptions", "rules")) {
            Map<String, Object> entry = entry(full(), list, 0);
            for (String key : entry.keySet()) {
                if (!key.equals("severity")) {
                    at(list, "missing-key", "." + key, e -> e.remove(key));
                }
                at(list, "missing-key", "." + key, e -> e.put(key, null));
                at(list, null, null, e -> e.put(key, 7));
            }
            at(list, "unknown-key", "", e -> e.put("note", "x"));
            refused("not-an-object", "$." + list + "[0]", w -> {
                w.list(list).set(0, "x");
                return w.declarations;
            });
        }
        at("nonHumanOwners", "outside-perimeter", "", e -> e.put("source", "hr"));
        at("nonHumanOwners", "outside-perimeter", "", e -> e.put("source", "ad"));
        at("nonHumanOwners", "outside-perimeter", "", e -> e.put("type", "ad.user"));
        at("nonHumanOwners", "outside-perimeter", "", e -> e.put("type", "k8s.role-binding"));
        at("nonHumanOwners", "invalid-text", ".namespace", e -> e.put("namespace", ""));
        refused("unexpected-namespace", "$.nonHumanOwners[1]", w -> {
            entry(w, "nonHumanOwners", 1).put("namespace", "a");
            return w.declarations;
        });
        refused("outside-perimeter", "$.nonHumanOwners[1]", w -> {
            entry(w, "nonHumanOwners", 1).put("type", "ad.group");
            return w.declarations;
        });
        at("roleBindings", "outside-perimeter", "", e -> e.put("source", "ad"));
        at("roleBindings", "unknown-value", ".roleRef.kind", e -> e.put("roleRef", map("kind", "role", "name", "x")));
        at("roleBindings", "missing-key", ".roleRef.name", e -> e.put("roleRef", map("kind", "Role")));
        at("roleBindings", "unknown-value", ".subjects[0].kind", e -> e.put("subjects", List.of(map("kind", "Robot", "namespace", "", "name", "x"))));
        at("roleBindings", "unexpected-namespace", ".subjects[0]", e -> e.put("subjects", List.of(map("kind", "User", "namespace", "a", "name", "x"))));
        at("roleBindings", "invalid-text", ".subjects[0].namespace", e -> e.put("subjects", List.of(map("kind", "ServiceAccount", "namespace", "", "name", "x"))));
        at("privilegedGroups", "outside-perimeter", "", e -> e.put("source", "k8s"));
        at("privilegedGroups", "unknown-value", ".members[0].type", e -> e.put("members", List.of(map("type", "ad.group", "name", "x"))));
        String id = "0f0e0d0c-0b0a-4908-8706-050403020100";
        at("privilegedGroups", "invalid-identifier", ".members[0].id", e -> e.put("members", List.of(map("type", "ad.user", "name", "x", "id", id.toUpperCase(java.util.Locale.ROOT)))));
        at("privilegedGroups", "invalid-text", ".members[0].id", e -> e.put("members", List.of(map("type", "ad.user", "name", "x", "id", ""))));
        at("privilegedGroups", "duplicate", ".members[1]", e -> e.put("members", List.of(map("type", "ad.user", "name", "x", "id", id), map("type", "ad.user", "name", "y", "id", id))));
        at("privilegedGroups", "duplicate", ".members[1]", e -> e.put("members", List.of(map("type", "ad.user", "name", "x", "id", id), map("type", "ad.user", "name", "x"))));
        at("exceptions", "invalid-finding-key", "", e -> e.put("findingKey", "G05:" + "a".repeat(64)));
        at("exceptions", "invalid-finding-key", "", e -> e.put("findingKey", "G03:" + "A".repeat(64)));
        at("exceptions", "invalid-condition", "", e -> e.put("condition", "b".repeat(63)));
        at("exceptions", "invalid-time", ".expiresAt", e -> e.put("expiresAt", "2027-01-01"));
    }

    @Test
    void aRepeatedDeclarationIsRefusedAlsoWhenItSaysTheSame() {
        for (String list : List.of("nonHumanOwners", "roleBindings", "privilegedGroups", "exceptions")) {
            int size = full().list(list).size();
            refused("duplicate", "$." + list + "[" + size + "]", w -> {
                w.list(list).add(w.list(list).getFirst());
                return w.declarations;
            });
        }
        // The directory does not tell these names apart, so neither may the document.
        refused("duplicate", "$.privilegedGroups[1]", w -> {
            w.privileged("ADMINS");
            return w.declarations;
        });
        refused("duplicate", "$.nonHumanOwners[2]", w -> {
            w.owner(World.user("x"), "", "SVC", "E3");
            return w.declarations;
        });
        at("privilegedGroups", "duplicate", ".members[1]", e -> e.put("members", List.of(map("type", "ad.user", "name", "x"), map("type", "ad.user", "name", "X"))));
        at("roleBindings", "duplicate", ".subjects[1]", e -> e.put("subjects", Arrays.asList(
                map("kind", "User", "namespace", "", "name", "x"), map("kind", "User", "namespace", "", "name", "x"))));
        // The same name with another scope is another declaration.
        World w = full();
        w.owner(World.serviceAccount("x"), "b", "robot", "E1");
        w.owner(World.serviceAccount("x"), "b", "Robot", "E1");
        Declarations.decode(w.declarations);
    }

    @Test
    void aRefusalNeverRepeatsTheDocument() {
        World w = full();
        entry(w, "nonHumanOwners", 0).put("type", "secret-looking-value");
        InvalidDeclarationsException e = catchThrowableOfType(InvalidDeclarationsException.class, () -> Declarations.decode(w.declarations));
        assertThat(e.getMessage()).isEqualTo("outside-perimeter at $.nonHumanOwners[0]");
    }

    /** What M3-B has to configure in its reader: a map cannot show a key that was written twice. */
    @Test
    void theReaderOfTheFileRefusesARepeatedKey() {
        assertThat(catchThrowableOfType(JacksonException.class, () -> JSON.readValue("{\"id\":\"a\",\"id\":\"b\"}", Map.class))).isNotNull();
        assertThat(Declarations.decode(JSON.readValue(JSON.writeValueAsString(full().declarations), Map.class)).digest())
                .isEqualTo(Declarations.decode(full().declarations).digest());
    }

    @Test
    void theCredentialPolicyIsReadStrictly() {
        // A declared policy must always mean something is judged, so the reader refuses anything it cannot act on (G10, corr. 6).
        refused("unknown-source", "$.credentialPolicy[0].source",
                w -> policy(w, map("source", "hr", "type", "ad.user", "expiryRequired", true, "reason", "r", "approvedBy", "o")));
        refused("type-not-of-source", "$.credentialPolicy[0].type",
                w -> policy(w, map("source", "ad", "type", "k8s.service-account", "expiryRequired", true, "reason", "r", "approvedBy", "o")));
        refused("empty-policy", "$.credentialPolicy[0]",
                w -> policy(w, map("source", "ad", "type", "ad.user", "reason", "r", "approvedBy", "o")));
        refused("field-not-for-type", "$.credentialPolicy[0]",
                w -> policy(w, map("source", "ad", "type", "ad.computer", "expiryRequired", true, "reason", "r", "approvedBy", "o")));
        refused("invalid-number", "$.credentialPolicy[0].maxAgeDays",
                w -> policy(w, map("source", "ad", "type", "ad.user", "maxAgeDays", 0, "reason", "r", "approvedBy", "o")));
        // A key written with an explicit null is not the same as leaving it out: it is a value the reader cannot act on (corr. 8).
        refused("invalid-number", "$.credentialPolicy[0].maxAgeDays",
                w -> policy(w, map("source", "ad", "type", "ad.user", "maxAgeDays", null, "reason", "r", "approvedBy", "o")));
        refused("invalid-boolean", "$.credentialPolicy[0].expiryRequired",
                w -> policy(w, map("source", "ad", "type", "ad.user", "expiryRequired", null, "reason", "r", "approvedBy", "o")));
        refused("invalid-text", "$.credentialPolicy[0].reason",
                w -> policy(w, map("source", "ad", "type", "ad.user", "expiryRequired", true, "approvedBy", "o")));
        refused("unknown-key", "$.credentialPolicy[0]",
                w -> policy(w, map("source", "ad", "type", "ad.user", "expiryRequired", true, "reason", "r", "approvedBy", "o", "note", "x")));
        refused("duplicate", "$.credentialPolicy[1]", w -> {
            w.declarations.put("credentialPolicy", new java.util.ArrayList<>(List.of(
                    map("source", "ad", "type", "ad.user", "expiryRequired", true, "reason", "r", "approvedBy", "o"),
                    map("source", "ad", "type", "ad.user", "maxAgeDays", 30, "reason", "r", "approvedBy", "o"))));
            return w.declarations;
        });
        // A computer may carry a maximum age neither, and a warning window alone is a real policy (it judges account expiry too).
        assertThat(Declarations.decode(policy(full(), map("source", "ad", "type", "ad.user", "warnBeforeDays", 7, "reason", "r", "approvedBy", "o")))
                .enabled(Rule.G10)).isTrue();
    }

    private static Object policy(World w, Map<String, Object> entry) {
        w.declarations.put("credentialPolicy", new java.util.ArrayList<>(List.of(entry)));
        return w.declarations;
    }

    // --- Helpers ----------------------------------------------------------------------------------------------

    @SuppressWarnings("unchecked")
    private static Map<String, Object> entry(World w, String list, int index) {
        return (Map<String, Object>) w.list(list).get(index);
    }

    private static void root(String code, String path, String key, Object value) {
        refused(code, path, w -> {
            w.declarations.put(key, value);
            return w.declarations;
        });
    }

    private static void at(String list, String code, String path, Consumer<Map<String, Object>> change) {
        refused(code, path == null ? null : "$." + list + "[0]" + path, w -> {
            change.accept(entry(w, list, 0));
            return w.declarations;
        });
    }

    private static void refused(String code, String path, java.util.function.Function<World, Object> change) {
        World w = full();
        Object tree = change.apply(w);
        InvalidDeclarationsException e = catchThrowableOfType(InvalidDeclarationsException.class, () -> Declarations.decode(tree));
        assertThat(e).as(code + " " + path).isNotNull();
        if (code != null) {
            assertThat(List.of(e.code(), e.path())).isEqualTo(List.of(code, path));
        }
    }
}
