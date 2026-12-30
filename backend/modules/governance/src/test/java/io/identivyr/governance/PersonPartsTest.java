package io.identivyr.governance;

import static io.identivyr.governance.World.map;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.catchThrowableOfType;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.function.Consumer;
import org.junit.jupiter.api.Test;

/** The two optional parts of the declarations behind G06 and G07. */
class PersonPartsTest {

    private static final String GUID = "00000000-0000-0000-0000-00000000000a";
    private static final String KEY = ":" + "0".repeat(64);

    private static World full() {
        World w = new World();
        w.peopleOf("ad");
        w.allow("Emergency", GUID);
        w.incompatible("sod", "ad", "Pay", "ad", "Approve");
        w.owner(World.user("s"), "", "Service", "E1");
        return w;
    }

    private static void refused(String code, String path, Consumer<World> change) {
        World w = full();
        change.accept(w);
        InvalidDeclarationsException e = catchThrowableOfType(InvalidDeclarationsException.class, () -> Declarations.decode(w.declarations));
        assertThat(e).as(code + " " + path).isNotNull();
        assertThat(List.of(e.code(), e.path())).isEqualTo(List.of(code, path));
    }

    private static void accounts(String code, String path, Object... entries) {
        refused(code, path, w -> w.declarations.put("accountsWithoutPerson", Arrays.asList(entries)));
    }

    private static void allowed(String code, String path, Object... entries) {
        accounts(code, "$.accountsWithoutPerson[0].allowed" + path, map("source", "ad", "allowed", Arrays.asList(entries)));
    }

    private static void pairs(String code, String path, Object... entries) {
        refused(code, "$.incompatibleGroups" + path, w -> w.declarations.put("incompatibleGroups", Arrays.asList(entries)));
    }

    private static Map<String, Object> group(String source, String name) {
        return map("source", source, "name", name);
    }

    private static Map<String, Object> pair(String id, Object... groups) {
        return map("id", id, "groups", Arrays.asList(groups), "reason", "r", "approvedBy", "a");
    }

    @Test
    void bothPartsAreOptional() {
        Declarations none = Declarations.decode(new World().declarations);
        assertThat(none.directoriesOfPeople()).isEmpty();
        assertThat(none.incompatibleGroups()).isEmpty();
        Declarations d = Declarations.decode(full().declarations);
        assertThat(d.directoriesOfPeople()).containsExactly("ad");
        assertThat(d.withoutPerson(World.user(GUID), "anything")).isTrue();
        assertThat(d.withoutPerson(World.user("other"), "emergency")).isFalse();
        assertThat(d.incompatibleGroups()).containsExactly(new Declarations.IncompatibleGroups("sod", new Declarations.GroupName("ad", "approve"),
                new Declarations.GroupName("ad", "pay")));
        World empty = new World();
        empty.peopleOf();
        empty.declarations.put("incompatibleGroups", List.of());
        assertThat(Declarations.decode(empty.declarations).digest()).isNotEqualTo(none.digest());
        assertThat(empty.evaluate().assessments()).isEqualTo(new World().evaluate().assessments());
    }

    @Test
    void theAccountsWithoutAPersonAreChecked() {
        String at = "$.accountsWithoutPerson";
        refused("missing-key", at, w -> w.declarations.put("accountsWithoutPerson", null));
        refused("not-a-list", at, w -> w.declarations.put("accountsWithoutPerson", Map.of()));
        accounts("not-an-object", at + "[0]", "ad");
        accounts("missing-key", at + "[0].allowed", map("source", "ad"));
        accounts("unknown-key", at + "[0]", map("source", "ad", "allowed", List.of(), "note", "x"));
        accounts("outside-perimeter", at + "[0]", map("source", "k8s", "allowed", List.of()));
        accounts("outside-perimeter", at + "[0]", map("source", "hr", "allowed", List.of()));
        accounts("duplicate", at + "[1]", map("source", "ad", "allowed", List.of()), map("source", "ad", "allowed", List.of()));
        allowed("missing-key", "[0].approvedBy", map("name", "x", "reason", "r"));
        allowed("missing-key", "[0].reason", map("name", "x", "approvedBy", "a"));
        allowed("missing-key", "[0].name", map("reason", "r", "approvedBy", "a"));
        allowed("invalid-text", "[0].reason", map("name", "x", "reason", " ", "approvedBy", "a"));
        allowed("invalid-text", "[0].approvedBy", map("name", "x", "reason", "r", "approvedBy", ""));
        allowed("invalid-identifier", "[0].id", map("name", "x", "id", GUID.toUpperCase(java.util.Locale.ROOT), "reason", "r", "approvedBy", "a"));
        allowed("missing-key", "[0].id", map("name", "x", "id", null, "reason", "r", "approvedBy", "a"));
        allowed("unknown-key", "[0]", map("name", "x", "type", "ad.user", "reason", "r", "approvedBy", "a"));
        allowed("duplicate", "[1]", map("name", "x", "reason", "r", "approvedBy", "a"), map("name", "X", "reason", "r", "approvedBy", "a"));
        allowed("duplicate", "[1]", map("name", "x", "id", GUID, "reason", "r", "approvedBy", "a"), map("name", "y", "id", GUID, "reason", "r", "approvedBy", "a"));
        // Somebody answers for it, or nobody has to.
        allowed("account-declared-twice", "[0]", map("name", "SERVICE", "reason", "r", "approvedBy", "a"));
    }

    @Test
    void theIncompatibleGroupsAreChecked() {
        refused("missing-key", "$.incompatibleGroups", w -> w.declarations.put("incompatibleGroups", null));
        pairs("not-an-object", "[0]", "x");
        pairs("missing-key", "[0].groups", map("id", "x", "reason", "r", "approvedBy", "a"));
        pairs("missing-key", "[0].approvedBy", map("id", "x", "groups", List.of(), "reason", "r"));
        pairs("invalid-text", "[0].reason", map("id", "x", "groups", List.of(), "reason", "", "approvedBy", "a"));
        pairs("invalid-text", "[0].approvedBy", map("id", "x", "groups", List.of(), "reason", "r", "approvedBy", " a"));
        pairs("invalid-text", "[0].id", pair(" ", group("ad", "a"), group("ad", "b")));
        pairs("not-a-pair", "[0].groups", pair("x"));
        pairs("not-a-pair", "[0].groups", pair("x", group("ad", "a")));
        pairs("not-a-pair", "[0].groups", pair("x", group("ad", "a"), group("ad", "b"), group("ad", "c")));
        pairs("duplicate", "[0].groups[1]", pair("x", group("ad", "a"), group("ad", "A")));
        pairs("outside-perimeter", "[0].groups[1]", pair("x", group("ad", "a"), group("k8s", "b")));
        pairs("unknown-key", "[0].groups[0]", pair("x", map("source", "ad", "name", "a", "id", GUID), group("ad", "b")));
        pairs("duplicate", "[1]", pair("x", group("ad", "a"), group("ad", "b")), pair("x", group("ad", "a"), group("ad", "c")));
        pairs("duplicate", "[1]", pair("x", group("ad", "a"), group("ad", "b")), pair("y", group("ad", "B"), group("ad", "a")));
        List<Object> many = new ArrayList<>();
        for (int i = 0; i < 65; i++) {
            many.add(pair("p" + i, group("ad", "a"), group("ad", "b" + i)));
        }
        pairs("too-many-pairs", "[64]", many.toArray());
        World most = new World();
        most.declarations.put("incompatibleGroups", many.subList(0, 64));
        assertThat(Declarations.decode(most.declarations).incompatibleGroups()).hasSize(64);
    }

    /** A setting or an exception of a rule that the document does not switch on would look as if it had an effect. */
    @Test
    void aRuleThatIsNotSwitchedOnCannotBeSetOrAccepted() {
        for (Map.Entry<Rule, String> c : Map.of(Rule.G06, "accountsWithoutPerson", Rule.G07, "incompatibleGroups").entrySet()) {
            refused("rule-not-switched-on", "$.rules[0]", w -> {
                w.declarations.remove(c.getValue());
                w.rule(c.getKey(), true, Severity.LOW);
            });
            Map<String, Object> exception = map("findingKey", c.getKey() + KEY, "condition", "0".repeat(64), "reason", "r", "approvedBy", "a",
                    "expiresAt", "2027-01-01T00:00:00Z");
            refused("rule-not-switched-on", "$.exceptions[0]", w -> {
                w.declarations.remove(c.getValue());
                w.list("exceptions").add(exception);
            });
            World w = full();
            w.list("exceptions").add(exception);
            w.rule(c.getKey(), false, null);
            assertThat(Declarations.decode(w.declarations).enabled(c.getKey())).isFalse();
        }
        refused("invalid-finding-key", "$.exceptions[0]", w -> w.list("exceptions").add(map("findingKey", "G00" + KEY, "condition", "0".repeat(64),
                "reason", "r", "approvedBy", "a", "expiresAt", "2027-01-01T00:00:00Z")));
    }
}
