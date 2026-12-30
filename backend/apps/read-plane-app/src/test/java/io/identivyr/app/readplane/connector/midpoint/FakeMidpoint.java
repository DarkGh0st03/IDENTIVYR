package io.identivyr.app.readplane.connector.midpoint;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.OptionalLong;
import java.util.TreeMap;
import java.util.function.Consumer;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

/**
 * A midPoint in memory that answers as 4.11.2 was seen to: a list of one as the one itself, an empty list without the
 * field, the count in a header, an empty list with status 200 for what the filter or the reader's rights leave out.
 */
final class FakeMidpoint implements MidpointTransport {

    /** Text that must never leave the answers. */
    static final String MARKER = "MARKER-7f3a";
    static final String DIRECTORY = "e0800000-0000-0000-0000-000000000001";
    static final String TEMPLATE = "e0800000-0000-0000-0000-000000000003";
    static final String READER = "a0000000-0000-0000-0000-000000000001";
    static final String READER_ROLE = "a0000000-0000-0000-0000-0000000000aa";
    static final String MADE = "2026-12-27T10:24:19.210Z";
    private static final String COMMON = "http://midpoint.evolveum.com/xml/ns/public/common/";
    private static final String SECURITY = "http://midpoint.evolveum.com/xml/ns/public/security/";
    private static final JsonMapper JSON = JsonMapper.builder().build();
    private static final Pattern IN_OID = Pattern.compile("\\. inOid \\(\"([0-9a-f-]{36})\"\\)");
    private static final Pattern SHADOWS = Pattern.compile("resourceRef matches \\(oid = \"([0-9a-f-]{36})\"\\) and kind = \"(\\w+)\" and intent = \"(\\w+)\"");

    /** By name, the order in which midPoint gives them. */
    final Map<String, Map<String, Object>> people = new TreeMap<>();
    final Map<String, Map<String, Object>> roles = new TreeMap<>();
    final Map<String, Map<String, Object>> shadows = new TreeMap<>();
    final List<Question> asked = new ArrayList<>();
    /** What happens just before the answer to the question of this number, from one. */
    final Map<Integer, Runnable> before = new LinkedHashMap<>();
    /** The answer that a question gets instead of its own. */
    java.util.function.BiFunction<Question, Response, Response> instead = (q, r) -> r;
    private int next = 1;

    FakeMidpoint() {
        roles.put("Superuser", object(MidpointReader.FOUNDING_ROLE, "RoleType", "name", "Superuser", "activation", Map.of("effectiveStatus", "enabled"),
                "@metadata", Map.of("storage", Map.of("createTimestamp", MADE))));
        Map<String, Object> own = object(READER_ROLE, "RoleType", "name", "IDENTIVYR reader", "activation", Map.of("effectiveStatus", "enabled"),
                "@metadata", Map.of("storage", Map.of("createTimestamp", MADE)));
        own.put("authorization", authorizations());
        roles.put("IDENTIVYR reader", own);
        Map<String, Object> reader = object(READER, "UserType", "activation", Map.of("effectiveStatus", "enabled"),
                "@metadata", Map.of("storage", Map.of("createTimestamp", MADE)));
        people.put("identivyr", reader);
        assign("identivyr", "IDENTIVYR reader", given("rest"));
    }

    // --- Making it ------------------------------------------------------------------------------

    static Map<String, Object> map(Object... pairs) {
        Map<String, Object> m = new LinkedHashMap<>();
        for (int i = 0; i < pairs.length; i += 2) {
            m.put((String) pairs[i], pairs[i + 1]);
        }
        return m;
    }

    private static Map<String, Object> object(String oid, String type, Object... pairs) {
        Map<String, Object> m = map("@ns", COMMON + "common-3", "@type", "c:" + type, "oid", oid, "version", "1");
        m.putAll(map(pairs));
        return m;
    }

    private String oid() {
        return "b0000000-0000-0000-0000-%012d".formatted(next++);
    }

    static Map<String, Object> reference(String oid, String type, String relation) {
        return map("@ns", "http://prism.evolveum.com/xml/ns/public/types-3", "oid", oid, "relation", "org:" + relation, "type", "c:" + type);
    }

    static List<Object> authorizations() {
        String read = SECURITY + "authorization-model-3#read";
        List<Object> all = new ArrayList<>();
        all.add(map("@ns", COMMON + "common-3", "@id", 2, "name", "identivyr-rest", "action",
                List.of(SECURITY + "authorization-rest-3#getSelf", SECURITY + "authorization-rest-3#searchObjects")));
        all.add(map("name", "identivyr-people", "action", read, "object", map("type", "#UserType"), "item", new ArrayList<>(List.of("employeeNumber",
                "activation/administrativeStatus", "activation/effectiveStatus", "assignment/targetRef", "assignment/activation/effectiveStatus",
                "assignment/@metadata/provenance", "assignment/@metadata/storage/createTimestamp", "roleMembershipRef", "linkRef",
                "@metadata/storage/createTimestamp", "@metadata/storage/modifyTimestamp"))));
        all.add(map("name", "identivyr-roles", "action", read, "object", map("type", "c:RoleType"), "item", new ArrayList<>(List.of("name",
                "activation/effectiveStatus", "linkRef", "@metadata/storage/createTimestamp", "@metadata/storage/modifyTimestamp"))));
        all.add(map("name", "identivyr-own-role", "action", read, "object", map("type", "#RoleType", "filter",
                map("inOid", map("value", READER_ROLE))), "item", new ArrayList<>(List.of("authorization", "inducement", "assignment"))));
        all.add(map("name", "identivyr-accounts", "action", read, "object", map("type", "#ShadowType"), "item", new ArrayList<>(List.of("resourceRef",
                "kind", "intent", "primaryIdentifierValue", "exists", "dead", "activation/administrativeStatus"))));
        return all;
    }

    /** A person with an account in the directory; the account's identifier there is the answer. */
    String person(String name, String number) {
        String shadow = shadow(name, "account", "default", DIRECTORY);
        Map<String, Object> p = object(oid(), "UserType", "activation", map("effectiveStatus", "enabled"), "linkRef",
                reference((String) shadows.get(name).get("oid"), "ShadowType", "default"),
                "@metadata", map("storage", map("createTimestamp", "2026-12-27T11:00:00.000+01:00")));
        if (number != null) {
            p.put("employeeNumber", number);
        }
        people.put(name, p);
        return shadow;
    }

    String shadow(String name, String kind, String intent, String resource) {
        String guid = "c0000000-0000-0000-0000-%012d".formatted(next++);
        shadows.put(name, object(oid(), "ShadowType", "resourceRef", reference(resource, "ResourceType", "default"), "primaryIdentifierValue", guid,
                "kind", kind, "intent", intent, "exists", true, "activation", map("administrativeStatus", "enabled")));
        return guid;
    }

    /** A role that midPoint keeps a group for. */
    String role(String name) {
        String guid = shadow(name, "entitlement", "group", DIRECTORY);
        roles.put(name, object(oid(), "RoleType", "name", name, "activation", map("effectiveStatus", "enabled"), "linkRef",
                reference((String) shadows.get(name).get("oid"), "ShadowType", "default"), "@metadata",
                map("storage", map("createTimestamp", MADE, "modifyTimestamp", "2026-12-27T10:30:00Z"))));
        return guid;
    }

    static Map<String, Object> given(String channel) {
        return map("acquisition", map("@id", 7, "actorRef", reference("00000000-0000-0000-0000-000000000002", "UserType", "default"),
                "channel", COMMON + "channels-3#" + channel, "timestamp", MADE));
    }

    static Map<String, Object> mapped(String definition, String type) {
        return map("mappingSpecification", map("definitionObjectRef", reference(definition, type, "default"), "mappingName", MARKER));
    }

    /** Assigns a role; also what midPoint computes from it. */
    void assign(String person, String role, Map<String, Object> provenance) {
        had(person, role, assign(person, reference((String) roles.get(role).get("oid"), "RoleType", "default"), provenance));
    }

    /** What midPoint computes from the assignment of this number: that the person has the role, and through which assignment. */
    void had(String person, String role, int number, Object... furtherSegments) {
        List<Object> path = new ArrayList<>(List.of(map("@id", 9, "segmentOrder", 1, "assignmentId", number, "matchingOrder", true,
                "targetRef", reference(TEMPLATE, "RoleType", "default"))));
        path.addAll(List.of(furtherSegments));
        Map<String, Object> membership = reference((String) roles.get(role).get("oid"), "RoleType", "default");
        membership.put("@metadata", map("@id", 8, "storage", map("createTimestamp", MADE), "provenance", map("assignmentPath",
                map("sourceRef", reference((String) people.get(person).get("oid"), "UserType", "default"), "segment", path.size() == 1 ? path.getFirst() : path))));
        add(people.get(person), "roleMembershipRef", membership);
    }

    /** @return the number of the assignment */
    int assign(String person, Map<String, Object> target, Object provenance) {
        int number = next++;
        add(people.get(person), "assignment", map("@id", number, "targetRef", target, "activation", map("effectiveStatus", "enabled"), "@metadata",
                map("storage", map("createTimestamp", MADE), "provenance", provenance)));
        return number;
    }

    /** Adds to a field as midPoint writes it: one value alone, several in a list. */
    @SuppressWarnings("unchecked")
    static void add(Map<String, Object> object, String field, Object value) {
        object.merge(field, value, (old, more) -> {
            List<Object> both = old instanceof List<?> l ? new ArrayList<>((List<Object>) l) : new ArrayList<>(List.of(old));
            both.add(more);
            return both;
        });
    }

    @SuppressWarnings("unchecked")
    Map<String, Object> right(int index) {
        return (Map<String, Object>) ((List<Object>) roles.get("IDENTIVYR reader").get("authorization")).get(index);
    }

    String id(Map<String, Map<String, Object>> of, String name) {
        return (String) of.get(name).get("oid");
    }

    void onQuestion(int number, Runnable what) {
        before.put(number, what);
    }

    // --- Answering ------------------------------------------------------------------------------

    @Override
    public Response ask(Question question) throws IOException {
        asked.add(question);
        before.getOrDefault(asked.size(), () -> { }).run();
        return instead.apply(question, answer(question));
    }

    private Response answer(Question q) {
        if (q.path().equals("/midpoint/ws/rest/self") && q.method().equals("GET")) {
            Map<String, Object> me = new LinkedHashMap<>(people.get("identivyr"));
            me.remove("@type");
            return new Response(200, bytes(map("user", me)), OptionalLong.empty(), Duration.ZERO);
        }
        JsonNode query = JSON.readTree(q.body().orElseThrow()).get("query");
        String filter = query.has("filter") ? query.get("filter").get("text").asString() : "";
        if (!query.get("paging").get("orderBy").asString().equals("name") || !q.method().equals("POST")) {
            return new Response(500, new byte[0], OptionalLong.empty(), Duration.ZERO);
        }
        List<Map<String, Object>> found = switch (q.path()) {
            case "/midpoint/ws/rest/users/search?returnTotalCount=true" -> filter.isEmpty() ? List.copyOf(people.values()) : null;
            case "/midpoint/ws/rest/roles/search?returnTotalCount=true" -> {
                Matcher m = IN_OID.matcher(filter);
                yield filter.isEmpty() ? List.copyOf(roles.values())
                        : m.matches() ? roles.values().stream().filter(r -> r.get("oid").equals(m.group(1))).toList() : null;
            }
            case "/midpoint/ws/rest/shadows/search?returnTotalCount=true&options=noFetch" -> {
                Matcher m = SHADOWS.matcher(filter);
                yield !m.matches() ? null : shadows.values().stream().filter(s -> s.get("resourceRef") instanceof Map<?, ?> r && r.get("oid").equals(m.group(1))
                        && s.get("kind").equals(m.group(2)) && s.get("intent").equals(m.group(3))).toList();
            }
            default -> null;
        };
        if (found == null) {
            return new Response(403, MARKER.getBytes(StandardCharsets.UTF_8), OptionalLong.empty(), Duration.ZERO);
        }
        int offset = query.get("paging").get("offset").asInt();
        List<Map<String, Object>> page = found.stream().skip(offset).limit(query.get("paging").get("maxSize").asInt()).toList();
        return list(page, found.size());
    }

    static Response list(List<Map<String, Object>> page, long total) {
        Map<String, Object> list = map("@ns", COMMON + "api-types-3", "@type", COMMON + "api-types-3#ObjectListType");
        if (!page.isEmpty()) {
            list.put("object", page);
        }
        return new Response(200, bytes(map("@ns", "http://prism.evolveum.com/xml/ns/public/types-3", "object", list)), OptionalLong.of(total), Duration.ZERO);
    }

    static byte[] bytes(Object tree) {
        return JSON.writeValueAsBytes(tree);
    }

    /** Changes every object of a kind of answer. */
    static java.util.function.BiFunction<Question, Response, Response> tampered(Question.Kind kind, Consumer<byte[]> look, String from, String to) {
        return (q, r) -> {
            if (q.kind() != kind) {
                return r;
            }
            look.accept(Arrays.copyOf(r.body(), r.body().length));
            return new Response(r.status(), new String(r.body(), StandardCharsets.UTF_8).replace(from, to).getBytes(StandardCharsets.UTF_8), r.total(), r.retryAfter());
        };
    }
}
