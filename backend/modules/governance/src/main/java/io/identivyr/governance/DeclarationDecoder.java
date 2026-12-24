package io.identivyr.governance;

import io.identivyr.access.EntityRef;
import io.identivyr.governance.Declarations.Acceptance;
import io.identivyr.governance.Declarations.ApprovedBinding;
import io.identivyr.governance.Declarations.BindingName;
import io.identivyr.governance.Declarations.GroupName;
import io.identivyr.governance.Declarations.Member;
import io.identivyr.governance.Declarations.Name;
import io.identivyr.governance.Declarations.RuleSetting;
import io.identivyr.governance.Facts.RoleRef;
import io.identivyr.governance.Facts.Subject;
import java.time.DateTimeException;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.EnumMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.SortedSet;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.LinkedHashMap;
import java.util.function.BiConsumer;
import java.util.regex.Pattern;
import java.util.stream.Collectors;

/** The strict reading of a declaration document: every key is known, all but two are required, and nothing is guessed. */
final class DeclarationDecoder {

    private static final int MAX_TEXT = 1024;
    private static final Pattern DIGEST = Pattern.compile("[0-9a-f]{64}");
    private static final Pattern GUID = Pattern.compile("[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}");

    Declarations decode(Object tree) {
        List<String> keys = new ArrayList<>(List.of("schema", "id", "version", "people", "directories", "clusters",
                "nonHumanOwners", "roleBindings", "privilegedGroups", "exceptions"));
        boolean configured = tree instanceof Map<?, ?> given && given.containsKey("rules");
        if (configured) {
            keys.add("rules");
        }
        Map<String, Object> root = object(tree, "$", keys.toArray(String[]::new));
        if (!Declarations.SCHEMA.equals(root.get("schema"))) {
            throw invalid("unknown-schema", "$.schema");
        }
        String id = text(root, "id", "$");
        if (!(root.get("version") instanceof Integer version) || version < 1) {
            throw invalid("invalid-version", "$.version");
        }
        String people = text(root, "people", "$");
        SortedSet<String> directories = names(root, "directories");
        SortedSet<String> clusters = names(root, "clusters");
        if (directories.contains(people) || clusters.contains(people) || directories.stream().anyMatch(clusters::contains)) {
            throw invalid("source-with-two-roles", "$");
        }

        Map<Name, EntityRef> owners = new LinkedHashMap<>();
        each(root, "nonHumanOwners", (item, at) -> {
            Map<String, Object> o = object(item, at, "source", "type", "namespace", "name", "owner");
            String source = text(o, "source", at);
            String type = text(o, "type", at);
            boolean cluster = clusters.contains(source) && type.equals(Declarations.SERVICE_ACCOUNT);
            boolean directory = directories.contains(source)
                    && (type.equals(Declarations.USER) || type.equals(Declarations.COMPUTER));
            if (!cluster && !directory) {
                throw invalid("outside-perimeter", at);
            }
            Name name = new Name(source, type, namespace(o, cluster, at), name(o, directory, at));
            once(owners.put(name, new EntityRef(people, Declarations.PERSON, text(o, "owner", at))), at);
        });

        Map<BindingName, ApprovedBinding> bindings = new LinkedHashMap<>();
        each(root, "roleBindings", (item, at) -> {
            Map<String, Object> o = object(item, at, "source", "namespace", "name", "roleRef", "subjects");
            BindingName name = new BindingName(member(o, clusters, at), text(o, "namespace", at), text(o, "name", at));
            Map<String, Object> role = object(o.get("roleRef"), at + ".roleRef", "kind", "name");
            String kind = oneOf(role, "kind", at + ".roleRef", Set.of("Role", "ClusterRole"));
            SortedSet<Subject> subjects = new TreeSet<>();
            each(o, "subjects", at, (s, where) -> {
                Map<String, Object> f = object(s, where, "kind", "namespace", "name");
                String subjectKind = oneOf(f, "kind", where, Set.of("User", "Group", "ServiceAccount"));
                Subject subject = new Subject(subjectKind, namespace(f, subjectKind.equals("ServiceAccount"), where),
                        text(f, "name", where));
                once(subjects.add(subject) ? null : subject, where);
            });
            once(bindings.put(name, new ApprovedBinding(new RoleRef(kind, text(role, "name", at + ".roleRef")), subjects)), at);
        });

        Map<GroupName, Set<Member>> groups = new LinkedHashMap<>();
        each(root, "privilegedGroups", (item, at) -> {
            Map<String, Object> o = object(item, at, "source", "name", "members");
            GroupName group = new GroupName(member(o, directories, at), name(o, true, at));
            Set<Member> members = new java.util.HashSet<>();
            Set<List<String>> names = new java.util.HashSet<>();
            Set<String> ids = new java.util.HashSet<>();
            each(o, "members", at, (m, where) -> {
                boolean identified = m instanceof Map<?, ?> given && given.containsKey("id");
                Map<String, Object> f = identified ? object(m, where, "type", "name", "id") : object(m, where, "type", "name");
                Member member = new Member(oneOf(f, "type", where, Set.of(Declarations.USER, Declarations.COMPUTER)),
                        name(f, true, where), identified ? guid(f, "id", where) : null);
                once(names.add(List.of(member.type(), member.name())) ? null : member, where);
                once(member.id() == null || ids.add(member.id()) ? null : member, where);
                members.add(member);
            });
            once(groups.put(group, Set.copyOf(members)), at);
        });

        TreeMap<FindingKey, Acceptance> acceptances = new TreeMap<>();
        each(root, "exceptions", (item, at) -> {
            Map<String, Object> o = object(item, at, "findingKey", "condition", "reason", "approvedBy", "expiresAt");
            String key = text(o, "findingKey", at);
            // Accepting that a control cannot see would make the blindness normal: G05 has no exception.
            if (!FindingKey.PATTERN.matcher(key).matches() || key.startsWith(Rule.G05.name())) {
                throw invalid("invalid-finding-key", at);
            }
            String condition = text(o, "condition", at);
            if (!DIGEST.matcher(condition).matches()) {
                throw invalid("invalid-condition", at);
            }
            Acceptance a = new Acceptance(new FindingKey(key), condition, text(o, "reason", at), text(o, "approvedBy", at),
                    instant(o, "expiresAt", at));
            once(acceptances.put(a.key(), a), at);
        });

        Map<Rule, RuleSetting> rules = new EnumMap<>(Rule.class);
        if (configured) {
            each(root, "rules", (item, at) -> {
                boolean chosen = item instanceof Map<?, ?> given && given.containsKey("severity");
                Map<String, Object> o = chosen ? object(item, at, "rule", "enabled", "severity", "reason", "approvedBy")
                        : object(item, at, "rule", "enabled", "reason", "approvedBy");
                Rule rule = Rule.valueOf(oneOf(o, "rule", at, names(Rule.values())));
                if (!(o.get("enabled") instanceof Boolean enabled)) {
                    throw invalid("not-a-boolean", at + ".enabled");
                }
                if (!enabled && rule == Rule.G05) {
                    // Without it a control that cannot see would look healthy.
                    throw invalid("rule-always-enabled", at);
                }
                if (!enabled && chosen) {
                    // It would have no effect, and the document would seem to say that it has.
                    throw invalid("severity-of-a-disabled-rule", at);
                }
                text(o, "reason", at);
                text(o, "approvedBy", at);
                Optional<Severity> severity = chosen
                        ? Optional.of(Severity.valueOf(oneOf(o, "severity", at, names(Severity.values())))) : Optional.empty();
                once(rules.put(rule, new RuleSetting(enabled, severity)), at);
            });
        }

        return new Declarations(id, version, new Canonical(Declarations.SCHEMA).tree(tree).hex(), people, directories,
                clusters, owners, bindings, groups, acceptances, rules);
    }

    private static InvalidDeclarationsException invalid(String code, String path) {
        return new InvalidDeclarationsException(code, path);
    }

    private static void once(Object previous, String at) {
        if (previous != null) {
            throw invalid("duplicate", at);
        }
    }

    /** A map with exactly these keys. */
    private static Map<String, Object> object(Object node, String at, String... keys) {
        if (!(node instanceof Map<?, ?> map)) {
            throw invalid("not-an-object", at);
        }
        Map<String, Object> out = new TreeMap<>();
        for (Map.Entry<?, ?> e : map.entrySet()) {
            if (!(e.getKey() instanceof String key) || !List.of(keys).contains(key)) {
                throw invalid("unknown-key", at);
            }
            out.put(key, e.getValue());
        }
        for (String key : keys) {
            if (out.get(key) == null) {
                throw invalid("missing-key", at + "." + key);
            }
        }
        return out;
    }

    private static void each(Map<String, Object> parent, String key, BiConsumer<Object, String> item) {
        each(parent, key, "$", item);
    }

    private static void each(Map<String, Object> parent, String key, String at, BiConsumer<Object, String> item) {
        String path = at + "." + key;
        if (!(parent.get(key) instanceof List<?> list)) {
            throw invalid("not-a-list", path);
        }
        for (int i = 0; i < list.size(); i++) {
            item.accept(list.get(i), path + "[" + i + "]");
        }
    }

    private static Set<String> names(Enum<?>[] values) {
        return Arrays.stream(values).map(Enum::name).collect(Collectors.toSet());
    }

    private static SortedSet<String> names(Map<String, Object> root, String key) {
        SortedSet<String> out = new TreeSet<>();
        each(root, key, (item, at) -> once(out.add(text(item, at)) ? null : item, at));
        return out;
    }

    private static String text(Map<String, Object> parent, String key, String at) {
        return text(parent.get(key), at + "." + key);
    }

    private static String text(Object node, String at) {
        if (!(node instanceof String s) || s.isBlank() || !s.equals(s.strip()) || s.length() > MAX_TEXT
                || s.codePoints().anyMatch(c -> Character.isISOControl(c) || Character.getType(c) == Character.SURROGATE)) {
            throw invalid("invalid-text", at);
        }
        return s;
    }

    private static String oneOf(Map<String, Object> parent, String key, String at, Set<String> allowed) {
        String s = text(parent, key, at);
        if (!allowed.contains(s)) {
            throw invalid("unknown-value", at + "." + key);
        }
        return s;
    }

    private static String member(Map<String, Object> parent, Set<String> sources, String at) {
        String source = text(parent, "source", at);
        if (!sources.contains(source)) {
            throw invalid("outside-perimeter", at);
        }
        return source;
    }

    /** Required inside Kubernetes, and written as an empty text everywhere else: never silently ignored. */
    private static String namespace(Map<String, Object> parent, boolean expected, String at) {
        if (expected) {
            return text(parent, "namespace", at);
        }
        if (!"".equals(parent.get("namespace"))) {
            throw invalid("unexpected-namespace", at);
        }
        return "";
    }

    private static String name(Map<String, Object> parent, boolean directory, String at) {
        String name = text(parent, "name", at);
        return directory ? name.toLowerCase(Locale.ROOT) : name;
    }

    /** An objectGUID as the connector writes it. Another spelling would match nobody. */
    private static String guid(Map<String, Object> parent, String key, String at) {
        String s = text(parent, key, at);
        if (!GUID.matcher(s).matches()) {
            throw invalid("invalid-identifier", at + "." + key);
        }
        return s;
    }

    private static Instant instant(Map<String, Object> parent, String key, String at) {
        try {
            return Instant.parse(text(parent, key, at));
        } catch (DateTimeException e) {
            throw invalid("invalid-time", at + "." + key);
        }
    }
}
