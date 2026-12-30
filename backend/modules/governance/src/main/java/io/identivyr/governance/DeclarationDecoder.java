package io.identivyr.governance;

import io.identivyr.access.EntityRef;
import io.identivyr.governance.Declarations.Acceptance;
import io.identivyr.governance.Declarations.ApprovedBinding;
import io.identivyr.governance.Declarations.ApprovedDatabase;
import io.identivyr.governance.Declarations.BindingName;
import io.identivyr.governance.Declarations.EntrustedGroup;
import io.identivyr.governance.Declarations.GroupName;
import io.identivyr.governance.Declarations.Member;
import io.identivyr.governance.Declarations.Name;
import io.identivyr.governance.Declarations.PersonParts;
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
import java.util.SortedMap;
import java.util.SortedSet;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.function.BiConsumer;
import java.util.regex.Pattern;
import java.util.stream.Collectors;

/** The strict reading of a declaration document: every key is known, all but the optional parts are required, and nothing is guessed. */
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
        boolean databases = tree instanceof Map<?, ?> given && given.containsKey("databaseServers");
        if (databases) {
            keys.add("databaseServers");
        }
        boolean desired = tree instanceof Map<?, ?> given && given.containsKey("desiredClusters");
        if (desired) {
            keys.add("desiredClusters");
        }
        boolean listed = tree instanceof Map<?, ?> given && given.containsKey(DatabasePartDecoder.SERVERS);
        if (listed) {
            keys.add(DatabasePartDecoder.SERVERS);
        }
        boolean entrusted = tree instanceof Map<?, ?> given && given.containsKey(MidpointPartDecoder.GROUPS);
        if (entrusted) {
            keys.add(MidpointPartDecoder.GROUPS);
        }
        boolean policy = tree instanceof Map<?, ?> given2 && given2.containsKey(CredentialPolicyDecoder.SECTION);
        if (policy) {
            keys.add(CredentialPolicyDecoder.SECTION);
        }
        List<String> parts = PersonPartsDecoder.given(tree);
        keys.addAll(parts);
        keys.addAll(ResourceDecoder.given(tree));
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
        SortedMap<String, Map<String, Optional<EntityRef>>> servers = new TreeMap<>();
        if (databases) {
            each(root, "databaseServers", (item, at) -> {
                Map<String, Object> o = object(item, at, "source", "personalRoles");
                String source = text(o, "source", at);
                if (source.equals(people) || directories.contains(source) || clusters.contains(source)) {
                    throw invalid("source-with-two-roles", at);
                }
                Map<String, Optional<EntityRef>> personal = new HashMap<>();
                each(o, "personalRoles", at, (role, where) -> {
                    // A name alone, as before the person could be named, or both.
                    Map<String, Object> named = role instanceof Map ? object(role, where, "name", "person") : null;
                    String name = named == null ? text(role, where) : text(named, "name", where);
                    once(personal.put(name, named == null ? Optional.empty()
                            : Optional.of(new EntityRef(people, Declarations.PERSON, text(named, "person", where)))), where);
                });
                once(servers.put(source, Map.copyOf(personal)), at);
            });
        }

        Map<Name, EntityRef> owners = new LinkedHashMap<>();
        each(root, "nonHumanOwners", (item, at) -> {
            Map<String, Object> o = object(item, at, "source", "type", "namespace", "name", "owner");
            String source = text(o, "source", at);
            String type = text(o, "type", at);
            boolean cluster = clusters.contains(source) && type.equals(Declarations.SERVICE_ACCOUNT);
            boolean directory = directories.contains(source)
                    && (type.equals(Declarations.USER) || type.equals(Declarations.COMPUTER));
            boolean database = servers.containsKey(source) && type.equals(Declarations.DATABASE_ROLE);
            if (!cluster && !directory && !database) {
                throw invalid("outside-perimeter", at);
            }
            Name name = new Name(source, type, namespace(o, cluster, at), name(o, directory, at));
            if (database && servers.get(source).containsKey(name.name())) {
                // A person's role and one that somebody else answers for: only the author knows which is meant.
                throw invalid("role-declared-twice", at);
            }
            once(owners.put(name, new EntityRef(people, Declarations.PERSON, text(o, "owner", at))), at);
        });

        Map<BindingName, ApprovedBinding> bindings = new LinkedHashMap<>();
        SortedSet<String> desiredClusters = new TreeSet<>();
        if (desired) {
            each(root, "desiredClusters", (item, at) -> {
                Map<String, Object> o = object(item, at, "source", "clusterRoleBindings");
                String source = member(o, clusters, at);
                once(desiredClusters.add(source) ? null : source, at);
                each(o, "clusterRoleBindings", at, (binding, where) -> {
                    Map<String, Object> b = object(binding, where, "name", "roleRef", "subjects");
                    once(bindings.put(new BindingName(source, "", segment(b, "name", where)), approved(b, where, Set.of("ClusterRole"))), where);
                });
            });
        }
        each(root, "roleBindings", (item, at) -> {
            Map<String, Object> o = object(item, at, "source", "namespace", "name", "roleRef", "subjects");
            String source = member(o, clusters, at);
            BindingName name = desiredClusters.contains(source)
                    ? new BindingName(source, segment(o, "namespace", at), segment(o, "name", at))
                    : new BindingName(source, text(o, "namespace", at), text(o, "name", at));
            once(bindings.put(name, approved(o, at, Set.of("Role", "ClusterRole"))), at);
        });

        SortedMap<String, ApprovedDatabase> desiredServers = listed ? DatabasePartDecoder.decode(root, servers.keySet()) : null;

        SortedMap<Declarations.CredentialPolicyKey, Declarations.CredentialPolicy> credentials =
                policy ? CredentialPolicyDecoder.decode(root, directories, clusters, servers.keySet()) : new TreeMap<>();

        Map<GroupName, Set<Member>> groups = new LinkedHashMap<>();
        Set<GroupName> complete = new HashSet<>();
        each(root, "privilegedGroups", (item, at) -> {
            boolean chosen = item instanceof Map<?, ?> given && given.containsKey("complete");
            Map<String, Object> o = chosen ? object(item, at, "source", "name", "members", "complete")
                    : object(item, at, "source", "name", "members");
            GroupName group = new GroupName(member(o, directories, at), name(o, true, at));
            if (chosen && flag(o, "complete", at)) {
                segment(o, "name", at);
                complete.add(group);
            }
            Set<Member> members = new HashSet<>();
            Set<List<String>> names = new HashSet<>();
            Set<String> ids = new HashSet<>();
            each(o, "members", at, (m, where) -> {
                boolean identified = m instanceof Map<?, ?> given && given.containsKey("id");
                if (!identified && complete.contains(group)) {
                    // Only the identifier says which account is missing: a name can be given to another one.
                    throw invalid("missing-key", where + ".id");
                }
                Map<String, Object> f = identified ? object(m, where, "type", "name", "id") : object(m, where, "type", "name");
                Member member = new Member(oneOf(f, "type", where, Set.of(Declarations.USER, Declarations.COMPUTER)),
                        name(f, true, where), identified ? guid(f, "id", where) : null);
                once(names.add(List.of(member.type(), member.name())) ? null : member, where);
                once(member.id() == null || ids.add(member.id()) ? null : member, where);
                members.add(member);
            });
            once(groups.put(group, Set.copyOf(members)), at);
        });

        PersonParts personParts = PersonPartsDecoder.decode(root, directories, owners);

        Set<String> others = new HashSet<>(directories);
        others.addAll(clusters);
        others.addAll(servers.keySet());
        others.add(people);
        List<EntrustedGroup> entrustedGroups = entrusted ? MidpointPartDecoder.decode(root, directories, others) : null;

        TreeMap<FindingKey, Acceptance> acceptances = new TreeMap<>();
        each(root, "exceptions", (item, at) -> {
            Map<String, Object> o = object(item, at, "findingKey", "condition", "reason", "approvedBy", "expiresAt");
            String key = text(o, "findingKey", at);
            // Accepting that a control cannot see would make the blindness normal: G05 has no exception.
            if (!FindingKey.PATTERN.matcher(key).matches() || key.startsWith(Rule.G05.name())) {
                throw invalid("invalid-finding-key", at);
            }
            if (!switchedOn(new FindingKey(key).rule(), personParts, listed, entrusted, !credentials.isEmpty())) {
                throw invalid("rule-not-switched-on", at);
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
                if (!switchedOn(rule, personParts, listed, entrusted, !credentials.isEmpty())) {
                    // It would have no effect, and the document would seem to say that the rule looks at something.
                    throw invalid("rule-not-switched-on", at);
                }
                boolean enabled = flag(o, "enabled", at);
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
                clusters, desiredClusters, servers, Optional.ofNullable(desiredServers), owners, bindings, groups, complete,
                acceptances, rules, credentials, personParts, Optional.ofNullable(entrustedGroups),
                ResourceDecoder.decode(root, clusters, servers.keySet()));
    }

    /** Whether the document has the part without which the rule looks at nothing. */
    private static boolean switchedOn(Rule rule, PersonParts personParts, boolean databasePart, boolean midpointPart,
            boolean credentialPolicy) {
        return switch (rule) {
            case G08 -> databasePart;
            case G09 -> midpointPart;
            case G10 -> credentialPolicy;
            default -> personParts.has(rule);
        };
    }

    /** The {@code roleRef} and the {@code subjects} of an approved binding. */
    private static ApprovedBinding approved(Map<String, Object> binding, String at, Set<String> roleKinds) {
        Map<String, Object> role = object(binding.get("roleRef"), at + ".roleRef", "kind", "name");
        String kind = oneOf(role, "kind", at + ".roleRef", roleKinds);
        SortedSet<Subject> subjects = new TreeSet<>();
        each(binding, "subjects", at, (s, where) -> {
            Map<String, Object> f = object(s, where, "kind", "namespace", "name");
            String subjectKind = oneOf(f, "kind", where, Set.of("User", "Group", "ServiceAccount"));
            Subject subject = new Subject(subjectKind, namespace(f, subjectKind.equals("ServiceAccount"), where),
                    text(f, "name", where));
            once(subjects.add(subject) ? null : subject, where);
        });
        return new ApprovedBinding(new RoleRef(kind, text(role, "name", at + ".roleRef")), subjects);
    }

    /** A name of Kubernetes, or of a directory group, that becomes a part of an identifier. They admit no slash; with one, two names could give one identifier. */
    private static String segment(Map<String, Object> parent, String key, String at) {
        String s = text(parent, key, at);
        if (s.contains("/")) {
            throw invalid("invalid-name", at + "." + key);
        }
        return s;
    }

    static InvalidDeclarationsException invalid(String code, String path) {
        return new InvalidDeclarationsException(code, path);
    }

    static void once(Object previous, String at) {
        if (previous != null) {
            throw invalid("duplicate", at);
        }
    }

    /** A map with exactly these keys. */
    static Map<String, Object> object(Object node, String at, String... keys) {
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

    static void each(Map<String, Object> parent, String key, BiConsumer<Object, String> item) {
        each(parent, key, "$", item);
    }

    static void each(Map<String, Object> parent, String key, String at, BiConsumer<Object, String> item) {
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

    static String text(Map<String, Object> parent, String key, String at) {
        return text(parent.get(key), at + "." + key);
    }

    static String text(Object node, String at) {
        if (!(node instanceof String s) || s.isBlank() || !s.equals(s.strip()) || s.length() > MAX_TEXT
                || s.codePoints().anyMatch(c -> Character.isISOControl(c) || Character.getType(c) == Character.SURROGATE)) {
            throw invalid("invalid-text", at);
        }
        return s;
    }

    static String oneOf(Map<String, Object> parent, String key, String at, Set<String> allowed) {
        String s = text(parent, key, at);
        if (!allowed.contains(s)) {
            throw invalid("unknown-value", at + "." + key);
        }
        return s;
    }

    static boolean flag(Map<String, Object> parent, String key, String at) {
        if (!(parent.get(key) instanceof Boolean value)) {
            throw invalid("not-a-boolean", at + "." + key);
        }
        return value;
    }

    static String member(Map<String, Object> parent, Set<String> sources, String at) {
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

    static String name(Map<String, Object> parent, boolean directory, String at) {
        String name = text(parent, "name", at);
        return directory ? name.toLowerCase(Locale.ROOT) : name;
    }

    /** An objectGUID as the connector writes it. Another spelling would match nobody. */
    static String guid(Map<String, Object> parent, String key, String at) {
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
