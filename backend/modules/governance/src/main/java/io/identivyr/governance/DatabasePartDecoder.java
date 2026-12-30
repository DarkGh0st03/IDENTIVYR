package io.identivyr.governance;

import io.identivyr.governance.DatabaseFacts.ObjectKind;
import io.identivyr.governance.DatabaseFacts.ObjectName;
import io.identivyr.governance.DatabaseFacts.Privileges;
import io.identivyr.governance.DatabaseFacts.RoleOptions;
import io.identivyr.governance.Declarations.ApprovedDatabase;
import io.identivyr.governance.Declarations.GrantName;
import io.identivyr.governance.Declarations.MembershipName;
import java.nio.charset.StandardCharsets;
import java.util.HashMap;
import java.util.Map;
import java.util.Set;
import java.util.SortedMap;
import java.util.SortedSet;
import java.util.TreeMap;
import java.util.TreeSet;

/** The optional part that lists PostgreSQL servers in full and switches on G08 (ADR-051 point 19), read as strictly as the rest. */
final class DatabasePartDecoder {

    static final String SERVERS = "desiredDatabaseServers";
    /** A name of PostgreSQL is no longer than this. A longer one would match nothing. */
    private static final int MAX_NAME_BYTES = 63;

    private DatabasePartDecoder() {
    }

    static SortedMap<String, ApprovedDatabase> decode(Map<String, Object> root, Set<String> servers) {
        SortedMap<String, ApprovedDatabase> out = new TreeMap<>();
        DeclarationDecoder.each(root, SERVERS, (item, at) -> {
            Map<String, Object> o = DeclarationDecoder.object(item, at, "source", "memberships", "grants");
            String source = DeclarationDecoder.member(o, servers, at);
            Map<MembershipName, RoleOptions> memberships = new HashMap<>();
            DeclarationDecoder.each(o, "memberships", at, (m, where) -> {
                Map<String, Object> f = DeclarationDecoder.object(m, where, "role", "member", "admin", "inherit", "set");
                MembershipName name = new MembershipName(name(f, "role", where), name(f, "member", where));
                DeclarationDecoder.once(memberships.put(name, new RoleOptions(DeclarationDecoder.flag(f, "admin", where),
                        DeclarationDecoder.flag(f, "inherit", where), DeclarationDecoder.flag(f, "set", where))), where);
            });
            Map<GrantName, Privileges> grants = new HashMap<>();
            DeclarationDecoder.each(o, "grants", at, (g, where) -> {
                Map<String, Object> f = DeclarationDecoder.object(g, where, "on", "grantee", "privileges", "grantable");
                ObjectName on = on(f.get("on"), where + ".on");
                GrantName name = new GrantName(on, grantee(f.get("grantee"), where + ".grantee"));
                SortedSet<String> granted = privileges(f, "privileges", where, DatabasePrivileges.KNOWN.get(on.kind()));
                if (granted.isEmpty()) {
                    throw DeclarationDecoder.invalid("no-privilege", where + ".privileges");
                }
                SortedSet<String> grantable = privileges(f, "grantable", where, granted);
                if (name.toPublic() && !grantable.isEmpty()) {
                    // The server refuses it too: an approval that nothing can ever satisfy.
                    throw DeclarationDecoder.invalid("grantable-by-everybody", where + ".grantable");
                }
                DeclarationDecoder.once(grants.put(name, new Privileges(granted, grantable)), where);
            });
            DeclarationDecoder.once(out.put(source, new ApprovedDatabase(memberships, grants)), at);
        });
        return out;
    }

    private static ObjectName on(Object node, String at) {
        String kind = node instanceof Map<?, ?> m && m.get("kind") instanceof String k ? k : "";
        return switch (kind) {
            case "database" -> new ObjectName(ObjectKind.DATABASE, "", "", name(DeclarationDecoder.object(node, at, "kind", "name"), "name", at));
            case "schema" -> {
                Map<String, Object> f = DeclarationDecoder.object(node, at, "kind", "database", "name");
                yield new ObjectName(ObjectKind.SCHEMA, name(f, "database", at), "", name(f, "name", at));
            }
            case "relation" -> {
                Map<String, Object> f = DeclarationDecoder.object(node, at, "kind", "database", "schema", "name");
                yield new ObjectName(ObjectKind.RELATION, name(f, "database", at), name(f, "schema", at), name(f, "name", at));
            }
            default -> throw DeclarationDecoder.invalid("unknown-value", at + ".kind");
        };
    }

    /** The name of a role, or the empty text for everybody: a role can have any name, so {@code public} is not written as one. */
    private static String grantee(Object node, String at) {
        if (node instanceof Map<?, ?> m && m.containsKey("public")) {
            if (!Boolean.TRUE.equals(DeclarationDecoder.object(node, at, "public").get("public"))) {
                throw DeclarationDecoder.invalid("unknown-value", at + ".public");
            }
            return "";
        }
        return name(DeclarationDecoder.object(node, at, "role"), "role", at);
    }

    private static SortedSet<String> privileges(Map<String, Object> parent, String key, String at, Set<String> allowed) {
        SortedSet<String> out = new TreeSet<>();
        DeclarationDecoder.each(parent, key, at, (p, where) -> {
            if (!(p instanceof String s) || !allowed.contains(s)) {
                throw DeclarationDecoder.invalid("unknown-value", where);
            }
            DeclarationDecoder.once(out.add(s) ? null : s, where);
        });
        return out;
    }

    private static String name(Map<String, Object> parent, String key, String at) {
        String s = DeclarationDecoder.text(parent, key, at);
        if (s.getBytes(StandardCharsets.UTF_8).length > MAX_NAME_BYTES) {
            throw DeclarationDecoder.invalid("invalid-name", at + "." + key);
        }
        return s;
    }
}
