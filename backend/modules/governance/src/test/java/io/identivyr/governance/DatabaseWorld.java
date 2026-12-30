package io.identivyr.governance;

import io.identivyr.access.EntityRef;
import io.identivyr.governance.DatabaseFacts.NamedObject;
import io.identivyr.governance.DatabaseFacts.ObjectKind;
import io.identivyr.governance.DatabaseFacts.ObjectName;
import io.identivyr.governance.DatabaseFacts.PrivilegeGrant;
import io.identivyr.governance.DatabaseFacts.Privileges;
import io.identivyr.governance.DatabaseFacts.Reference;
import io.identivyr.governance.DatabaseFacts.RoleMembership;
import io.identivyr.governance.DatabaseFacts.RoleOptions;
import io.identivyr.governance.Observed.Age;
import io.identivyr.governance.Observed.Standing;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;

/** One PostgreSQL server {@code pg}, listed in full and read whole: the database crm, its schema sales and the table orders, all of role boss. */
class DatabaseWorld extends World {

    static final ObjectName CRM = new ObjectName(ObjectKind.DATABASE, "", "", "crm");
    static final ObjectName SALES = new ObjectName(ObjectKind.SCHEMA, "crm", "", "sales");
    static final ObjectName ORDERS = new ObjectName(ObjectKind.RELATION, "crm", "sales", "orders");
    static final String BOSS = "10";
    static final String APP = "20";
    static final String OPS = "30";

    final List<Object> approvedMemberships = new ArrayList<>();
    final List<Object> approvedGrants = new ArrayList<>();

    DatabaseWorld() {
        server("boss", "app", "ops");
        clean("pg", "cluster", "pg.membership", "pg.granted-role", "pg.member", "pg.database", "pg.owned-by", "pg.acl-entry", "pg.acl-on", "pg.acl-grantee");
        clean("pg", "database:crm", "pg.schema", "pg.owned-by", "pg.acl-entry", "pg.acl-on", "pg.acl-grantee");
        clean("pg", "schema:crm.sales", "pg.relation", "pg.owned-by", "pg.acl-entry", "pg.acl-on", "pg.acl-grantee");
        loginRoles.add(role(BOSS, "boss", true));
        loginRoles.add(role(APP, "app", true));
        loginRoles.add(role(OPS, "ops", true));
        databaseObjects.add(object(CRM, false, BOSS));
        databaseObjects.add(object(SALES, false, BOSS));
        databaseObjects.add(object(ORDERS, false, BOSS));
        declarations.put("desiredDatabaseServers", new ArrayList<>(List.of(map("source", "pg", "memberships", approvedMemberships,
                "grants", approvedGrants))));
    }

    static EntityRef ref(String type, String id) {
        return new EntityRef("pg", type, id);
    }

    static EntityRef ref(ObjectName n) {
        return ref(DatabasePrivileges.type(n.kind()), "id-" + n.name());
    }

    /** A relationship as the projection gives it: never better than a join of two readings. */
    static Reference to(EntityRef ref, String partition) {
        return new Reference(ref, observed(partition, Standing.QUALIFIED, Age.FRESH, "cross-consistency-scope"));
    }

    static Optional<Reference> to(String role, String partition) {
        return Optional.of(to(role(role), partition));
    }

    static NamedObject object(ObjectName n, boolean builtIn, String owner) {
        return new NamedObject(ref(n), Optional.of(n), builtIn, to(owner, n.partition()), current(n.partition()));
    }

    /** Puts another object with the same names in the place of one. */
    void replace(NamedObject o) {
        databaseObjects.removeIf(x -> x.ref().equals(o.ref()));
        databaseObjects.add(o);
    }

    static RoleOptions options(String letters) {
        return new RoleOptions(letters.contains("a"), letters.contains("i"), letters.contains("s"));
    }

    static RoleMembership membership(String role, String member, String letters, String grantor) {
        return new RoleMembership(ref("pg.membership", role + ">" + member + "/" + grantor), to(role, "cluster"), to(member, "cluster"),
                to(grantor, "cluster"), options(letters), current("cluster"));
    }

    /** @param grantee null for everybody; a privilege with a star can be granted on */
    static PrivilegeGrant grant(ObjectName on, String grantee, String grantor, String... privileges) {
        return new PrivilegeGrant(ref("pg.acl-entry", on.name() + "/" + (grantee == null ? "public" : grantee) + "/" + grantor),
                Optional.of(to(ref(on), on.partition())), grantee == null, grantee == null ? Optional.empty() : to(grantee, on.partition()),
                to(grantor, on.partition()), privileges(privileges), current(on.partition()));
    }

    static Privileges privileges(String... privileges) {
        List<String> all = List.of(privileges);
        return Privileges.of(all.stream().map(p -> p.replace("*", "")).toList(),
                all.stream().filter(p -> p.endsWith("*")).map(p -> p.replace("*", "")).toList());
    }

    static PrivilegeGrant seen(PrivilegeGrant g, Observed o) {
        return new PrivilegeGrant(g.ref(), g.on(), g.toPublic(), g.grantee(), g.grantor(), g.privileges(), o);
    }

    static RoleMembership seen(RoleMembership m, Observed o) {
        return new RoleMembership(m.ref(), m.role(), m.member(), m.grantor(), m.options(), o);
    }

    void approveMembership(String role, String member, String letters) {
        RoleOptions o = options(letters);
        approvedMemberships.add(map("role", role, "member", member, "admin", o.admin(), "inherit", o.inherit(), "set", o.set()));
    }

    /** @param grantee null for everybody */
    void approveGrant(ObjectName on, String grantee, String... privileges) {
        Privileges p = privileges(privileges);
        approvedGrants.add(map("on", declared(on), "grantee", grantee == null ? map("public", true) : map("role", grantee),
                "privileges", new ArrayList<>(p.granted()), "grantable", new ArrayList<>(p.grantable())));
    }

    static Map<String, Object> declared(ObjectName on) {
        return switch (on.kind()) {
            case DATABASE -> map("kind", "database", "name", on.name());
            case SCHEMA -> map("kind", "schema", "database", on.database(), "name", on.name());
            case RELATION -> map("kind", "relation", "database", on.database(), "schema", on.schema(), "name", on.name());
        };
    }

    Assessment of(EntityRef object) {
        return assessment(evaluate(), Rule.G08, object);
    }

    Assessment ofGrant(ObjectName on, String grantee) {
        return of(GovernanceRules.approvedGrant("pg", on, grantee == null ? "" : grantee));
    }

    Assessment ofMembership(String role, String member) {
        return of(GovernanceRules.approvedMembership("pg", role, member));
    }
}
