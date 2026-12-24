package io.identivyr.access.postgresql;

import io.identivyr.access.AccessQuery;
import io.identivyr.access.AccessQuery.Action;
import io.identivyr.access.AccessQuery.Resource;
import io.identivyr.access.AccessQuery.Subject;
import io.identivyr.access.EntityRef;
import io.identivyr.observation.Partition;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * One request that PostgreSQL authorizes by one privilege (ADR-049 §2). A query that names no such request is refused
 * here if the query alone shows it, and answered UNKNOWN by the evaluator if only the facts do: the server's own
 * {@code has_*_privilege} functions also answer about privileges that no statement ever needs, so they cannot tell.
 *
 * <p>Objects are named by OID, as the server checks them, together with the partition they were observed in:
 * {@code schema:<database>.<schema>/<database oid>.<oid>}, with {@code /<column number>} for a column.
 *
 * @param partition the coverage partition that holds the object and its privileges
 * @param database  the OID of the object's database; {@code null} for a role
 * @param object    the native id of the object in the observation model
 * @param column    the number of a user column, or 0
 */
public record PostgresqlRequest(Target target, String partition, String database, String object, int column, String privilege) {

    public enum Target {
        /** Whether a role is, has the privileges of, or may switch to another one. The names are those of {@code pg_has_role}. */
        ROLE(PostgresqlFacts.ROLE, Set.of("MEMBER", "USAGE", "SET")),
        DATABASE(PostgresqlFacts.DATABASE, Set.of("CREATE", "CONNECT", "TEMPORARY")),
        SCHEMA(PostgresqlFacts.SCHEMA, Set.of("CREATE", "USAGE")),
        /** Tables, partitioned and foreign tables, views, materialized views and sequences; see {@link #KINDS}. */
        RELATION(PostgresqlFacts.RELATION, Set.of("SELECT", "INSERT", "UPDATE", "DELETE", "TRUNCATE", "REFERENCES", "TRIGGER",
                "MAINTAIN", "USAGE")),
        COLUMN("pg.column", Set.of("SELECT", "INSERT", "UPDATE", "REFERENCES"));

        final String type;
        final Set<String> privileges;

        Target(String type, Set<String> privileges) {
            this.type = type;
            this.privileges = privileges;
        }
    }

    private static final Set<String> VIEW = Set.of("SELECT", "INSERT", "UPDATE", "DELETE", "TRUNCATE", "TRIGGER", "MAINTAIN");
    private static final Set<String> TABLE = Set.of("SELECT", "INSERT", "UPDATE", "DELETE", "TRUNCATE", "REFERENCES", "TRIGGER", "MAINTAIN");
    /**
     * The privileges some statement needs, by the kind of relation. Tried one by one on PostgreSQL 16 to 19. A view can be
     * neither referenced nor truncated, but TRUNCATE and MAINTAIN let a role lock it.
     */
    private static final Map<String, Set<String>> KINDS = Map.of("table", TABLE, "partitioned-table", TABLE, "view", VIEW,
            "foreign-table", VIEW, "materialized-view", Set.of("SELECT", "MAINTAIN"), "sequence", Set.of("USAGE", "SELECT", "UPDATE"));

    /** PostgreSQL's limit on the columns of a table; a system column has a number below 1 and its grants are not observed. */
    static final int MAX_COLUMN = 1600;
    /** The smallest OID of an object that a user made. */
    static final long FIRST_USER_OID = 16384;
    static final String DATABASE_OWNER = "6171";

    static final String PUBLIC_TYPE = "pg.public";
    private static final String PUBLIC = "PUBLIC";

    private static final String OID = "[1-9][0-9]{0,9}";
    private static final Pattern PLAIN = Pattern.compile(OID);
    private static final Pattern LOCAL = Pattern.compile("(database:" + Partition.IDENTIFIER + "|schema:" + Partition.IDENTIFIER + "\\."
            + Partition.IDENTIFIER + ")/((" + OID + ")\\.(" + OID + "))(?:/([1-9][0-9]{0,3}))?");

    public PostgresqlRequest {
        if (!target.privileges.contains(privilege)) {
            throw new IllegalArgumentException("no such privilege of a " + target.type + ": write it as the server does, one at a time");
        }
        if (target == Target.ROLE && object.equals(DATABASE_OWNER)) {
            throw new IllegalArgumentException("who is pg_database_owner depends on the database: ask for a privilege in one");
        }
    }

    public static PostgresqlRequest of(AccessQuery query) {
        oid(query.subject().ref());
        EntityRef r = query.resource().ref();
        if (!r.source().equals(query.subject().ref().source())) {
            throw new IllegalArgumentException("a role has privileges in its own cluster only");
        }
        Target target = List.of(Target.values()).stream().filter(t -> t.type.equals(r.type())).findFirst()
                .orElseThrow(() -> new IllegalArgumentException("not an object of a request: " + r.type()));
        String privilege = query.action().name();
        if (target == Target.ROLE || target == Target.DATABASE) {
            if (!PLAIN.matcher(r.nativeId()).matches()) {
                throw new IllegalArgumentException("a role or a database is named by its OID");
            }
            return new PostgresqlRequest(target, PostgresqlFacts.CLUSTER, target == Target.ROLE ? null : r.nativeId(), r.nativeId(), 0, privilege);
        }
        Matcher m = LOCAL.matcher(r.nativeId());
        if (!m.matches() || m.group(1).startsWith("database:") != (target == Target.SCHEMA)
                || (m.group(5) != null) != (target == Target.COLUMN)) {
            throw new IllegalArgumentException("a " + target.type + " is named by its partition and its OIDs");
        }
        int column = m.group(5) == null ? 0 : Integer.parseInt(m.group(5));
        if (column > MAX_COLUMN) {
            throw new IllegalArgumentException("no table has so many columns");
        }
        return new PostgresqlRequest(target, m.group(1), m.group(3), m.group(2), column, privilege);
    }

    private static void oid(EntityRef subject) {
        if (!subject.type().equals(PUBLIC_TYPE) ? !answersFor(subject) : !subject.nativeId().equals(PUBLIC)) {
            throw new IllegalArgumentException("the subject is a role, named by its OID, or PUBLIC with its own type");
        }
    }

    static boolean answersFor(EntityRef role) {
        return role.type().equals(PostgresqlFacts.ROLE) && PLAIN.matcher(role.nativeId()).matches();
    }

    /** What every role has because it is a role, also one made tomorrow. PUBLIC is not a role: it logs in nowhere and is a member of nothing. */
    public static EntityRef everybody(String source) {
        return new EntityRef(source, PUBLIC_TYPE, PUBLIC);
    }

    public AccessQuery askedFor(String source, String role) {
        String id = target == Target.ROLE || target == Target.DATABASE ? object : partition + "/" + object + (column == 0 ? "" : "/" + column);
        return new AccessQuery(new Subject(new EntityRef(source, PostgresqlFacts.ROLE, role)), new Action(privilege),
                new Resource(new EntityRef(source, target.type, id)));
    }

    /** The observed object: the relation, for a column. */
    String objectType() {
        return target == Target.COLUMN ? PostgresqlFacts.RELATION : target.type;
    }

    boolean onRelation() {
        return target == Target.RELATION || target == Target.COLUMN;
    }

    /** A catalog: the server takes writes on it away from everybody but a superuser, by rules of its own. */
    boolean onSystemRelation() {
        return onRelation() && Long.parseLong(object.substring(object.indexOf('.') + 1)) < FIRST_USER_OID;
    }

    static boolean knownKind(String kind) {
        return kind != null && KINDS.containsKey(kind);
    }

    /** Whether a statement on a relation of this kind can need the privilege. */
    boolean existsFor(String kind) {
        return KINDS.get(kind).contains(privilege);
    }
}
