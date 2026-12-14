package io.identivyr.observation;

import java.util.regex.Pattern;

/**
 * A part of a source system that a run covers as a unit (ADR-037 §2a, amended in M1.2 and M1.3).
 * Coverage, and therefore what may be concluded from absence, is reported per partition and type.
 *
 * <ul>
 *   <li>{@code source}: the whole source system, for sources that are read in one piece (the HR
 *       export). A boundary with this partition has no other.
 *   <li>{@code cluster}: the cluster-wide objects of a cluster: the cluster-scoped resources of a
 *       Kubernetes cluster, or the shared catalogs of a PostgreSQL database cluster (roles, role
 *       memberships, databases).
 *   <li>{@code namespace:<name>}: the namespaced resources of one Kubernetes namespace, named
 *       explicitly (a DNS-1123 label). There are no wildcards: a namespace is covered only if the
 *       boundary names it.
 *   <li>{@code database:<name>}: the database-local objects of one PostgreSQL database that belong to
 *       no schema partition (its schemas and default privileges), named explicitly.
 *   <li>{@code schema:<database>.<schema>}: the objects of one schema of one PostgreSQL database
 *       (relations, their privileges and row-level security policies), named explicitly. Database
 *       and schema names are canonical PostgreSQL identifiers (lower case, unquoted); a name outside
 *       that form cannot be covered.
 *   <li>{@code subtree:<dn>}: the entries of a directory subtree, base included (LDAP search scope
 *       {@code subtree}), with the base DN in a canonical form: attribute types {@code dc}, {@code ou}
 *       or {@code cn}, lower case, no space around separators, values of letters, digits, space,
 *       hyphen and underscore. Two subtree partitions of one boundary never overlap
 *       ({@link CoverageBoundary}). Other search scopes are not partitions.
 * </ul>
 *
 * <p>A partition is a name, not a filter: it holds every record of its types within it. Partitions
 * of different kinds are never equivalent, and a partition means something only together with its
 * source system and the source's observed identity (a recreated cluster, database or domain is
 * another source instance).
 */
public record Partition(String value) implements Comparable<Partition> {

    /** The kinds of partition the platform knows. */
    public enum Kind { SOURCE, CLUSTER, NAMESPACE, DATABASE, SCHEMA, SUBTREE }

    /** A canonical PostgreSQL identifier: lower case, unquoted, at most 63 bytes. */
    public static final String IDENTIFIER = "[a-z_][a-z0-9_]{0,62}";
    /** One relative distinguished name of a canonical base DN. */
    static final String RDN = "(dc|ou|cn)=[a-z0-9]([a-z0-9 _-]{0,62}[a-z0-9])?";
    /** At most this many RDNs in a subtree's base DN. */
    public static final int MAX_DN_DEPTH = 16;

    static final Pattern PATTERN = Pattern.compile("source|cluster"
            + "|namespace:[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?"
            + "|database:" + IDENTIFIER
            + "|schema:" + IDENTIFIER + "\\." + IDENTIFIER
            + "|subtree:" + RDN + "(," + RDN + "){0," + (MAX_DN_DEPTH - 1) + "}");

    public static final Partition SOURCE = new Partition("source");
    public static final Partition CLUSTER = new Partition("cluster");

    public Partition {
        Checks.match(value, PATTERN, "partition");
    }

    public static Partition namespace(String name) {
        return new Partition("namespace:" + name);
    }

    public static Partition database(String name) {
        return new Partition("database:" + name);
    }

    public static Partition schema(String database, String schema) {
        return new Partition("schema:" + database + "." + schema);
    }

    /** The subtree partition of a base DN already in canonical form. */
    public static Partition subtree(String canonicalDn) {
        return new Partition("subtree:" + canonicalDn);
    }

    public Kind kind() {
        if (value.equals("source")) {
            return Kind.SOURCE;
        }
        if (value.equals("cluster")) {
            return Kind.CLUSTER;
        }
        if (value.startsWith("namespace:")) {
            return Kind.NAMESPACE;
        }
        if (value.startsWith("database:")) {
            return Kind.DATABASE;
        }
        if (value.startsWith("schema:")) {
            return Kind.SCHEMA;
        }
        return Kind.SUBTREE;
    }

    /** The namespace's name, for a namespace partition. */
    public String namespaceName() {
        return suffix(Kind.NAMESPACE);
    }

    /** The database's name, for a database or schema partition. */
    public String databaseName() {
        if (kind() == Kind.SCHEMA) {
            String rest = suffix(Kind.SCHEMA);
            return rest.substring(0, rest.indexOf('.'));
        }
        return suffix(Kind.DATABASE);
    }

    /** The schema's name, for a schema partition. */
    public String schemaName() {
        String rest = suffix(Kind.SCHEMA);
        return rest.substring(rest.indexOf('.') + 1);
    }

    /** The canonical base DN, for a subtree partition. */
    public String baseDn() {
        return suffix(Kind.SUBTREE);
    }

    /**
     * Whether this subtree contains the other one (equal, or an ancestor of it). Always false unless
     * both are subtree partitions.
     */
    public boolean containsSubtree(Partition other) {
        if (kind() != Kind.SUBTREE || other.kind() != Kind.SUBTREE) {
            return false;
        }
        String base = baseDn();
        String dn = other.baseDn();
        return dn.equals(base) || dn.endsWith("," + base);
    }

    private String suffix(Kind expected) {
        if (kind() != expected) {
            throw new IllegalStateException("not a " + expected.name().toLowerCase(java.util.Locale.ROOT) + " partition");
        }
        return value.substring(value.indexOf(':') + 1);
    }

    @Override
    public int compareTo(Partition other) {
        return value.compareTo(other.value);
    }

    @Override
    public String toString() {
        return value;
    }
}
