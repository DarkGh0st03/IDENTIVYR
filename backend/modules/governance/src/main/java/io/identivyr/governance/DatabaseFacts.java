package io.identivyr.governance;

import io.identivyr.access.EntityRef;
import java.util.Collection;
import java.util.Collections;
import java.util.Comparator;
import java.util.HashSet;
import java.util.List;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.SortedSet;
import java.util.TreeSet;

/**
 * What G08 needs of the PostgreSQL servers that the declarations list in full: their databases, schemas and relations, and
 * every row that grants a role or a privilege. The roles themselves are {@link Facts#loginRoles()}. A row about a column or
 * about objects not made yet is not here: no declaration can approve one, and G08 does not judge them.
 */
public record DatabaseFacts(List<NamedObject> objects, List<RoleMembership> memberships, List<PrivilegeGrant> grants) {

    public static final DatabaseFacts EMPTY = new DatabaseFacts(List.of(), List.of(), List.of());

    public enum ObjectKind { DATABASE, SCHEMA, RELATION }

    /** An object by its names. {@code database} is empty for a database, and {@code schema} for a database or a schema. */
    public record ObjectName(ObjectKind kind, String database, String schema, String name) {

        public ObjectName {
            nonNull(kind, database, schema, name);
            if (database.isEmpty() != (kind == ObjectKind.DATABASE) || schema.isEmpty() != (kind != ObjectKind.RELATION)) {
                throw new IllegalArgumentException("an object is named by what contains it, and by nothing else");
            }
        }

        /** The coverage partition where the object and its privileges are read. */
        String partition() {
            return switch (kind) {
                case DATABASE -> "cluster";
                case SCHEMA -> "database:" + database;
                case RELATION -> "schema:" + database + "." + schema;
            };
        }
    }

    /** The other end of a relationship, and the observation of the relationship. */
    public record Reference(EntityRef to, Observed link) {
        public Reference {
            nonNull(to, link);
        }
    }

    /**
     * @param name empty if a part of it was not observed: the object is then not current
     * @param builtInPrivileges whether nobody ever wrote its list of privileges, so that the server's own apply
     * @param owner empty if there is not exactly one
     */
    public record NamedObject(EntityRef ref, Optional<ObjectName> name, boolean builtInPrivileges, Optional<Reference> owner, Observed observed) {
        public NamedObject {
            nonNull(ref, name, owner, observed);
        }
    }

    /** What a membership lets the member do. Each one that is on gives more. */
    public record RoleOptions(boolean admin, boolean inherit, boolean set) {

        static final RoleOptions NONE = new RoleOptions(false, false, false);

        boolean covers(RoleOptions o) {
            return (admin || !o.admin) && (inherit || !o.inherit) && (set || !o.set);
        }

        RoleOptions and(RoleOptions o) {
            return new RoleOptions(admin || o.admin, inherit || o.inherit, set || o.set);
        }
    }

    /** Privileges on one object, and those among them that the grantee may grant to others. */
    public record Privileges(SortedSet<String> granted, SortedSet<String> grantable) {

        static final Privileges NONE = of(Set.of(), Set.of());

        public static Privileges of(Collection<String> granted, Collection<String> grantable) {
            return new Privileges(new TreeSet<>(granted), new TreeSet<>(grantable));
        }

        public Privileges {
            granted = Collections.unmodifiableSortedSet(new TreeSet<>(granted));
            grantable = Collections.unmodifiableSortedSet(new TreeSet<>(grantable));
            if (!granted.containsAll(grantable)) {
                throw new IllegalArgumentException("only a privilege that was granted can be granted on");
            }
        }

        boolean covers(Privileges o) {
            return granted.containsAll(o.granted) && grantable.containsAll(o.grantable);
        }

        Privileges and(Privileges o) {
            SortedSet<String> all = new TreeSet<>(granted);
            all.addAll(o.granted);
            SortedSet<String> further = new TreeSet<>(grantable);
            further.addAll(o.grantable);
            return new Privileges(all, further);
        }
    }

    /** One grant of a role to a member. There may be several of the same pair, each by another grantor. */
    public record RoleMembership(EntityRef ref, Optional<Reference> role, Optional<Reference> member, Optional<Reference> grantor,
            RoleOptions options, Observed observed) {
        public RoleMembership {
            nonNull(ref, role, member, grantor, options, observed);
        }
    }

    /**
     * What one grantor gave one grantee on one object. Of a row that is no longer there, the references are those last seen.
     *
     * @param toPublic whether it is for everybody; {@code grantee} is then empty, as it is if it cannot be told
     */
    public record PrivilegeGrant(EntityRef ref, Optional<Reference> on, boolean toPublic, Optional<Reference> grantee,
            Optional<Reference> grantor, Privileges privileges, Observed observed) {
        public PrivilegeGrant {
            nonNull(ref, on, grantee, grantor, privileges, observed);
            if (toPublic && grantee.isPresent()) {
                throw new IllegalArgumentException("a grant is for everybody or for one role");
            }
        }
    }

    public DatabaseFacts {
        objects = sorted(objects, NamedObject::ref);
        memberships = sorted(memberships, RoleMembership::ref);
        grants = sorted(grants, PrivilegeGrant::ref);
    }

    /** The source of every fact. */
    Set<String> sources() {
        Set<String> out = new HashSet<>();
        objects.forEach(x -> out.add(x.ref().source()));
        memberships.forEach(x -> out.add(x.ref().source()));
        grants.forEach(x -> out.add(x.ref().source()));
        return out;
    }

    private static <T> List<T> sorted(Collection<T> items, java.util.function.Function<T, EntityRef> ref) {
        List<T> out = items.stream().sorted(Comparator.comparing(ref, Facts.REF)).toList();
        for (int i = 1; i < out.size(); i++) {
            if (ref.apply(out.get(i - 1)).equals(ref.apply(out.get(i)))) {
                throw new IllegalArgumentException("a fact is given twice");
            }
        }
        return out;
    }

    private static void nonNull(Object... values) {
        for (Object v : values) {
            Objects.requireNonNull(v, "a component of a fact is missing");
        }
    }
}
