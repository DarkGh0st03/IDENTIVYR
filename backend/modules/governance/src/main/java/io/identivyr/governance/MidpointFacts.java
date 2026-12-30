package io.identivyr.governance;

import io.identivyr.access.EntityRef;
import io.identivyr.governance.DatabaseFacts.Reference;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashSet;
import java.util.List;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.TreeSet;
import java.util.function.Function;

/**
 * What the midPoints that the declarations name decided (ADR-063), objects and links that are no longer observed included. They
 * are midPoint's own statements: nothing here says what is in a directory.
 */
public record MidpointFacts(List<Person> people, List<Role> roles, List<DirectoryObject> accounts, List<DirectoryObject> groups) {

    public static final MidpointFacts EMPTY = new MidpointFacts(List.of(), List.of(), List.of(), List.of());

    /** Where midPoint says that an assignment comes from. */
    public enum Origin {
        /** Somebody gave it. */
        GIVEN,
        /** A rule of midPoint made it, for example from the department in the HR data. */
        BY_RULE,
        /** A rule of midPoint copied it from what was already in the directory: nobody decided it. */
        FROM_DIRECTORY,
        /** Made with midPoint, recorded in another way, or not recorded. */
        UNKNOWN
    }

    /** That an assignment of a person gives them a role, directly or through others: two observations. */
    public record Given(EntityRef assignment, EntityRef role, Origin origin, Observed link, Observed observed) {
        public Given {
            nonNull(assignment, role, origin, link, observed);
        }

        boolean current() {
            return link.current() && observed.current();
        }
    }

    /**
     * @param enabled the state that midPoint computed; empty if it did not say
     * @param changedAt when midPoint last changed the person, their assignments included, by midPoint's clock
     * @param accounts the accounts that midPoint calls theirs, in the one directory that was read
     */
    public record Person(EntityRef ref, Optional<Boolean> enabled, Optional<Instant> changedAt, List<Reference> accounts, List<Reference> roles,
            List<Given> given, Observed observed) {
        public Person {
            nonNull(ref, enabled, changedAt, observed);
            accounts = ordered(accounts, Reference::to);
            roles = ordered(roles, Reference::to);
            given = given.stream().sorted(Comparator.comparing(Given::assignment, Facts.REF).thenComparing(Given::role, Facts.REF)).toList();
        }
    }

    /** @param groups the groups that midPoint keeps for the role */
    public record Role(EntityRef ref, Optional<Instant> changedAt, List<Reference> groups, Observed observed) {
        public Role {
            nonNull(ref, changedAt, observed);
            groups = ordered(groups, Reference::to);
        }
    }

    /**
     * An account or a group of the directory, as midPoint remembers it.
     *
     * @param directoryId its identifier in the directory; empty if midPoint does not have it
     * @param there whether midPoint takes it for one that exists
     * @param enabled what midPoint decided about an account; empty for a group, or if it did not say
     */
    public record DirectoryObject(EntityRef ref, Optional<String> directoryId, boolean there, Optional<Boolean> enabled, Observed observed) {
        public DirectoryObject {
            nonNull(ref, directoryId, enabled, observed);
        }
    }

    public MidpointFacts {
        people = ordered(people, Person::ref);
        roles = ordered(roles, Role::ref);
        accounts = ordered(accounts, DirectoryObject::ref);
        groups = ordered(groups, DirectoryObject::ref);
    }

    Set<String> sources() {
        Set<String> out = new TreeSet<>();
        people.forEach(x -> out.add(x.ref().source()));
        roles.forEach(x -> out.add(x.ref().source()));
        accounts.forEach(x -> out.add(x.ref().source()));
        groups.forEach(x -> out.add(x.ref().source()));
        return out;
    }

    private static <T> List<T> ordered(List<T> items, Function<T, EntityRef> ref) {
        List<T> out = new ArrayList<>(items);
        out.sort(Comparator.comparing(ref, Facts.REF));
        Set<EntityRef> seen = new HashSet<>();
        if (!out.stream().map(ref).allMatch(seen::add)) {
            throw new IllegalArgumentException("a fact is given twice");
        }
        return List.copyOf(out);
    }

    private static void nonNull(Object... values) {
        for (Object v : values) {
            Objects.requireNonNull(v, "a component of a fact is missing");
        }
    }
}
