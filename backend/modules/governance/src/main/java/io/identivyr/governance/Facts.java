package io.identivyr.governance;

import io.identivyr.access.EntityRef;
import io.identivyr.access.Reason;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Collections;
import java.util.Comparator;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.SortedSet;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.UUID;

/**
 * The observed state, already qualified, as the rules need it (ADR-051 §3). The core fills it from <b>one</b>
 * projection session, objects that are no longer observed included. The rules never repair a fact: a value that
 * contradicts itself or names an object twice is refused here, because it is a defect of whoever filled it.
 *
 * @param epochs the epoch of every source used, from the same session
 */
public record Facts(Instant evaluatedAt, String projectionConfigurationDigest, Map<String, String> epochs,
        List<Person> people, List<Account> accounts, List<NonHuman> nonHumans, List<LoginRole> loginRoles,
        List<Binding> bindings, List<Group> groups, DatabaseFacts databases, MidpointFacts midpoints,
        CredentialFacts credentials, List<Coverage> coverage) {

    /** With midPoint facts but without credential metadata. */
    public Facts(Instant evaluatedAt, String projectionConfigurationDigest, Map<String, String> epochs,
            List<Person> people, List<Account> accounts, List<NonHuman> nonHumans, List<LoginRole> loginRoles,
            List<Binding> bindings, List<Group> groups, DatabaseFacts databases, MidpointFacts midpoints,
            List<Coverage> coverage) {
        this(evaluatedAt, projectionConfigurationDigest, epochs, people, accounts, nonHumans, loginRoles, bindings, groups,
                databases, midpoints, CredentialFacts.EMPTY, coverage);
    }

    /** With credential facts but without any midPoint. */
    public Facts(Instant evaluatedAt, String projectionConfigurationDigest, Map<String, String> epochs,
            List<Person> people, List<Account> accounts, List<NonHuman> nonHumans, List<LoginRole> loginRoles,
            List<Binding> bindings, List<Group> groups, DatabaseFacts databases, CredentialFacts credentials,
            List<Coverage> coverage) {
        this(evaluatedAt, projectionConfigurationDigest, epochs, people, accounts, nonHumans, loginRoles, bindings, groups,
                databases, MidpointFacts.EMPTY, credentials, coverage);
    }

    /** Without the memberships and privileges of any PostgreSQL server, and without midPoint or credential metadata. */
    public Facts(Instant evaluatedAt, String projectionConfigurationDigest, Map<String, String> epochs,
            List<Person> people, List<Account> accounts, List<NonHuman> nonHumans, List<LoginRole> loginRoles,
            List<Binding> bindings, List<Group> groups, List<Coverage> coverage) {
        this(evaluatedAt, projectionConfigurationDigest, epochs, people, accounts, nonHumans, loginRoles, bindings, groups,
                DatabaseFacts.EMPTY, CredentialFacts.EMPTY, coverage);
    }

    /** With the PostgreSQL facts of G08 but without credential metadata. */
    public Facts(Instant evaluatedAt, String projectionConfigurationDigest, Map<String, String> epochs,
            List<Person> people, List<Account> accounts, List<NonHuman> nonHumans, List<LoginRole> loginRoles,
            List<Binding> bindings, List<Group> groups, DatabaseFacts databases, List<Coverage> coverage) {
        this(evaluatedAt, projectionConfigurationDigest, epochs, people, accounts, nonHumans, loginRoles, bindings, groups,
                databases, CredentialFacts.EMPTY, coverage);
    }

    /** An HR record. {@code employment} is what HR says today, not what a date suggests. */
    public record Person(EntityRef ref, Employment employment, Observed observed) {
        public Person {
            nonNull(ref, employment, observed);
        }
    }

    public enum Employment { ACTIVE, LEAVE, TERMINATED, UNRECOGNIZED }

    /** A directory account a person may hold. {@code enabled} is empty if the directory did not say. */
    public record Account(EntityRef ref, String name, Optional<Boolean> enabled, Association association, Observed observed) {
        public Account {
            nonNull(ref, name, enabled, association, observed);
        }
    }

    public enum Link {
        /** Confirmed and contemporary: the only association that may name a person (ADR-043 §6). */
        DEFINITIVE,
        /** Candidate, ambiguous, not current, or with an identifier that leads nowhere: who holds it is not settled. */
        UNSETTLED,
        /** The directory states no identifier of a person. */
        NO_IDENTIFIER
    }

    /**
     * Where the identifiers of an account lead, whether or not that settles who holds it. It exists for two questions only:
     * whether an account leads to anybody (G06), and whose it may be, so that a doubt does not close a finding (G07). It
     * never names a person in an answer.
     *
     * @param determined false if nothing was concluded from its identifiers: it may be anybody's
     * @param persons every person that one of its identifiers is of, no longer observed ones included
     * @param unknownNumber whether one of its identifiers is of nobody that a complete source of people ever had
     */
    public record Lead(boolean determined, SortedSet<EntityRef> persons, boolean unknownNumber) {

        public static final Lead NOWHERE = to(Set.of(), false);
        public static final Lead UNDETERMINED = new Lead(false, ordered(Set.of()), false);
        public static final Lead UNKNOWN_NUMBER = to(Set.of(), true);

        public Lead {
            persons = ordered(persons);
            if (!determined && (unknownNumber || !persons.isEmpty())) {
                throw new IllegalArgumentException("what is not determined leads to nobody in particular");
            }
        }

        /** To these persons, and possibly to somebody unknown. */
        public static Lead to(Collection<EntityRef> persons, boolean unknownNumber) {
            return new Lead(true, ordered(persons), unknownNumber);
        }

        private static SortedSet<EntityRef> ordered(Collection<EntityRef> refs) {
            SortedSet<EntityRef> out = new TreeSet<>(REF);
            out.addAll(refs);
            return Collections.unmodifiableSortedSet(out);
        }
    }

    /**
     * {@code reasons} qualify a definitive association, or say why there is none. An uncertain one names no person: what it
     * may lead to is only in {@code lead}.
     */
    public record Association(Link link, Optional<EntityRef> person, Set<Reason> reasons, Lead lead) {

        /** With the lead that the link itself gives: that person, nobody, or not determined. */
        public Association(Link link, Optional<EntityRef> person, Set<Reason> reasons) {
            this(link, person, reasons, switch (link) {
                case DEFINITIVE -> Lead.to(person.stream().toList(), false);
                case NO_IDENTIFIER -> Lead.NOWHERE;
                case UNSETTLED -> Lead.UNDETERMINED;
            });
        }

        public Association {
            nonNull(link, person, lead);
            reasons = Collections.unmodifiableSet(new TreeSet<>(reasons));
            if (person.isPresent() != (link == Link.DEFINITIVE)) {
                throw new IllegalArgumentException("a definitive association names a person, and no other does");
            }
            if (link == Link.DEFINITIVE && !lead.equals(Lead.to(List.of(person.get()), false))
                    || link == Link.NO_IDENTIFIER && !lead.equals(Lead.NOWHERE)) {
                throw new IllegalArgumentException("an association and where it leads contradict each other");
            }
        }
    }

    /**
     * An identity that is non-human by its native type, or an account with an indicator of service use. It may
     * also be listed as an {@link Account}. {@code namespace} is empty outside Kubernetes. Every machine belongs
     * here, because any of them can be a member of a privileged group; {@code needsOwner} says whether G02 asks who
     * answers for it (not for an ordinary workstation).
     */
    public record NonHuman(EntityRef ref, String namespace, String name, boolean needsOwner, Observed observed) {
        public NonHuman {
            nonNull(ref, namespace, name, observed);
        }
    }

    /**
     * A PostgreSQL role. Nothing observed says whether a person or a program uses it, so it is not a {@link NonHuman}.
     * {@code canLogin} is the attribute of the role itself: who is a member of it may still act as it.
     */
    public record LoginRole(EntityRef ref, String name, boolean canLogin, Observed observed) {
        public LoginRole {
            nonNull(ref, name, observed);
        }
    }

    /** {@code kind} is Role or ClusterRole; the API group is always the RBAC one (the connector accepts no other). */
    public record RoleRef(String kind, String name) {
        public RoleRef {
            nonNull(kind, name);
        }
    }

    /** User, Group or ServiceAccount, as written in the binding. {@code namespace} is empty for the first two. */
    public record Subject(String kind, String namespace, String name) implements Comparable<Subject> {

        private static final Comparator<Subject> ORDER =
                Comparator.comparing(Subject::kind).thenComparing(Subject::namespace).thenComparing(Subject::name);

        public Subject {
            nonNull(kind, namespace, name);
        }

        @Override
        public int compareTo(Subject other) {
            return ORDER.compare(this, other);
        }
    }

    /** A subject of a binding: the link and the subject are two observations. */
    public record SubjectLink(Subject subject, int occurrences, Observed link, Observed object) {
        public SubjectLink {
            nonNull(subject, link, object);
            if (occurrences < 1) {
                throw new IllegalArgumentException("a subject occurs at least once");
            }
        }
    }

    /**
     * A RoleBinding, or a ClusterRoleBinding with an empty {@code namespace}. {@code subjectCount} is the number of subjects the binding itself declares, repetitions
     * included: it shows whether {@code subjects} are all of them.
     */
    public record Binding(EntityRef ref, String namespace, String name, RoleRef roleRef, int subjectCount,
            List<SubjectLink> subjects, Observed observed) {
        public Binding {
            nonNull(ref, namespace, name, roleRef, observed);
            subjects = subjects.stream().sorted(Comparator.comparing(SubjectLink::subject)).toList();
            unique(subjects, SubjectLink::subject);
        }
    }

    public record Group(EntityRef ref, String name, Observed observed) {
        public Group {
            nonNull(ref, name, observed);
        }
    }

    /**
     * One coverage entry of a source: what an absence in it, and the completeness of what was read, rest on.
     *
     * @param runId the run that last covered it; null if none did
     * @param blocking why nothing can be concluded from an absence here (ADR-044 §2.1)
     * @param qualifying why such a conclusion would not be contemporary
     */
    public record Coverage(String source, String partition, String type, UUID runId, Set<Reason> blocking,
            Set<Reason> qualifying) {

        static final Comparator<Coverage> ORDER = Comparator.comparing(Coverage::source)
                .thenComparing(Coverage::partition).thenComparing(Coverage::type);

        public Coverage {
            nonNull(source, partition, type);
            blocking = Collections.unmodifiableSet(new TreeSet<>(blocking));
            qualifying = Collections.unmodifiableSet(new TreeSet<>(qualifying));
            if (runId == null && blocking.isEmpty()) {
                throw new IllegalArgumentException("an entry that no run covered supports nothing");
            }
        }

        /** Complete, eligible, fresh, and of the right source: the only state that supports an absence. */
        boolean clean() {
            return blocking.isEmpty() && qualifying.isEmpty();
        }
    }

    public Facts {
        nonNull(evaluatedAt, projectionConfigurationDigest, databases, midpoints, credentials);
        epochs = Collections.unmodifiableMap(new TreeMap<>(epochs));
        people = sorted(people, Person::ref);
        accounts = sorted(accounts, Account::ref);
        nonHumans = sorted(nonHumans, NonHuman::ref);
        loginRoles = sorted(loginRoles, LoginRole::ref);
        bindings = sorted(bindings, Binding::ref);
        groups = sorted(groups, Group::ref);
        Map<EntityRef, Account> byRef = new HashMap<>();
        accounts.forEach(a -> byRef.put(a.ref(), a));
        for (NonHuman n : nonHumans) {
            // One object listed twice was observed once. Only the standing may differ: whether it is non-human can be in doubt.
            Account a = byRef.get(n.ref());
            if (a != null && !(a.name().equals(n.name()) && a.observed().observationId().equals(n.observed().observationId())
                    && a.observed().runId().equals(n.observed().runId()))) {
                throw new IllegalArgumentException("an account and the non-human identity it is are two observations");
            }
        }
        coverage = coverage.stream().sorted(Coverage.ORDER).toList();
        unique(coverage, c -> List.of(c.source(), c.partition(), c.type()));
        Set<String> used = new TreeSet<>();
        people.forEach(x -> used.add(x.ref().source()));
        accounts.forEach(x -> used.add(x.ref().source()));
        nonHumans.forEach(x -> used.add(x.ref().source()));
        loginRoles.forEach(x -> used.add(x.ref().source()));
        bindings.forEach(x -> used.add(x.ref().source()));
        groups.forEach(x -> used.add(x.ref().source()));
        used.addAll(databases.sources());
        used.addAll(midpoints.sources());
        coverage.forEach(x -> used.add(x.source()));
        if (!epochs.keySet().containsAll(used)) {
            throw new IllegalArgumentException("a fact comes from a source without an epoch");
        }
    }

    static final Comparator<EntityRef> REF = Comparator.comparing(EntityRef::source).thenComparing(EntityRef::type)
            .thenComparing(EntityRef::nativeId);

    private static <T> List<T> sorted(Collection<T> items, java.util.function.Function<T, EntityRef> ref) {
        List<T> out = new ArrayList<>(items);
        out.sort(Comparator.comparing(ref, REF));
        unique(out, ref);
        return List.copyOf(out);
    }

    private static <T> void unique(Collection<T> items, java.util.function.Function<T, ?> key) {
        Set<Object> seen = new HashSet<>();
        for (T item : items) {
            if (!seen.add(key.apply(item))) {
                throw new IllegalArgumentException("a fact is given twice");
            }
        }
    }

    private static void nonNull(Object... values) {
        for (Object v : values) {
            Objects.requireNonNull(v, "a component of a fact is missing");
        }
    }
}
