package io.identivyr.access.directory;

import io.identivyr.access.DependencySet;
import io.identivyr.access.EntityRef;
import io.identivyr.observation.projection.Projection.Applicability;
import io.identivyr.observation.projection.Projection.CoverageEntryState;
import io.identivyr.observation.projection.Projection.EndpointState;
import io.identivyr.observation.projection.Projection.EntryResult;
import io.identivyr.observation.projection.Projection.LatestObservation;
import io.identivyr.observation.projection.Projection.ObjectState;
import io.identivyr.observation.projection.Projection.RelationshipState;
import io.identivyr.observation.projection.Projection.SourceState;
import io.identivyr.observation.projection.ProjectionEvidence.EntryKey;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Comparator;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;
import java.util.UUID;
import java.util.function.BinaryOperator;

/**
 * The accounts, groups and direct memberships of one domain as one projection session gives them.
 *
 * <p>Nothing is dropped in silence. An item that a complete run did not observe is absent, and the coverage of its
 * entry decides whether that may be said. An item whose state is not known stays, marked, so that it can prevent
 * a DENIED. Entities are told apart by {@code objectGUID} alone, which is unique in a domain; a type that contradicts
 * the observed one is reported and not matched.
 */
public final class DirectoryFacts {

    static final String USER = "ad.user";
    static final String COMPUTER = "ad.computer";
    static final String GROUP = "ad.group";
    static final String MEMBER_OF = "ad.member-of";
    static final String PRIMARY_GROUP = "ad.primary-group";
    /** What a directory never gives members. Any other type may hold some that nobody read. */
    private static final Set<String> WITHOUT_MEMBERS = Set.of(USER, COMPUTER, "ad.contact");

    /** An allow-list, like the one of a witness step: a state added later is not usable. */
    private static final Set<Applicability> USABLE = Set.of(Applicability.CONTEMPORARY, Applicability.UNCERTAIN);

    /**
     * One direct membership. Only a usable one can be a premise; another can only prevent a conclusion. {@code superseded}: the
     * connector that observed it last is too old to be believed, whatever the projection says about the state.
     */
    record Edge(String name, EntityRef from, EntityRef to, String partition, Applicability applicability, Set<String> findings,
            LatestObservation observation, boolean superseded) {

        static final Comparator<Edge> ORDER = Comparator.comparing((Edge e) -> e.to().nativeId()).thenComparing(Edge::name)
                .thenComparing(e -> e.from().nativeId()).thenComparing(Edge::applicability);

        boolean usable() {
            return USABLE.contains(applicability) && observation != null && !superseded;
        }

        boolean contemporary() {
            return usable() && applicability == Applicability.CONTEMPORARY;
        }

        UUID run() {
            return observation == null ? null : observation.runId();
        }
    }

    private final String source;
    private final List<DependencySet.Entry> entries = new ArrayList<>();
    private final Set<EntryKey> superseded = new TreeSet<>();
    private final Map<String, String> types = new HashMap<>();
    /** Every account, group or other member, with each type it was observed with. */
    private final Set<EntityRef> principals = new HashSet<>();
    private final Set<String> contradicted = new TreeSet<>();
    /** The subtree of each group that is observed now. */
    private final Map<String, String> groups = new HashMap<>();
    private final Map<String, List<Edge>> members = new HashMap<>();
    private final Map<String, List<Edge>> parents = new HashMap<>();

    /** From everything one projection session says about one source. */
    public DirectoryFacts(SourceState source, Collection<ObjectState> objects, Collection<RelationshipState> relationships,
            Collection<CoverageEntryState> coverage) {
        this.source = source.source();
        coverage.forEach(c -> entries.add(DependencySet.Entry.of(source, c)));
        coverage.stream().filter(DirectoryFacts::superseded).forEach(c -> superseded.add(c.entry()));
        for (ObjectState o : objects) {
            if (!present(o.applicability())) {
                continue;
            }
            type(o.nativeId(), o.type());
            if (DirectoryMembershipEvaluator.isPrincipal(o.type())) {
                principals.add(new EntityRef(this.source, o.type(), o.nativeId()));
            }
            if (o.type().equals(GROUP) && USABLE.contains(o.applicability()) && o.partition() != null) {
                groups.put(o.nativeId(), o.partition());
            }
        }
        for (RelationshipState r : relationships) {
            if (!present(r.applicability()) || !r.type().equals(MEMBER_OF) && !r.type().equals(PRIMARY_GROUP)) {
                continue;
            }
            Set<String> codes = new TreeSet<>();
            r.findings().forEach(f -> codes.add(f.code()));
            Edge e = new Edge(r.type(), ref(r.from()), ref(r.to()), r.partition(), r.applicability(), codes, r.latestObservation(),
                    r.latestObservation() == null || !ConnectorVersion.sound(r.latestObservation().connectorVersion()));
            members.computeIfAbsent(e.to().nativeId(), k -> new ArrayList<>()).add(e);
            parents.computeIfAbsent(e.from().nativeId(), k -> new ArrayList<>()).add(e);
        }
        parents.values().forEach(l -> l.sort(Edge.ORDER));
    }

    /** Everything but what a complete run did not find: about that one, the coverage of the entry decides. */
    private static boolean present(Applicability a) {
        return a != Applicability.NOT_OBSERVED_IN_COMPLETE_RUN;
    }

    /** Whether the entry was read by a connector that is too old. Without a coverage there is nothing to believe in the first place. */
    private static boolean superseded(CoverageEntryState c) {
        return c.latestCoverage() != null ? !ConnectorVersion.sound(c.latestCoverage().run().connectorVersion())
                : c.latestResult() == EntryResult.COMPLETE_ELIGIBLE;
    }

    private EntityRef ref(EndpointState e) {
        type(e.nativeId(), e.type());
        EntityRef ref = new EntityRef(source, e.type(), e.nativeId());
        principals.add(ref);
        return ref;
    }

    private void type(String id, String type) {
        String other = types.putIfAbsent(id, type);
        if (other != null && !other.equals(type)) {
            contradicted.add(id);
            types.merge(id, type, BinaryOperator.minBy(Comparator.naturalOrder())); // The same one, however the facts arrive.
        }
    }

    String source() {
        return source;
    }

    List<DependencySet.Entry> entries() {
        return entries;
    }

    /** Everybody a question about membership can be asked for, in no particular order: objects, and both ends of the memberships. */
    Set<EntityRef> principals() {
        return principals;
    }

    /** Whether the latest coverage of the entry is that of a connector whose absences are not to be believed. */
    boolean superseded(EntryKey entry) {
        return superseded.contains(entry);
    }

    /** Whether anything observed names this object. */
    boolean knows(String id) {
        return types.containsKey(id);
    }

    /** Whether something was observed that says the object is of another type. */
    boolean contradicts(EntityRef ref) {
        return contradicted.contains(ref.nativeId()) || !types.getOrDefault(ref.nativeId(), ref.type()).equals(ref.type());
    }

    /** Whether the member of a list can have members itself: every type not known to have none, and one whose type is contradicted. */
    boolean canHaveMembers(EntityRef ref) {
        return !WITHOUT_MEMBERS.contains(ref.type()) || contradicted.contains(ref.nativeId());
    }

    /** The type it was first observed with; what was never observed is asked about as a group. */
    String type(String id) {
        return types.getOrDefault(id, GROUP);
    }

    /** The subtree that holds the group, and with it the entry of its member list; {@code null} if nobody read that list. */
    String subtree(String id) {
        return groups.get(id);
    }

    /** The memberships that name the group as the container, in no particular order. */
    List<Edge> members(String group) {
        return members.getOrDefault(group, List.of());
    }

    /** The memberships of the principal, sorted. */
    List<Edge> parents(String principal) {
        return parents.getOrDefault(principal, List.of());
    }
}
