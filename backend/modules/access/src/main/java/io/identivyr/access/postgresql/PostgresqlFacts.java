package io.identivyr.access.postgresql;

import io.identivyr.access.DependencySet;
import io.identivyr.access.Work;
import io.identivyr.observation.projection.Projection.Applicability;
import io.identivyr.observation.projection.Projection.CoverageEntryState;
import io.identivyr.observation.projection.Projection.EvidenceScope;
import io.identivyr.observation.projection.Projection.Finding;
import io.identivyr.observation.projection.Projection.LatestObservation;
import io.identivyr.observation.projection.Projection.ObjectState;
import io.identivyr.observation.projection.Projection.RelationshipState;
import io.identivyr.observation.projection.Projection.SourceState;
import io.identivyr.observation.projection.ProjectionEvidence.EntryKey;
import io.identivyr.observation.projection.ProjectionEvidence.Kind;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collection;
import java.util.Comparator;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;

/**
 * The authorization metadata of one PostgreSQL cluster as one projection session gives it, joined for evaluation.
 *
 * <p>Nothing is dropped in silence. An item that was not observed in a complete run is absent, and the coverage of its
 * entry decides whether that may be said. An item whose state is not known, whose facts cannot be read or whose
 * references are missing stays, marked, so that it can prevent a DENIED.
 */
public final class PostgresqlFacts {

    static final String CLUSTER = "cluster";
    static final String ROLE = "pg.role";
    static final String MEMBERSHIP = "pg.membership";
    static final String DATABASE = "pg.database";
    static final String SCHEMA = "pg.schema";
    static final String RELATION = "pg.relation";
    static final String POLICY = "pg.policy";
    static final String ACL_ENTRY = "pg.acl-entry";
    static final String MEMBER = "pg.member";
    static final String GRANTED_ROLE = "pg.granted-role";
    static final String OWNED_BY = "pg.owned-by";
    static final String ACL_ON = "pg.acl-on";
    static final String ACL_GRANTEE = "pg.acl-grantee";
    static final String POLICY_ON = "pg.policy-on";
    static final String POLICY_ROLE = "pg.policy-role";

    /** One item as evidence. Only a usable one can be a premise; the others can only prevent a conclusion. */
    record Evidence(String type, String id, boolean usable, Applicability applicability, Set<String> findings,
            LatestObservation observation, EntryKey entry) {

        /** An allow-list, like the one of a witness step: a state added later is not usable. */
        private static final Set<Applicability> USABLE = Set.of(Applicability.CONTEMPORARY, Applicability.UNCERTAIN);

        static Evidence of(ObjectState o) {
            return of(o.type(), o.nativeId(), o.applicability(), o.findings(), o.latestObservation(),
                    new EntryKey(o.partition(), Kind.OBJECT, o.type()));
        }

        static Evidence of(RelationshipState r) {
            return of(r.type(), r.from().nativeId() + ">" + r.to().nativeId(), r.applicability(), r.findings(), r.latestObservation(),
                    new EntryKey(r.partition(), Kind.RELATIONSHIP, r.type()));
        }

        private static Evidence of(String type, String id, Applicability a, List<Finding> findings, LatestObservation observation,
                EntryKey entry) {
            Set<String> codes = new TreeSet<>();
            findings.forEach(f -> codes.add(f.code()));
            return new Evidence(type, id, USABLE.contains(a) && observation != null, a, codes, observation, entry);
        }

        String name() {
            return type + "/" + id;
        }
    }

    /** A role, database, schema or relation. */
    record Item(Evidence item, String partition, Map<String, String> facts) {
    }

    /** The end of a relationship. An item has exactly one of each kind, so one in doubt says nothing: it could be any other. */
    record Link(Evidence item, String to) {

        static boolean known(Link link) {
            return link != null && link.item().usable();
        }
    }

    /** One grant of a membership. A role is {@code null} if there is not exactly one. */
    record Membership(Evidence item, Link member, Link role, Map<String, String> facts) {

        boolean usable() {
            return item.usable() && Link.known(member) && Link.known(role);
        }

        /** One of the three options; {@code null} if it cannot be read. */
        Boolean option(String name) {
            return bool(facts.get(name));
        }
    }

    /**
     * What one grantor gave one grantee on an object or a column. {@code privileges} is {@code null} if they cannot be
     * read; {@code grantee} is {@code null} for PUBLIC, and also if it cannot be told.
     *
     * @param column 0 for the whole object, and -1 if it cannot be read
     */
    record Grant(Evidence item, Link on, Link grantee, boolean toPublic, int column, Set<String> privileges) {

        boolean usable() {
            return item.usable() && Link.known(on) && (toPublic || Link.known(grantee)) && privileges != null && column >= 0;
        }
    }

    /**
     * One row security policy. {@code roles} are the roles it is for, besides PUBLIC; {@code complete} says whether they are
     * as many as the policy declares.
     */
    record Policy(Evidence item, Link on, List<Link> roles, boolean complete, Map<String, String> facts) {
    }

    private final String source;
    private final List<DependencySet.Entry> entries = new ArrayList<>();
    private final Map<EntryKey, EvidenceScope> scopes = new HashMap<>();
    private final Map<String, Item> items = new HashMap<>();
    private final Set<String> roles = new HashSet<>();
    private final Map<String, List<Link>> owners = new HashMap<>();
    private final Map<String, List<Membership>> memberships = new HashMap<>();
    private final Map<String, List<Grant>> grants = new HashMap<>();
    private final Map<String, List<Policy>> policies = new HashMap<>();
    private final Map<String, String> predefined = new TreeMap<>();

    /** From everything one projection session says about one source. */
    public PostgresqlFacts(SourceState source, Collection<ObjectState> objects, Collection<RelationshipState> relationships,
            Collection<CoverageEntryState> coverage) {
        this.source = source.source();
        coverage.forEach(c -> {
            entries.add(DependencySet.Entry.of(source, c));
            scopes.put(c.entry(), c.scope());
        });
        relationships.stream().filter(r -> present(r.applicability()) && r.to().type().equals(ROLE)).forEach(r -> roles.add(r.to().nativeId()));
        objects.stream().filter(o -> present(o.applicability()) && o.type().equals(ROLE)).forEach(o -> roles.add(o.nativeId()));
        Map<String, List<Link>> links = new HashMap<>();
        relationships.stream().filter(r -> present(r.applicability())).sorted(Comparator.comparing(r -> r.to().nativeId()))
                .forEach(r -> links.computeIfAbsent(key(r.type(), key(r.from().type(), r.from().nativeId())), k -> new ArrayList<>())
                        .add(new Link(Evidence.of(r), key(r.to().type(), r.to().nativeId()))));
        objects.stream().filter(o -> present(o.applicability())).sorted(Comparator.comparing(ObjectState::type)
                .thenComparing(ObjectState::nativeId)).forEach(o -> {
                    String key = key(o.type(), o.nativeId());
                    Map<String, String> facts = o.applicableVersion() == null ? Map.of() : o.applicableVersion().facts();
                    Evidence item = Evidence.of(o);
                    switch (o.type()) {
                        case ROLE, DATABASE, SCHEMA, RELATION -> {
                            items.put(key, new Item(item, o.partition(), facts));
                            owners.put(key, links.getOrDefault(key(OWNED_BY, key), List.of()));
                            if (o.type().equals(ROLE) && ServerVersion.isPredefined(o.nativeId())) {
                                predefined.put(o.nativeId(), item.usable() ? String.valueOf(facts.get("name")) : null);
                            }
                        }
                        case MEMBERSHIP -> {
                            Membership m = new Membership(item, only(links, MEMBER, key), only(links, GRANTED_ROLE, key), facts);
                            memberships.computeIfAbsent(Link.known(m.member()) ? m.member().to() : "", k -> new ArrayList<>()).add(m);
                        }
                        case ACL_ENTRY -> grant(o, item, facts, only(links, ACL_ON, key), only(links, ACL_GRANTEE, key));
                        case POLICY -> {
                            Link on = only(links, POLICY_ON, key);
                            List<Link> roles = links.getOrDefault(key(POLICY_ROLE, key), List.of());
                            policies.computeIfAbsent(Link.known(on) ? on.to() : "? " + o.partition(), k -> new ArrayList<>()).add(
                                    new Policy(item, on, roles, String.valueOf(roles.size()).equals(facts.get("role_count")), facts));
                        }
                        default -> { }
                    }
                });
    }

    private void grant(ObjectState o, Evidence item, Map<String, String> facts, Link on, Link grantee) {
        if ("default".equals(facts.get("object_kind"))) {
            return; // A promise about objects not made yet: it is copied into their own privileges when they are.
        }
        Boolean everybody = bool(facts.get("grantee_public"));
        boolean toPublic = Boolean.TRUE.equals(everybody) && grantee == null;
        Link to = Boolean.FALSE.equals(everybody) ? grantee : null; // For PUBLIC and for a role at once: it cannot be told for whom.
        String privileges = facts.get("privileges");
        String number = facts.get("column_number");
        int column = "column".equals(facts.get("object_kind")) ? number != null && number.matches("[1-9][0-9]{0,3}") ? Integer.parseInt(number) : -1
                : facts.get("object_kind") == null ? -1 : 0;
        // One whose object cannot be told could be on any object of its partition.
        grants.computeIfAbsent(Link.known(on) ? on.to() : "? " + o.partition(), k -> new ArrayList<>())
                .add(new Grant(item, on, to, toPublic, column, privileges == null ? null : new TreeSet<>(Arrays.asList(privileges.split(",")))));
    }

    /** Everything but what a complete run did not find: about that one, the coverage of the entry decides. */
    private static boolean present(Applicability a) {
        return a != Applicability.NOT_OBSERVED_IN_COMPLETE_RUN;
    }

    /** A reference of which an item has exactly one; {@code null} if it is missing or contradictory. */
    private static Link only(Map<String, List<Link>> links, String type, String from) {
        List<Link> found = links.getOrDefault(key(type, from), List.of());
        return found.size() == 1 ? found.getFirst() : null;
    }

    static String key(String type, String id) {
        return type + " " + id;
    }

    static Boolean bool(String text) {
        return "true".equals(text) ? Boolean.TRUE : "false".equals(text) ? Boolean.FALSE : null;
    }

    String source() {
        return source;
    }

    List<DependencySet.Entry> entries() {
        return entries;
    }

    /**
     * The roles this one could act as, or could make itself a member of, by one statement of its own (M2-10).
     *
     * @param work what looking for them, and writing out each derivation, is taken from
     */
    public List<RoleStep> roleSteps(String role, Work work) {
        return RoleStep.of(this, role, work);
    }

    /** The OID of every role that was observed or that anything observed refers to, in no particular order. */
    Set<String> roles() {
        return roles;
    }

    /** {@code null} if it was not observed. */
    Item item(String type, String id) {
        return items.get(key(type, id));
    }

    List<Link> owners(String type, String id) {
        return owners.getOrDefault(key(type, id), List.of());
    }

    List<Membership> memberships(String role) {
        return memberships.getOrDefault(key(ROLE, role), List.of());
    }

    /** Memberships that could be anybody's. */
    List<Membership> anybodysMemberships() {
        return memberships.getOrDefault("", List.of());
    }

    /** What was granted on an object and its columns, and what could have been. */
    List<Grant> grants(Item object) {
        List<Grant> all = new ArrayList<>(grants.getOrDefault(key(object.item().type(), object.item().id()), List.of()));
        all.addAll(grants.getOrDefault("? " + object.partition(), List.of()));
        return all;
    }

    /** The policies of a relation, and those that could be. */
    List<Policy> policies(Item relation) {
        List<Policy> all = new ArrayList<>(policies.getOrDefault(key(RELATION, relation.item().id()), List.of()));
        all.addAll(policies.getOrDefault("? " + relation.partition(), List.of()));
        return all;
    }

    /** The schemas of a database that have this name: one, unless the facts contradict each other. */
    List<Item> schemas(String partition, String name) {
        return items.values().stream().filter(i -> i.item().type().equals(SCHEMA) && partition.equals(i.partition()) && name.equals(i.facts().get("name")))
                .sorted(Comparator.comparing(i -> i.item().id())).toList();
    }

    /** The predefined roles that were observed, by OID; the name is {@code null} if the state of the role is not known. */
    Map<String, String> predefined() {
        return predefined;
    }

    /** Whether all of these items were read under one consistency claim. */
    boolean oneScope(Collection<Evidence> evidence) {
        Set<EvidenceScope> found = new HashSet<>();
        evidence.forEach(i -> found.add(scopes.get(i.entry())));
        return found.size() == 1 && !found.contains(null);
    }
}
