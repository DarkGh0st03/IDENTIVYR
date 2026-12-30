package io.identivyr.governance;

import io.identivyr.access.EntityRef;
import io.identivyr.governance.Facts.RoleRef;
import io.identivyr.governance.Facts.Subject;
import java.time.Instant;
import java.util.Collections;
import java.util.Comparator;
import java.util.List;
import java.util.Objects;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.SortedMap;
import java.util.SortedSet;
import java.util.TreeMap;
import java.util.TreeSet;

/**
 * The desired state: one versioned document (ADR-051 §2). It is a statement of intent with an author, never an
 * observation: declaring who answers for an account does not show that the account belongs to that person.
 *
 * <p>Only {@link #decode} makes one, from the generic tree of a JSON document, so that a value of this type has
 * always passed every check.
 */
public final class Declarations {

    public static final String SCHEMA = "identivyr.governance-declarations/v1";
    public static final String PERSON = "hr.employee";
    public static final String USER = "ad.user";
    public static final String COMPUTER = "ad.computer";
    public static final String GROUP = "ad.group";
    public static final String SERVICE_ACCOUNT = "k8s.service-account";
    public static final String ROLE_BINDING = "k8s.role-binding";
    public static final String CLUSTER_ROLE_BINDING = "k8s.cluster-role-binding";
    public static final String DATABASE_ROLE = "pg.role";
    /** The type of a declared pair of groups, as the related object of a G07 finding: nothing observed has it. */
    public static final String INCOMPATIBLE_GROUPS = "governance.incompatible-groups";

    /** An object by the name its administrators use; {@code namespace} is empty outside Kubernetes. */
    record Name(String source, String type, String namespace, String name) {
    }

    /** {@code namespace} is empty for a ClusterRoleBinding, and only for it. */
    record BindingName(String source, String namespace, String name) {
    }

    record GroupName(String source, String name) {
    }

    /** An admitted member. {@code id} is its native identifier, or null: if it is there, the name decides nothing. */
    record Member(String type, String name, String id) {

        boolean is(EntityRef ref, String loginName) {
            return type.equals(ref.type()) && (id != null ? id.equals(ref.nativeId()) : name.equals(loginName));
        }
    }

    /** A role of a PostgreSQL server given to a member, by their names. */
    record MembershipName(String role, String member) {
    }

    /** Privileges on an object given to a role, by their names; {@code grantee} is empty for everybody. */
    record GrantName(DatabaseFacts.ObjectName on, String grantee) {

        boolean toPublic() {
            return grantee.isEmpty();
        }
    }

    /** Every membership and every privilege that one PostgreSQL server should have. */
    record ApprovedDatabase(Map<MembershipName, DatabaseFacts.RoleOptions> memberships, Map<GrantName, DatabaseFacts.Privileges> grants) {
        ApprovedDatabase {
            memberships = Map.copyOf(memberships);
            grants = Map.copyOf(grants);
        }
    }

    /** What a RoleBinding or a ClusterRoleBinding is approved to be. */
    public record ApprovedBinding(RoleRef roleRef, SortedSet<Subject> subjects) {
        public ApprovedBinding {
            subjects = Collections.unmodifiableSortedSet(new TreeSet<>(subjects));
        }
    }

    /**
     * An accepted divergence. It is bound to the finding <b>and</b> to its condition: if what was accepted
     * changes, the exception no longer covers it. It ends at {@code expiresAt}, that instant excluded.
     */
    public record Acceptance(FindingKey key, String condition, String reason, String approvedBy, Instant expiresAt) {
    }

    /** What the document says about one rule; {@code severity} is empty if the rule keeps its own. */
    record RuleSetting(boolean enabled, Optional<Severity> severity) {
    }

    /** The source and account type a credential policy (G10) is for. */
    public record CredentialPolicyKey(String source, String type) implements Comparable<CredentialPolicyKey> {

        public CredentialPolicyKey {
            Objects.requireNonNull(source, "source");
            Objects.requireNonNull(type, "type");
        }

        @Override
        public int compareTo(CredentialPolicyKey o) {
            return Comparator.comparing(CredentialPolicyKey::source).thenComparing(CredentialPolicyKey::type).compare(this, o);
        }
    }

    /**
     * What the document declares for the credentials of one source and account type (G10). At least one of the fields is
     * set. A field that can never apply to the type is refused at decode time, so its presence always means it is judged.
     */
    public record CredentialPolicy(Optional<Integer> maxAgeDays, boolean expiryRequired, Optional<Integer> warnBeforeDays) {

        public CredentialPolicy {
            Objects.requireNonNull(maxAgeDays, "maxAgeDays");
            Objects.requireNonNull(warnBeforeDays, "warnBeforeDays");
        }
    }

    /** Two groups that nobody may be in at the same time, always in the same order. */
    record IncompatibleGroups(String id, GroupName first, GroupName second) {

        /** The pair as an object: what the finding about a person is also about. */
        EntityRef ref(String people) {
            return new EntityRef(people, INCOMPATIBLE_GROUPS, id);
        }

        static IncompatibleGroups of(String id, GroupName one, GroupName other) {
            Comparator<GroupName> order = Comparator.comparing(GroupName::source).thenComparing(GroupName::name);
            return order.compare(one, other) <= 0 ? new IncompatibleGroups(id, one, other) : new IncompatibleGroups(id, other, one);
        }
    }

    /**
     * A group whose members a midPoint decides (ADR-063).
     *
     * @param role midPoint's identifier of the role that gives the membership
     */
    record EntrustedGroup(GroupName group, String midpoint, String role) {

        /** The entry as an object: what the finding about an account is also about. */
        EntityRef ref() {
            return new EntityRef(group.source(), EntrustedGroups.GROUP, group.name());
        }

        EntityRef roleRef() {
            return new EntityRef(midpoint, "midpoint.role", role);
        }
    }

    /** A midPoint as an object: what the finding about the state of an account is also about. */
    static EntityRef midpoint(String source) {
        return new EntityRef(source, EntrustedGroups.STATE, source);
    }

    /** The parts that switch on G06 and G07; one that is empty here was not in the document, and its rule does not exist for it. */
    record PersonParts(Optional<SortedMap<String, Set<Member>>> accountsWithoutPerson, Optional<List<IncompatibleGroups>> incompatibleGroups) {
        PersonParts {
            accountsWithoutPerson = accountsWithoutPerson.map(m -> Collections.unmodifiableSortedMap(new TreeMap<>(m)));
            incompatibleGroups = incompatibleGroups.map(List::copyOf);
        }

        boolean has(Rule rule) {
            return switch (rule) {
                case G01, G02, G03, G04, G05 -> true;
                case G06 -> accountsWithoutPerson.isPresent();
                case G07 -> incompatibleGroups.isPresent();
                case G08, G09, G10 -> false;
            };
        }
    }

    private final String id;
    private final int version;
    private final String digest;
    private final String people;
    private final SortedSet<String> directories;
    private final SortedSet<String> clusters;
    private final SortedSet<String> desiredClusters;
    private final SortedMap<String, Map<String, Optional<EntityRef>>> databaseServers;
    private final Optional<SortedMap<String, ApprovedDatabase>> desiredDatabaseServers;
    private final Map<Name, EntityRef> owners;
    private final Map<BindingName, ApprovedBinding> bindings;
    private final Map<GroupName, Set<Member>> privilegedGroups;
    private final Set<GroupName> completeGroups;
    private final SortedMap<FindingKey, Acceptance> acceptances;
    private final Map<Rule, RuleSetting> rules;
    private final SortedMap<CredentialPolicyKey, CredentialPolicy> credentialPolicy;
    private final PersonParts personParts;
    private final Optional<List<EntrustedGroup>> entrustedGroups;
    private final List<DeclaredResource> resources;

    Declarations(String id, int version, String digest, String people, SortedSet<String> directories,
            SortedSet<String> clusters, SortedSet<String> desiredClusters, SortedMap<String, Map<String, Optional<EntityRef>>> databaseServers,
            Optional<SortedMap<String, ApprovedDatabase>> desiredDatabaseServers, Map<Name, EntityRef> owners,
            Map<BindingName, ApprovedBinding> bindings,
            Map<GroupName, Set<Member>> privilegedGroups, Set<GroupName> completeGroups, SortedMap<FindingKey, Acceptance> acceptances,
            Map<Rule, RuleSetting> rules, SortedMap<CredentialPolicyKey, CredentialPolicy> credentialPolicy, PersonParts personParts,
            Optional<List<EntrustedGroup>> entrustedGroups, List<DeclaredResource> resources) {
        this.id = id;
        this.version = version;
        this.digest = digest;
        this.people = people;
        this.directories = Collections.unmodifiableSortedSet(new TreeSet<>(directories));
        this.clusters = Collections.unmodifiableSortedSet(new TreeSet<>(clusters));
        this.desiredClusters = Collections.unmodifiableSortedSet(new TreeSet<>(desiredClusters));
        this.databaseServers = Collections.unmodifiableSortedMap(new TreeMap<>(databaseServers));
        this.desiredDatabaseServers = desiredDatabaseServers.map(m -> Collections.unmodifiableSortedMap(new TreeMap<>(m)));
        this.owners = Map.copyOf(owners);
        this.bindings = Map.copyOf(bindings);
        this.privilegedGroups = Collections.unmodifiableMap(new java.util.LinkedHashMap<>(privilegedGroups));
        this.completeGroups = Set.copyOf(completeGroups);
        this.acceptances = Collections.unmodifiableSortedMap(new TreeMap<>(acceptances));
        this.rules = Map.copyOf(rules);
        this.credentialPolicy = Collections.unmodifiableSortedMap(new TreeMap<>(credentialPolicy));
        this.personParts = personParts;
        this.entrustedGroups = entrustedGroups.map(List::copyOf);
        this.resources = List.copyOf(resources);
    }

    /** What somebody decided about resources (FR-010), in the order of the document. No rule looks at it. */
    public List<DeclaredResource> resources() {
        return resources;
    }

    /**
     * Reads the generic tree of a document: maps with text keys, lists, texts, integers, booleans. The reader of the file must
     * refuse a repeated key, because a map can no longer show it.
     *
     * @throws InvalidDeclarationsException if anything is missing, unknown, malformed, repeated or outside the perimeter
     */
    public static Declarations decode(Object tree) {
        return new DeclarationDecoder().decode(tree);
    }

    public String id() {
        return id;
    }

    public int version() {
        return version;
    }

    /** SHA-256 of the whole document, independent of spacing and of the order of keys. */
    public String digest() {
        return digest;
    }

    /** The source of the HR records. */
    public String people() {
        return people;
    }

    public SortedSet<String> directories() {
        return directories;
    }

    public SortedSet<String> clusters() {
        return clusters;
    }

    /**
     * The clusters for which the document lists every binding there should be: their ClusterRoleBindings are judged too, and
     * an approved binding that is not there is a divergence. A document may name none.
     */
    public SortedSet<String> desiredClusters() {
        return desiredClusters;
    }

    /** The PostgreSQL sources whose login roles are judged. A document may name none: then no role is looked at. */
    public Set<String> databaseServers() {
        return databaseServers.keySet();
    }

    /**
     * The PostgreSQL sources for which the document lists every membership and privilege there should be: G08 judges them, and
     * an approved one that is not there is a divergence. All of them are among {@link #databaseServers}.
     */
    public Set<String> desiredDatabaseServers() {
        return desiredDatabaseServers.map(SortedMap::keySet).orElse(Collections.emptySortedSet());
    }

    /** What the document approves for a source of {@link #desiredDatabaseServers}. */
    ApprovedDatabase approvedDatabase(String source) {
        return desiredDatabaseServers.orElseThrow().get(source);
    }

    /** Whether this login role is declared to be a person's. */
    boolean personal(EntityRef role, String name) {
        return databaseServers.get(role.source()).containsKey(name);
    }

    /**
     * The person whose login role the document says this is; empty if it does not say so. It is a statement and nobody verified
     * it: it never becomes an association, and only G02 and the register of the owners use it.
     */
    Optional<EntityRef> personOf(EntityRef role, String name) {
        return databaseServers.get(role.source()).getOrDefault(name, Optional.empty());
    }

    /** The declared responsible person of a non-human identity, or null. */
    EntityRef owner(EntityRef object, String namespace, String name) {
        return owners.get(new Name(object.source(), object.type(), namespace, fold(object.source(), name)));
    }

    /** Every declared responsible person; directory names are in lower case. */
    Map<Name, EntityRef> owners() {
        return owners;
    }

    /** The roles of this PostgreSQL source that are declared to be a person's, and whose if the document says it. */
    Map<String, Optional<EntityRef>> personalRoles(String source) {
        return databaseServers.get(source);
    }

    ApprovedBinding approved(String source, String namespace, String name) {
        return bindings.get(new BindingName(source, namespace, name));
    }

    /** Every approved binding, of both kinds. */
    Map<BindingName, ApprovedBinding> approvals() {
        return bindings;
    }

    Map<GroupName, Set<Member>> privilegedGroups() {
        return privilegedGroups;
    }

    /** Whether an approved member that is not in the group is a divergence. Every member then has its identifier. */
    boolean complete(GroupName group) {
        return completeGroups.contains(group);
    }

    boolean admitted(GroupName group, EntityRef member, String name) {
        String folded = fold(member.source(), name);
        return privilegedGroups.get(group).stream().anyMatch(m -> m.is(member, folded));
    }

    /** The directories where G06 asks for the person of every account; none if the document does not list any. */
    Set<String> directoriesOfPeople() {
        return personParts.accountsWithoutPerson().map(SortedMap::keySet).orElse(Collections.emptySortedSet());
    }

    /** Whether this account is allowed to lead to no person; never, if the document does not list its directory. */
    boolean withoutPerson(EntityRef account, String name) {
        String folded = fold(account.source(), name);
        return personParts.accountsWithoutPerson().map(m -> m.get(account.source())).orElse(Set.of()).stream().anyMatch(m -> m.is(account, folded));
    }

    /** The pairs of groups that G07 looks at; none if the document does not list any. */
    List<IncompatibleGroups> incompatibleGroups() {
        return personParts.incompatibleGroups().orElse(List.of());
    }

    /**
     * Whether the pair of groups that this open finding of G07 is about is not among the declared ones. A document that does not
     * have the pairs, or that takes its people from another source, does not say so: the rule is then not switched on for it.
     */
    boolean pairWithdrawn(GovernanceRules.OpenFinding f) {
        return personParts.incompatibleGroups().isPresent() && f.object().source().equals(people)
                && incompatibleGroups().stream().noneMatch(p -> FindingKey.of(Rule.G07, f.object(), p.ref(people)).equals(f.key()));
    }

    /** The groups that G09 looks at; none if the document does not list any. */
    List<EntrustedGroup> entrustedGroups() {
        return entrustedGroups.orElse(List.of());
    }

    /** The midPoint sources that G09 compares the directories with. */
    public SortedSet<String> midpoints() {
        SortedSet<String> out = new TreeSet<>();
        entrustedGroups().forEach(e -> out.add(e.midpoint()));
        return out;
    }

    /**
     * Whether the group or the midPoint that this open finding of G09 is about is not among the declared ones. A document without
     * that part does not say so.
     */
    boolean entrustmentWithdrawn(GovernanceRules.OpenFinding f) {
        return entrustedGroups.isPresent() && EntrustedGroups.withdrawn(entrustedGroups(), f);
    }

    /** The acceptance that covers this finding in this condition at this time, or null. */
    public Acceptance acceptance(FindingKey key, String condition, Instant at) {
        Acceptance a = acceptances.get(key);
        return a != null && a.condition().equals(condition) && at.isBefore(a.expiresAt()) ? a : null;
    }

    /**
     * Whether the rule is evaluated. A rule that the document does not name is, except G10, which is off unless the
     * document carries a credential policy: so the findings and the digest of a document without one never change.
     */
    public boolean enabled(Rule rule) {
        RuleSetting setting = rules.get(rule);
        if (rule == Rule.G10) {
            return !credentialPolicy.isEmpty() && (setting == null || setting.enabled());
        }
        return setting == null || setting.enabled();
    }

    /** The credential policy declared for a source and account type (G10), or empty if none. */
    public Optional<CredentialPolicy> credentialPolicy(String source, String type) {
        return Optional.ofNullable(credentialPolicy.get(new CredentialPolicyKey(source, type)));
    }

    /** The source and type pairs that a credential policy names (G10): what G10 judges, and what G05 counts. */
    public SortedSet<CredentialPolicyKey> credentialPolicies() {
        return Collections.unmodifiableSortedSet(new TreeSet<>(credentialPolicy.keySet()));
    }

    /** The severity chosen for the findings of this rule, or {@code own} if none was. */
    Severity severity(Rule rule, Severity own) {
        RuleSetting setting = rules.get(rule);
        return setting == null ? own : setting.severity().orElse(own);
    }

    /** Directory account and group names are compared without case, as the directory does; Kubernetes and PostgreSQL names exactly. */
    String fold(String source, String name) {
        return directories.contains(source) ? name.toLowerCase(Locale.ROOT) : name;
    }
}
