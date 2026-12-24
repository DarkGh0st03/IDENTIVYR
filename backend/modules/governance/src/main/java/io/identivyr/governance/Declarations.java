package io.identivyr.governance;

import io.identivyr.access.EntityRef;
import io.identivyr.governance.Facts.RoleRef;
import io.identivyr.governance.Facts.Subject;
import java.time.Instant;
import java.util.Collections;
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

    /** An object by the name its administrators use; {@code namespace} is empty outside Kubernetes. */
    record Name(String source, String type, String namespace, String name) {
    }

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

    /** What a RoleBinding is approved to be. */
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

    private final String id;
    private final int version;
    private final String digest;
    private final String people;
    private final SortedSet<String> directories;
    private final SortedSet<String> clusters;
    private final Map<Name, EntityRef> owners;
    private final Map<BindingName, ApprovedBinding> bindings;
    private final Map<GroupName, Set<Member>> privilegedGroups;
    private final SortedMap<FindingKey, Acceptance> acceptances;
    private final Map<Rule, RuleSetting> rules;

    Declarations(String id, int version, String digest, String people, SortedSet<String> directories,
            SortedSet<String> clusters, Map<Name, EntityRef> owners, Map<BindingName, ApprovedBinding> bindings,
            Map<GroupName, Set<Member>> privilegedGroups, SortedMap<FindingKey, Acceptance> acceptances,
            Map<Rule, RuleSetting> rules) {
        this.id = id;
        this.version = version;
        this.digest = digest;
        this.people = people;
        this.directories = Collections.unmodifiableSortedSet(new TreeSet<>(directories));
        this.clusters = Collections.unmodifiableSortedSet(new TreeSet<>(clusters));
        this.owners = Map.copyOf(owners);
        this.bindings = Map.copyOf(bindings);
        this.privilegedGroups = Collections.unmodifiableMap(new java.util.LinkedHashMap<>(privilegedGroups));
        this.acceptances = Collections.unmodifiableSortedMap(new TreeMap<>(acceptances));
        this.rules = Map.copyOf(rules);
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

    /** The declared responsible person of a non-human identity, or null. */
    EntityRef owner(EntityRef object, String namespace, String name) {
        return owners.get(new Name(object.source(), object.type(), namespace, fold(object.source(), name)));
    }

    ApprovedBinding approved(String source, String namespace, String name) {
        return bindings.get(new BindingName(source, namespace, name));
    }

    Map<GroupName, Set<Member>> privilegedGroups() {
        return privilegedGroups;
    }

    boolean admitted(GroupName group, EntityRef member, String name) {
        String folded = fold(member.source(), name);
        return privilegedGroups.get(group).stream().anyMatch(m -> m.is(member, folded));
    }

    /** The acceptance that covers this finding in this condition at this time, or null. */
    public Acceptance acceptance(FindingKey key, String condition, Instant at) {
        Acceptance a = acceptances.get(key);
        return a != null && a.condition().equals(condition) && at.isBefore(a.expiresAt()) ? a : null;
    }

    /** Whether the rule is evaluated. A rule that the document does not name is. */
    public boolean enabled(Rule rule) {
        RuleSetting setting = rules.get(rule);
        return setting == null || setting.enabled();
    }

    /** The severity chosen for the findings of this rule, or {@code own} if none was. */
    Severity severity(Rule rule, Severity own) {
        RuleSetting setting = rules.get(rule);
        return setting == null ? own : setting.severity().orElse(own);
    }

    /** Directory account and group names are compared without case, as the directory does; Kubernetes names exactly. */
    String fold(String source, String name) {
        return directories.contains(source) ? name.toLowerCase(Locale.ROOT) : name;
    }
}
