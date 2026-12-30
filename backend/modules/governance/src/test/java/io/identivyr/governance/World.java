package io.identivyr.governance;

import io.identivyr.access.AccessQuery;
import io.identivyr.access.AccessResult;
import io.identivyr.access.DependencySet;
import io.identivyr.access.EntityRef;
import io.identivyr.access.EvaluationProvenance;
import io.identivyr.access.Reason;
import io.identivyr.access.Witness;
import io.identivyr.governance.CredentialFacts.Credential;
import io.identivyr.governance.Facts.Account;
import io.identivyr.governance.Facts.Association;
import io.identivyr.governance.Facts.Binding;
import io.identivyr.governance.Facts.Coverage;
import io.identivyr.governance.Facts.Employment;
import io.identivyr.governance.Facts.Group;
import io.identivyr.governance.Facts.Link;
import io.identivyr.governance.Facts.LoginRole;
import io.identivyr.governance.Facts.NonHuman;
import io.identivyr.governance.Facts.Person;
import io.identivyr.governance.Facts.RoleRef;
import io.identivyr.governance.Facts.Subject;
import io.identivyr.governance.Facts.SubjectLink;
import io.identivyr.governance.Observed.Age;
import io.identivyr.governance.Observed.Standing;
import io.identivyr.observation.projection.Projection.Applicability;
import io.identivyr.observation.projection.Projection.CoverageEntryState;
import io.identivyr.observation.projection.Projection.EntryResult;
import io.identivyr.observation.projection.Projection.EvidenceScope;
import io.identivyr.observation.projection.Projection.Freshness;
import io.identivyr.observation.projection.Projection.FreshnessState;
import io.identivyr.observation.projection.Projection.IdentityConfidence;
import io.identivyr.observation.projection.ProjectionEvidence.EntryKey;
import io.identivyr.observation.projection.ProjectionEvidence.Kind;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Random;
import java.util.Set;
import java.util.UUID;
import java.util.function.BiFunction;
import java.util.function.Function;

/**
 * A small enterprise for the tests: everything is observed, current and as declared until a test changes it.
 * {@code hr} has E1 active, E2 terminated and E3 on leave; {@code ad} and {@code k8s} start empty.
 */
class World {

    static final Instant NOW = Instant.parse("2026-12-23T12:00:00Z");
    static final UUID RUN = new UUID(0, 1);
    static final UUID OLD_RUN = new UUID(0, 2);
    static final RoleRef VIEW = new RoleRef("Role", "view");
    static final EntityRef E1 = employee("E1");
    static final EntityRef E2 = employee("E2");
    static final EntityRef E3 = employee("E3");

    final List<Person> people = new ArrayList<>();
    final List<Account> accounts = new ArrayList<>();
    final List<NonHuman> nonHumans = new ArrayList<>();
    final List<LoginRole> loginRoles = new ArrayList<>();
    final List<Binding> bindings = new ArrayList<>();
    final List<Group> groups = new ArrayList<>();
    final List<DatabaseFacts.NamedObject> databaseObjects = new ArrayList<>();
    final List<DatabaseFacts.RoleMembership> roleMemberships = new ArrayList<>();
    final List<DatabaseFacts.PrivilegeGrant> privilegeGrants = new ArrayList<>();
    final List<MidpointFacts.Person> midpointPeople = new ArrayList<>();
    final List<MidpointFacts.Role> midpointRoles = new ArrayList<>();
    final List<MidpointFacts.DirectoryObject> midpointAccounts = new ArrayList<>();
    final List<MidpointFacts.DirectoryObject> midpointGroups = new ArrayList<>();
    final List<Coverage> coverage = new ArrayList<>();
    final List<Credential> credentials = new ArrayList<>();
    final List<CredentialFacts.Unobserved> credentialGaps = new ArrayList<>();
    final Map<String, Object> declarations = new LinkedHashMap<>();
    final Set<List<EntityRef>> members = new HashSet<>();
    Memberships memberships = answering((p, g) -> membership(p, g, members.contains(List.of(p, g)) ? Applicability.CONTEMPORARY : null),
            g -> members.stream().filter(m -> m.get(1).equals(g)).map(List::getFirst).toList());

    World() {
        people.add(new Person(E1, Employment.ACTIVE, current("source")));
        people.add(new Person(E2, Employment.TERMINATED, current("source")));
        people.add(new Person(E3, Employment.LEAVE, current("source")));
        clean("hr", "source", "hr.employee");
        clean("ad", "subtree:ou=x", "ad.user", "ad.computer", "ad.group", "ad.member-of", "ad.primary-group");
        clean("k8s", "namespace:a", "k8s.service-account", "k8s.role-binding", "k8s.binding-subject", "k8s.has-subject");
        declarations.put("schema", Declarations.SCHEMA);
        declarations.put("id", "test");
        declarations.put("version", 1);
        declarations.put("people", "hr");
        declarations.put("directories", new ArrayList<>(List.of("ad")));
        declarations.put("clusters", new ArrayList<>(List.of("k8s")));
        for (String list : List.of("nonHumanOwners", "roleBindings", "privilegedGroups", "exceptions")) {
            declarations.put(list, new ArrayList<>());
        }
    }

    // --- Observations -----------------------------------------------------------------------------------

    static Observed current(String partition) {
        return observed(partition, Standing.CURRENT, Age.FRESH);
    }

    static Observed observed(String partition, Standing standing, Age age, String... reasons) {
        return new Observed(partition, standing, codes(reasons), RUN, new UUID(1, 1), NOW.minusSeconds(60), age);
    }

    static Set<Reason> codes(String... codes) {
        Set<Reason> out = new HashSet<>();
        for (String c : codes) {
            out.add(Reason.of(c));
        }
        return out;
    }

    /** The same observation, in another state of the evidence. */
    static Observed as(Observed o, Standing standing, String... reasons) {
        return new Observed(o.partition(), standing, codes(reasons), o.runId(), o.observationId(), o.since(),
                standing == Standing.CURRENT ? Age.FRESH : o.age());
    }

    void clean(String source, String partition, String... types) {
        for (String type : types) {
            coverage.add(new Coverage(source, partition, type, RUN, Set.of(), Set.of()));
        }
    }

    /** Spoils one coverage entry. */
    void spoil(String source, String type, boolean blocking, String reason) {
        coverage.replaceAll(c -> !c.source().equals(source) || !c.type().equals(type) ? c
                : new Coverage(source, c.partition(), type, c.runId(), blocking ? codes(reason) : Set.of(), blocking ? Set.of() : codes(reason)));
    }

    // --- Objects ------------------------------------------------------------------------------------------

    static EntityRef employee(String number) {
        return new EntityRef("hr", "hr.employee", number);
    }

    static EntityRef user(String id) {
        return new EntityRef("ad", "ad.user", id);
    }

    static EntityRef group(String id) {
        return new EntityRef("ad", "ad.group", id);
    }

    static EntityRef serviceAccount(String id) {
        return new EntityRef("k8s", "k8s.service-account", id);
    }

    static EntityRef binding(String id) {
        return new EntityRef("k8s", "k8s.role-binding", id);
    }

    static Association definitive(EntityRef person) {
        return new Association(Link.DEFINITIVE, Optional.of(person), codes("cross-source-evidence-not-simultaneous"));
    }

    static Association without(Link link, String... reasons) {
        return new Association(link, Optional.empty(), codes(reasons));
    }

    /** Not settled, and it leads to these persons. */
    static Association unsettled(boolean unknownNumber, EntityRef... persons) {
        return new Association(Link.UNSETTLED, Optional.empty(), codes("candidate-rule"), Facts.Lead.to(List.of(persons), unknownNumber));
    }

    static Account account(String id, boolean enabled, Association association) {
        return new Account(user(id), "Login-" + id, Optional.of(enabled), association, current("subtree:ou=x"));
    }

    static NonHuman robot(String id) {
        return new NonHuman(serviceAccount(id), "a", id, true, current("namespace:a"));
    }

    static EntityRef role(String oid) {
        return new EntityRef("pg", "pg.role", oid);
    }

    static LoginRole role(String oid, String name, boolean canLogin) {
        return new LoginRole(role(oid), name, canLogin, current("cluster"));
    }

    static Subject sa(String name) {
        return new Subject("ServiceAccount", "a", name);
    }

    /** As the projection gives it: the link of a subject is never better than a join of two readings. */
    static SubjectLink link(Subject subject) {
        return new SubjectLink(subject, 1, observed("namespace:a", Standing.QUALIFIED, Age.FRESH, "cross-consistency-scope"),
                current("namespace:a"));
    }

    static Binding binding(String id, RoleRef role, Subject... subjects) {
        List<SubjectLink> links = new ArrayList<>();
        for (Subject s : subjects) {
            links.add(link(s));
        }
        return new Binding(binding(id), "a", id, role, subjects.length, links, current("namespace:a"));
    }

    // --- Declarations -------------------------------------------------------------------------------------

    @SuppressWarnings("unchecked")
    List<Object> list(String key) {
        return (List<Object>) declarations.get(key);
    }

    static Map<String, Object> map(Object... pairs) {
        Map<String, Object> out = new LinkedHashMap<>();
        for (int i = 0; i < pairs.length; i += 2) {
            out.put((String) pairs[i], pairs[i + 1]);
        }
        return out;
    }

    void owner(EntityRef object, String namespace, String name, String owner) {
        list("nonHumanOwners").add(map("source", object.source(), "type", object.type(), "namespace", namespace, "name", name, "owner", owner));
    }

    /** Lists the PostgreSQL source {@code pg}, read completely, with the roles declared to be a person's. */
    void server(String... personalRoles) {
        clean("pg", "cluster", "pg.role");
        declarations.put("databaseServers", new ArrayList<>(List.of(map("source", "pg", "personalRoles", new ArrayList<>(List.of(personalRoles))))));
    }

    /** Declares that this login role of {@code pg}, which {@link #server} listed, is this person's. */
    @SuppressWarnings("unchecked")
    void personal(String role, String person) {
        ((List<Object>) ((Map<String, Object>) list("databaseServers").getFirst()).get("personalRoles")).add(map("name", role, "person", person));
    }

    void approve(String name, RoleRef role, Subject... subjects) {
        List<Object> s = new ArrayList<>();
        for (Subject x : subjects) {
            s.add(map("kind", x.kind(), "namespace", x.namespace(), "name", x.name()));
        }
        list("roleBindings").add(map("source", "k8s", "namespace", "a", "name", name,
                "roleRef", map("kind", role.kind(), "name", role.name()), "subjects", s));
    }

    void privileged(String group, String... admittedUsers) {
        List<Object> m = new ArrayList<>();
        for (String u : admittedUsers) {
            m.add(map("type", "ad.user", "name", u));
        }
        list("privilegedGroups").add(map("source", "ad", "name", group, "members", m));
    }

    /** Switches on G06 for these directories; nobody is allowed to lead to no person. */
    void peopleOf(String... directories) {
        List<Object> parts = new ArrayList<>();
        for (String d : directories) {
            parts.add(map("source", d, "allowed", new ArrayList<>()));
        }
        declarations.put("accountsWithoutPerson", parts);
    }

    @SuppressWarnings("unchecked")
    void allow(String name, String id) {
        Map<String, Object> entry = map("name", name, "reason", "test", "approvedBy", "owner");
        if (id != null) {
            entry.put("id", id);
        }
        ((List<Object>) ((Map<String, Object>) list("accountsWithoutPerson").getFirst()).get("allowed")).add(entry);
    }

    /** Switches on G07 for this pair of groups, each written as source and name. */
    void incompatible(String id, String source1, String name1, String source2, String name2) {
        declarations.putIfAbsent("incompatibleGroups", new ArrayList<>());
        list("incompatibleGroups").add(map("id", id, "groups", new ArrayList<>(List.of(map("source", source1, "name", name1),
                map("source", source2, "name", name2))), "reason", "test", "approvedBy", "owner"));
    }

    void accept(Finding f, String expiresAt) {
        list("exceptions").add(map("findingKey", f.key().value(), "condition", f.condition(), "reason", "test",
                "approvedBy", "owner", "expiresAt", expiresAt));
    }

    /** Configures one rule (FR-078); {@code severity} may be null. */
    void rule(Rule rule, boolean enabled, Severity severity) {
        declarations.putIfAbsent("rules", new ArrayList<>());
        Map<String, Object> entry = map("rule", rule.name(), "enabled", enabled, "reason", "test", "approvedBy", "owner");
        if (severity != null) {
            entry.put("severity", severity.name());
        }
        list("rules").add(entry);
    }

    // --- Evaluation ---------------------------------------------------------------------------------------

    Facts facts() {
        Map<String, String> epochs = new HashMap<>(Map.of("hr", "1", "ad", "1", "k8s", "1"));
        if (declarations.containsKey("databaseServers")) {
            epochs.put("pg", "1");
        }
        coverage.forEach(c -> epochs.putIfAbsent(c.source(), "1"));
        if (((List<?>) declarations.get("directories")).contains("ad2")) {
            epochs.put("ad2", "1");
        }
        return new Facts(NOW, "c0", epochs, people, accounts, nonHumans, loginRoles, bindings, groups,
                new DatabaseFacts(databaseObjects, roleMemberships, privilegeGrants),
                new MidpointFacts(midpointPeople, midpointRoles, midpointAccounts, midpointGroups),
                new CredentialFacts(credentials, credentialGaps), coverage);
    }

    /** A gap a reader reported for a source a policy names (G10): a whole source whose dates were not collected, etc. */
    void credentialSourceGap(String source, String reason) {
        credentialGaps.add(new CredentialFacts.Unobserved(new io.identivyr.access.EntityRef(source, "credential-coverage", source), reason));
    }

    /** Add a credential-policy entry (G10). Any of the three fields may be null to leave it out. */
    void credentialPolicy(String source, String type, Integer maxAgeDays, Boolean expiryRequired, Integer warnBeforeDays) {
        declarations.putIfAbsent("credentialPolicy", new ArrayList<>());
        Map<String, Object> entry = map("source", source, "type", type, "reason", "test", "approvedBy", "owner");
        if (maxAgeDays != null) {
            entry.put("maxAgeDays", maxAgeDays);
        }
        if (expiryRequired != null) {
            entry.put("expiryRequired", expiryRequired);
        }
        if (warnBeforeDays != null) {
            entry.put("warnBeforeDays", warnBeforeDays);
        }
        list("credentialPolicy").add(entry);
    }

    /** Declare a PostgreSQL server (so a pg.role policy's source is valid). */
    void databaseServer(String source) {
        declarations.putIfAbsent("databaseServers", new ArrayList<>());
        list("databaseServers").add(map("source", source, "personalRoles", new ArrayList<>()));
    }

    Evaluation evaluate() {
        return GovernanceRules.evaluate(Declarations.decode(declarations), facts(), Optional.ofNullable(memberships));
    }

    /** The same facts in another order. */
    World shuffled(long seed) {
        Random random = new Random(seed);
        for (List<?> l : List.of(people, accounts, nonHumans, loginRoles, bindings, groups, databaseObjects, roleMemberships, privilegeGrants, midpointPeople,
                midpointRoles, midpointAccounts, midpointGroups, coverage)) {
            Collections.shuffle(l, random);
        }
        return this;
    }

    static Map<FindingKey, Assessment> byKey(Evaluation e) {
        Map<FindingKey, Assessment> out = new HashMap<>();
        e.assessments().forEach(a -> out.put(a.key(), a));
        return out;
    }

    static Assessment assessment(Evaluation e, Rule rule, EntityRef object) {
        return e.assessments().stream().filter(a -> a.rule() == rule && a.object().equals(object)).findFirst().orElseThrow();
    }

    static List<Finding> findings(Evaluation e, Rule rule) {
        return e.findings().stream().filter(f -> f.rule() == rule).toList();
    }

    /** A directory evaluator that names no member. */
    static Memberships answering(BiFunction<EntityRef, EntityRef, AccessResult> answer) {
        return answering(answer, g -> List.of());
    }

    static Memberships answering(BiFunction<EntityRef, EntityRef, AccessResult> answer, Function<EntityRef, List<EntityRef>> members) {
        return new Memberships() {
            @Override
            public AccessResult membership(EntityRef principal, EntityRef group) {
                return answer.apply(principal, group);
            }

            @Override
            public List<EntityRef> members(EntityRef group) {
                return members.apply(group);
            }
        };
    }

    /** An answer of a directory evaluator: a member in the given state, not a member if null. */
    static AccessResult membership(EntityRef principal, EntityRef group, Applicability member) {
        AccessQuery q = new AccessQuery(new AccessQuery.Subject(principal), Memberships.MEMBER, new AccessQuery.Resource(group));
        EvaluationProvenance p = new EvaluationProvenance(NOW, "c0", Map.of(group.source(), "1"), "test", "1", Map.of(), Map.of());
        if (member == null) {
            return new AccessResult.Denied(q, AccessResult.Layer.L1, covered(group.source(), FreshnessState.FRESH), p);
        }
        return new AccessResult.Confirmed(q, AccessResult.Layer.L1, new Witness(q, List.of(new Witness.Step(Witness.StepKind.MEMBERSHIP,
                "ad.member-of", principal, group, member, member == Applicability.CONTEMPORARY ? Set.of() : Set.of("evidence-stale"),
                RUN, new UUID(1, 1)))), p);
    }

    static AccessResult unknownMembership(EntityRef principal, EntityRef group) {
        AccessResult r = membership(principal, group, Applicability.CONTEMPORARY);
        return new AccessResult.Unknown(r.query(), AccessResult.Layer.L1, codes("coverage-partial"), Set.of(), r.provenance());
    }

    static AccessResult staleDenial(EntityRef principal, EntityRef group) {
        AccessResult r = membership(principal, group, Applicability.CONTEMPORARY);
        return new AccessResult.Denied(r.query(), AccessResult.Layer.L1, covered(group.source(), FreshnessState.STALE), r.provenance());
    }

    private static DependencySet covered(String source, FreshnessState age) {
        return DependencySet.of(List.of(new DependencySet.Entry(source, new CoverageEntryState(
                new EntryKey("subtree:ou=x", Kind.RELATIONSHIP, "ad.member-of"), true, true, EntryResult.COMPLETE_ELIGIBLE, null, null,
                null, null, null, new Freshness(age, null, null, null, Duration.ofHours(1)), List.of(), new EvidenceScope(RUN, "run")),
                IdentityConfidence.CONFIRMED)));
    }
}
