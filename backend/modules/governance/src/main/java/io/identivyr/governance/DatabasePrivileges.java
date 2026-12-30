package io.identivyr.governance;

import io.identivyr.access.EntityRef;
import io.identivyr.access.Reason;
import io.identivyr.governance.DatabaseFacts.NamedObject;
import io.identivyr.governance.DatabaseFacts.ObjectKind;
import io.identivyr.governance.DatabaseFacts.ObjectName;
import io.identivyr.governance.DatabaseFacts.PrivilegeGrant;
import io.identivyr.governance.DatabaseFacts.Privileges;
import io.identivyr.governance.DatabaseFacts.Reference;
import io.identivyr.governance.DatabaseFacts.RoleMembership;
import io.identivyr.governance.DatabaseFacts.RoleOptions;
import io.identivyr.governance.Declarations.ApprovedDatabase;
import io.identivyr.governance.Declarations.GrantName;
import io.identivyr.governance.Declarations.MembershipName;
import io.identivyr.governance.Facts.Coverage;
import io.identivyr.governance.Facts.LoginRole;
import io.identivyr.governance.Finding.Evidence;
import io.identivyr.governance.Finding.GrantProblem;
import io.identivyr.governance.Finding.ShortfallProblem;
import io.identivyr.governance.GovernanceRules.Case;
import io.identivyr.governance.Observed.Standing;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.SortedSet;
import java.util.TreeSet;

/**
 * G08 (ADR-051 point 19): the role memberships and the privileges of the PostgreSQL servers that the declarations list in full.
 *
 * <p>A row of the server can only be too much, and an approval can only fall short; the two are separate questions, with
 * separate objects. Several rows may give the same pair something, each by another grantor: every one is judged alone, and an
 * approval is satisfied by all of them together.
 *
 * <p>What nobody granted is not judged as if somebody had: the privileges of an owner, and those that the server itself gives
 * everybody on a new database. What a superuser may do is in no row at all.
 */
final class DatabasePrivileges {

    static final String MEMBERSHIP = "pg.membership";
    static final String DATABASE = "pg.database";
    static final String SCHEMA = "pg.schema";
    static final String RELATION = "pg.relation";
    static final String ACL_ENTRY = "pg.acl-entry";
    private static final String GRANTED_ROLE = "pg.granted-role";
    private static final String MEMBER = "pg.member";
    private static final String OWNED_BY = "pg.owned-by";
    private static final String ACL_ON = "pg.acl-on";
    private static final String ACL_GRANTEE = "pg.acl-grantee";
    private static final String CLUSTER = "cluster";
    /** Where a row is whose partition was not recorded: it could be in any. */
    private static final String NOWHERE = "null";

    /**
     * Every privilege that an approval can name. For the connector a sequence is a relation too, hence USAGE. One that a later
     * server adds is not here: nobody could approve it, so it is not called too much but not evaluable.
     */
    static final Map<ObjectKind, Set<String>> KNOWN = Map.of(ObjectKind.DATABASE, Set.of("CONNECT", "CREATE", "TEMPORARY"),
            ObjectKind.SCHEMA, Set.of("CREATE", "USAGE"),
            ObjectKind.RELATION, Set.of("SELECT", "INSERT", "UPDATE", "DELETE", "TRUNCATE", "REFERENCES", "TRIGGER", "MAINTAIN", "USAGE"));

    /** What a server gives everybody on a database until somebody takes it away. On a schema or a relation it gives nothing. */
    private static final Privileges GIVEN_TO_EVERYBODY = Privileges.of(Set.of("CONNECT", "TEMPORARY"), Set.of());

    /** Of each kind of object the control looks at, its types: the first is that of the objects. */
    static final List<List<String>> READ = List.of(List.of(Declarations.DATABASE_ROLE), List.of(MEMBERSHIP, GRANTED_ROLE, MEMBER),
            privileged(DATABASE), privileged(SCHEMA), privileged(RELATION));

    private static List<String> privileged(String type) {
        return List.of(type, OWNED_BY, ACL_ENTRY, ACL_ON, ACL_GRANTEE);
    }

    private final GovernanceRules rules;
    private final Map<EntityRef, LoginRole> roles = new HashMap<>();
    private final Map<EntityRef, NamedObject> objects = new HashMap<>();
    private final Map<List<String>, Coverage> coverage = new HashMap<>();

    DatabasePrivileges(GovernanceRules rules) {
        this.rules = rules;
        rules.facts.loginRoles().forEach(r -> roles.put(r.ref(), r));
        rules.facts.databases().objects().forEach(o -> objects.put(o.ref(), o));
        rules.facts.coverage().forEach(c -> coverage.put(List.of(c.source(), c.partition(), c.type()), c));
    }

    void judge() {
        for (String source : rules.declared.desiredDatabaseServers()) {
            ApprovedDatabase approved = rules.declared.approvedDatabase(source);
            memberships(source, approved.memberships());
            grants(source, approved.grants());
        }
    }

    // --- Role memberships -------------------------------------------------------------------------------

    private void memberships(String source, Map<MembershipName, RoleOptions> approvals) {
        Map<MembershipName, List<RoleMembership>> settled = new HashMap<>();
        List<RoleMembership> doubtful = new ArrayList<>();
        for (RoleMembership m : rules.facts.databases().memberships()) {
            if (!m.ref().source().equals(source)) {
                continue;
            }
            Case s = rules.new Case(Rule.G08, m.ref(), null, new Needed(source).in(CLUSTER, MEMBERSHIP).reading());
            if (!rules.present(s, m.ref(), m.observed())) {
                if (m.observed().standing() != Standing.NOT_OBSERVED) {
                    doubtful.add(m);
                }
                continue;
            }
            Set<Reason> why = new TreeSet<>();
            String role = role(m.role(), m.observed(), "granted-role", why);
            String member = role(m.member(), m.observed(), "member", why);
            if (!why.isEmpty()) {
                doubtful.add(m);
                s.notEvaluable(why);
                continue;
            }
            MembershipName name = new MembershipName(role, member);
            settled.computeIfAbsent(name, k -> new ArrayList<>()).add(m);
            membership(s, m, name, approvals.get(name));
        }
        approvals.forEach((name, approved) -> approval(source, name, approved, settled.getOrDefault(name, List.of()), doubtful));
    }

    private void membership(Case s, RoleMembership m, MembershipName name, RoleOptions approved) {
        List<Evidence> evidence = List.of(evidence(m));
        if (approved != null && approved.covers(m.options())) {
            s.compliant("as-approved", evidence);
            return;
        }
        GrantProblem problem = approved == null ? GrantProblem.NOT_APPROVED : GrantProblem.MORE_THAN_APPROVED;
        RoleOptions o = m.options();
        s.violation(Severity.HIGH, new Finding.DatabaseMembershipDivergence(problem, m, name.role(), name.member(), Optional.ofNullable(approved)),
                List.of(problem, o.admin(), o.inherit(), o.set()), evidence, qualifications(m.role(), m.member()));
    }

    private void approval(String source, MembershipName name, RoleOptions approved, List<RoleMembership> rows, List<RoleMembership> doubtful) {
        Needed needed = new Needed(source).in(CLUSTER, MEMBERSHIP, GRANTED_ROLE, MEMBER, Declarations.DATABASE_ROLE);
        Case s = rules.new Case(Rule.G08, GovernanceRules.approvedMembership(source, name.role(), name.member()), null, needed.reading());
        RoleOptions there = rows.stream().map(RoleMembership::options).reduce(RoleOptions.NONE, RoleOptions::and);
        List<Evidence> evidence = rows.stream().map(DatabasePrivileges::evidence).toList();
        if (!rows.isEmpty() && there.covers(approved)) {
            s.compliant("as-approved", evidence);
            return;
        }
        if (doubtful.stream().anyMatch(m -> maybe(m.role(), name.role()) && maybe(m.member(), name.member()))) {
            s.notEvaluable("membership-not-resolved");
            return;
        }
        if (!needed.complete(s)) {
            return;
        }
        ShortfallProblem problem = rows.isEmpty() ? ShortfallProblem.MISSING : ShortfallProblem.PARTIAL;
        s.violation(Severity.LOW, new Finding.ApprovedDatabaseMembershipMissing(problem, name.role(), name.member(), approved, there),
                List.of(problem, approved.admin(), approved.inherit(), approved.set(), there.admin(), there.inherit(), there.set()), evidence, Set.of());
    }

    private static Evidence evidence(RoleMembership m) {
        Map<String, String> values = new HashMap<>(Map.of("admin", Boolean.toString(m.options().admin()),
                "inherit", Boolean.toString(m.options().inherit()), "set", Boolean.toString(m.options().set())));
        m.grantor().ifPresent(g -> values.put("grantor", g.to().nativeId()));
        return Evidence.of("membership", m.ref(), m.observed(), values);
    }

    // --- Privileges -------------------------------------------------------------------------------------

    private void grants(String source, Map<GrantName, Privileges> approvals) {
        Map<GrantName, List<PrivilegeGrant>> settled = new HashMap<>();
        Map<String, List<PrivilegeGrant>> doubtful = new HashMap<>();
        for (PrivilegeGrant g : rules.facts.databases().grants()) {
            if (!g.ref().source().equals(source)) {
                continue;
            }
            String partition = String.valueOf(g.observed().partition());
            Case s = rules.new Case(Rule.G08, g.ref(), null, new Needed(source).in(partition, ACL_ENTRY).reading());
            if (g.observed().standing() == Standing.NOT_OBSERVED && ownsItNow(s, g, approvals) || !rules.present(s, g.ref(), g.observed())) {
                if (g.observed().standing() != Standing.NOT_OBSERVED) {
                    doubtful.computeIfAbsent(partition, k -> new ArrayList<>()).add(g);
                }
                continue;
            }
            Set<Reason> why = new TreeSet<>();
            NamedObject on = object(g, why);
            String grantee = g.toPublic() ? "" : role(g.grantee(), g.observed(), "grantee", why);
            if (!why.isEmpty()) {
                doubtful.computeIfAbsent(partition, k -> new ArrayList<>()).add(g);
                s.notEvaluable(why);
                continue;
            }
            GrantName name = new GrantName(on.name().orElseThrow(), grantee);
            settled.computeIfAbsent(name, k -> new ArrayList<>()).add(g);
            grant(s, g, on, name, approvals.get(name));
        }
        Map<ObjectName, List<NamedObject>> named = new HashMap<>();
        Set<List<String>> unnamed = new HashSet<>();
        for (NamedObject o : rules.facts.databases().objects()) {
            if (o.ref().source().equals(source) && o.observed().standing() != Standing.NOT_OBSERVED) {
                o.name().ifPresentOrElse(n -> named.computeIfAbsent(n, k -> new ArrayList<>()).add(o),
                        () -> unnamed.add(List.of(String.valueOf(o.observed().partition()), o.ref().type())));
            }
        }
        List<PrivilegeGrant> anywhere = doubtful.getOrDefault(NOWHERE, List.of());
        approvals.forEach((name, approved) -> {
            String partition = name.on().partition();
            String type = type(name.on().kind());
            List<PrivilegeGrant> maybe = new ArrayList<>(doubtful.getOrDefault(partition, List.of()));
            maybe.addAll(anywhere);
            approval(source, name, approved, named.getOrDefault(name.on(), List.of()), settled.getOrDefault(name, List.of()), maybe,
                    unnamed.contains(List.of(partition, type)) || unnamed.contains(List.of(NOWHERE, type)));
        });
    }

    /**
     * Whether a row is gone because its grantee became the owner, or could be. A server that is told of another owner writes the
     * list again: what the new owner had been granted becomes its own privileges, in another row. That a row is not there any
     * more then does not show that the grantee lost anything, so it closes nothing.
     */
    private boolean ownsItNow(Case s, PrivilegeGrant g, Map<GrantName, Privileges> approvals) {
        if (g.toPublic()) {
            return false;
        }
        if (g.on().isEmpty() || g.grantee().isEmpty()) {
            s.notEvaluable("reference-not-current");
            return true;
        }
        NamedObject on = objects.get(g.on().get().to());
        if (on != null && on.observed().standing() == Standing.NOT_OBSERVED) {
            return false;
        }
        if (on == null || !on.observed().current() || on.name().isEmpty()) {
            s.notEvaluable("object-not-current");
            return true;
        }
        EntityRef grantee = g.grantee().get().to();
        LoginRole role = roles.get(grantee);
        Privileges approved = role == null || !role.observed().current() ? null : approvals.get(new GrantName(on.name().get(), role.name()));
        if (approved != null && approved.covers(g.privileges())) {
            return false;
        }
        Optional<EntityRef> owner = owner(on);
        if (owner.isEmpty()) {
            s.notEvaluable("owner-not-observed");
            return true;
        }
        if (owner.get().equals(grantee)) {
            s.notApplicable("owner-privilege");
            return true;
        }
        return false;
    }

    private static Optional<EntityRef> owner(NamedObject on) {
        return on.owner().filter(o -> sound(o, on.observed())).map(Reference::to);
    }

    private void grant(Case s, PrivilegeGrant g, NamedObject on, GrantName name, Privileges approved) {
        List<Evidence> evidence = List.of(evidence(g));
        Privileges has = g.privileges();
        if (approved != null && approved.covers(has)) {
            s.compliant("as-approved", evidence);
            return;
        }
        Optional<EntityRef> owner = owner(on);
        boolean everybody = g.toPublic() && name.on().kind() == ObjectKind.DATABASE;
        if (everybody && (approved == null ? GIVEN_TO_EVERYBODY : approved.and(GIVEN_TO_EVERYBODY)).covers(has)) {
            // The server writes these itself, as given by the owner, when somebody changes the list for the first time.
            Optional<EntityRef> grantor = g.grantor().filter(r -> sound(r, g.observed())).map(Reference::to);
            if (owner.isEmpty() || grantor.isEmpty()) {
                s.notEvaluable("grantor-or-owner-not-observed");
                return;
            }
            if (owner.equals(grantor)) {
                s.compliant("built-in-default", evidence);
                return;
            }
        }
        if (!g.toPublic()) {
            if (owner.isEmpty()) {
                s.notEvaluable("owner-not-observed");
                return;
            }
            if (owner.get().equals(g.grantee().orElseThrow().to())) {
                // Not a grant that somebody has to approve. It says nothing about who should own the object, so it closes
                // nothing: a grantee that nobody approved and that became the owner can do more than before, not less.
                s.notApplicable("owner-privilege");
                return;
            }
        }
        Set<String> known = KNOWN.get(name.on().kind());
        SortedSet<String> unknown = new TreeSet<>(has.granted());
        unknown.removeAll(known);
        if (!unknown.isEmpty() && (approved == null ? Privileges.NONE : approved).covers(only(has, known))) {
            s.notEvaluable(Set.of(new Reason("privilege-not-recognized", String.join(",", unknown))));
            return;
        }
        GrantProblem problem = approved == null ? GrantProblem.NOT_APPROVED : GrantProblem.MORE_THAN_APPROVED;
        List<Object> condition = new ArrayList<>(List.of(problem));
        condition.addAll(has.granted());
        condition.add("grantable");
        condition.addAll(has.grantable());
        s.violation(Severity.HIGH, new Finding.DatabaseGrantDivergence(problem, g, name.on(), name.grantee(), Optional.ofNullable(approved)),
                condition, evidence, qualifications(g.on(), g.grantee()));
    }

    private void approval(String source, GrantName name, Privileges approved, List<NamedObject> named, List<PrivilegeGrant> rows,
            List<PrivilegeGrant> doubtful, boolean unnamed) {
        Needed needed = new Needed(source).in(name.on().partition(), type(name.on().kind()), OWNED_BY, ACL_ENTRY, ACL_ON, ACL_GRANTEE);
        if (!name.toPublic()) {
            // A role whose name was not read could be the one that is looked for.
            needed.in(CLUSTER, Declarations.DATABASE_ROLE);
        }
        Case s = rules.new Case(Rule.G08, GovernanceRules.approvedGrant(source, name.on(), name.grantee()), null, needed.reading());
        if (named.stream().anyMatch(o -> !o.observed().current())) {
            s.notEvaluable("object-not-current");
            return;
        }
        Privileges there = rows.stream().map(PrivilegeGrant::privileges).reduce(Privileges.NONE, Privileges::and);
        List<Evidence> evidence = new ArrayList<>(rows.stream().map(DatabasePrivileges::evidence).toList());
        for (NamedObject o : named) {
            evidence.add(Evidence.of("object", o.ref(), o.observed(), Map.of("built-in-privileges", Boolean.toString(o.builtInPrivileges()))));
            if (!o.builtInPrivileges()) {
                continue;
            }
            // Nobody ever wrote a list for it, so nothing is in a row: what applies is what the server gives by itself.
            if (name.toPublic()) {
                there = name.on().kind() == ObjectKind.DATABASE ? there.and(GIVEN_TO_EVERYBODY) : there;
                continue;
            }
            Set<Reason> why = new TreeSet<>();
            String owner = role(o.owner(), o.observed(), "owner", why);
            if (owner == null) {
                s.notEvaluable(why);
                return;
            }
            if (owner.equals(name.grantee())) {
                s.compliant("owner-privilege", evidence);
                return;
            }
        }
        if (there.covers(approved)) {
            s.compliant("as-approved", evidence);
            return;
        }
        if (unnamed) {
            s.notEvaluable("object-name-not-observed");
            return;
        }
        if (doubtful.stream().anyMatch(g -> maybeOn(g, name.on()) && (name.toPublic() ? g.toPublic() || g.grantee().isEmpty()
                : !g.toPublic() && maybe(g.grantee(), name.grantee())))) {
            s.notEvaluable("grant-not-resolved");
            return;
        }
        if (!needed.complete(s)) {
            return;
        }
        ShortfallProblem problem = there.granted().isEmpty() ? ShortfallProblem.MISSING : ShortfallProblem.PARTIAL;
        List<Object> condition = new ArrayList<>(List.of(problem));
        for (Privileges p : List.of(approved, there)) {
            condition.add("granted");
            condition.addAll(p.granted());
            condition.add("grantable");
            condition.addAll(p.grantable());
        }
        s.violation(Severity.LOW, new Finding.ApprovedDatabaseGrantMissing(problem, name.on(), name.grantee(), approved, there), condition,
                evidence, Set.of());
    }

    private static Privileges only(Privileges p, Set<String> known) {
        return Privileges.of(p.granted().stream().filter(known::contains).toList(), p.grantable().stream().filter(known::contains).toList());
    }

    private static Evidence evidence(PrivilegeGrant g) {
        Map<String, String> values = new HashMap<>(Map.of("privileges", String.join(",", g.privileges().granted()),
                "grantable", String.join(",", g.privileges().grantable()), "public", Boolean.toString(g.toPublic())));
        g.grantor().ifPresent(r -> values.put("grantor", r.to().nativeId()));
        return Evidence.of("grant", g.ref(), g.observed(), values);
    }

    static String type(ObjectKind kind) {
        return switch (kind) {
            case DATABASE -> DATABASE;
            case SCHEMA -> SCHEMA;
            case RELATION -> RELATION;
        };
    }

    // --- What may be relied on --------------------------------------------------------------------------

    /** Whether the relationship was read together with its row, and nothing is doubtful in it but the join of two readings. */
    private static boolean sound(Reference r, Observed row) {
        return GovernanceRules.holds(r.link()) && r.link().runId().equals(row.runId());
    }

    /** The name of the role at the other end, or null with the reason. */
    private String role(Optional<Reference> r, Observed row, String what, Set<Reason> why) {
        if (r.isEmpty() || !sound(r.get(), row)) {
            why.add(new Reason("reference-not-current", what));
            return null;
        }
        LoginRole role = roles.get(r.get().to());
        if (role == null || !role.observed().current()) {
            why.add(new Reason("role-not-current", what));
            return null;
        }
        return role.name();
    }

    private NamedObject object(PrivilegeGrant g, Set<Reason> why) {
        if (g.on().isEmpty() || !sound(g.on().get(), g.observed())) {
            why.add(new Reason("reference-not-current", "object"));
            return null;
        }
        NamedObject o = objects.get(g.on().get().to());
        if (o == null || !o.observed().current() || o.name().isEmpty()) {
            why.add(Reason.of("object-not-current"));
            return null;
        }
        return o;
    }

    /** False only if the row names another role: which one it names never changes, whatever else is in doubt about it. */
    private boolean maybe(Optional<Reference> r, String name) {
        LoginRole role = r.map(x -> roles.get(x.to())).orElse(null);
        return role == null || !role.observed().current() || role.name().equals(name);
    }

    private boolean maybeOn(PrivilegeGrant g, ObjectName name) {
        NamedObject o = g.on().map(x -> objects.get(x.to())).orElse(null);
        return o == null || !o.observed().current() || o.name().isEmpty() || o.name().get().equals(name);
    }

    private static Set<Reason> qualifications(Optional<Reference> one, Optional<Reference> other) {
        Set<Reason> out = new TreeSet<>();
        one.ifPresent(r -> out.addAll(r.link().reasons()));
        other.ifPresent(r -> out.addAll(r.link().reasons()));
        return out;
    }

    /**
     * The readings that an answer rests on: the entries of one partition, and not of the source, because a server has thousands
     * of rows and each finding is stored with its own reading.
     */
    private final class Needed {

        private final String source;
        private final List<Coverage> reading = new ArrayList<>();
        private final Set<Reason> missing = new TreeSet<>();

        Needed(String source) {
            this.source = source;
        }

        Needed in(String partition, String... types) {
            for (String type : types) {
                Coverage c = coverage.get(List.of(source, partition, type));
                if (c != null) {
                    reading.add(c);
                } else {
                    missing.add(new Reason("coverage-not-reported", source + "/" + partition + "/" + type));
                }
            }
            return this;
        }

        List<Coverage> reading() {
            return reading;
        }

        /** Whether everything was read completely and just now. If not, the assessment says why. */
        boolean complete(Case s) {
            Set<Reason> why = new TreeSet<>(missing);
            reading.forEach(c -> {
                why.addAll(c.blocking());
                why.addAll(c.qualifying());
            });
            if (why.isEmpty()) {
                return true;
            }
            why.add(Reason.of("absence-not-established"));
            s.notEvaluable(why);
            return false;
        }
    }
}
