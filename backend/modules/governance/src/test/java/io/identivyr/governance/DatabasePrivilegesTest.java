package io.identivyr.governance;

import static io.identivyr.governance.DatabaseWorld.APP;
import static io.identivyr.governance.DatabaseWorld.BOSS;
import static io.identivyr.governance.DatabaseWorld.CRM;
import static io.identivyr.governance.DatabaseWorld.OPS;
import static io.identivyr.governance.DatabaseWorld.ORDERS;
import static io.identivyr.governance.DatabaseWorld.SALES;
import static io.identivyr.governance.DatabaseWorld.grant;
import static io.identivyr.governance.DatabaseWorld.membership;
import static io.identivyr.governance.DatabaseWorld.object;
import static io.identivyr.governance.DatabaseWorld.options;
import static io.identivyr.governance.DatabaseWorld.privileges;
import static io.identivyr.governance.DatabaseWorld.ref;
import static io.identivyr.governance.DatabaseWorld.seen;
import static io.identivyr.governance.DatabaseWorld.to;
import static io.identivyr.governance.World.codes;
import static io.identivyr.governance.World.current;
import static io.identivyr.governance.World.findings;
import static io.identivyr.governance.World.map;
import static io.identivyr.governance.World.observed;
import static io.identivyr.governance.World.role;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatExceptionOfType;
import static org.assertj.core.api.Assertions.assertThatIllegalArgumentException;

import io.identivyr.access.EntityRef;
import io.identivyr.access.Reason;
import io.identivyr.governance.Assessment.Outcome;
import io.identivyr.governance.Comparison.Change;
import io.identivyr.governance.Comparison.Open;
import io.identivyr.governance.DatabaseFacts.NamedObject;
import io.identivyr.governance.DatabaseFacts.ObjectKind;
import io.identivyr.governance.DatabaseFacts.ObjectName;
import io.identivyr.governance.DatabaseFacts.PrivilegeGrant;
import io.identivyr.governance.DatabaseFacts.Reference;
import io.identivyr.governance.DatabaseFacts.RoleMembership;
import io.identivyr.governance.Facts.Coverage;
import io.identivyr.governance.Finding.ApprovedDatabaseGrantMissing;
import io.identivyr.governance.Finding.ApprovedDatabaseMembershipMissing;
import io.identivyr.governance.Finding.ControlNotEvaluable;
import io.identivyr.governance.Finding.DatabaseGrantDivergence;
import io.identivyr.governance.Finding.DatabaseMembershipDivergence;
import io.identivyr.governance.Finding.GrantProblem;
import io.identivyr.governance.Finding.ShortfallProblem;
import io.identivyr.governance.GovernanceRules.OpenFinding;
import io.identivyr.governance.Observed.Age;
import io.identivyr.governance.Observed.Standing;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.function.Consumer;
import java.util.stream.Collectors;
import org.junit.jupiter.api.Test;

/** G08 (ADR-051 point 19): every membership and privilege of a PostgreSQL server that is listed in full. */
class DatabasePrivilegesTest {

    private static final EntityRef CONTROL = GovernanceRules.control(Rule.G08, "pg");

    private static Finding only(World w) {
        Evaluation e = w.evaluate();
        assertThat(e.findings()).hasSize(1);
        return e.findings().getFirst();
    }

    private static Set<String> why(Assessment a) {
        return a.reasons().stream().map(Reason::code).collect(Collectors.toSet());
    }

    private static void undecided(Assessment a, String... codes) {
        assertThat(a.outcome()).isEqualTo(Outcome.NOT_EVALUABLE);
        assertThat(why(a)).contains(codes);
    }

    private static void compliant(Assessment a, String code) {
        assertThat(a.outcome()).isEqualTo(Outcome.COMPLIANT);
        assertThat(why(a)).containsExactly(code);
    }

    // --- Memberships --------------------------------------------------------------------------------------

    @Test
    void aMembershipIsExactlyAsApproved() {
        DatabaseWorld w = new DatabaseWorld();
        w.approveMembership("app", "ops", "is");
        RoleMembership m = membership(APP, OPS, "is", BOSS);
        w.roleMemberships.add(m);
        assertThat(w.evaluate().findings()).isEmpty();
        compliant(w.of(m.ref()), "as-approved");
        compliant(w.ofMembership("app", "ops"), "as-approved");
        assertThat(World.assessment(w.evaluate(), Rule.G05, CONTROL).outcome()).isEqualTo(Outcome.COMPLIANT);
    }

    @Test
    void aMembershipNobodyApproved() {
        DatabaseWorld w = new DatabaseWorld();
        RoleMembership m = membership(APP, OPS, "", BOSS);
        w.roleMemberships.add(m);
        Finding f = only(w);
        assertThat(f.object()).isEqualTo(m.ref());
        assertThat(f.severity()).isEqualTo(Severity.HIGH);
        assertThat(f.detail()).isEqualTo(new DatabaseMembershipDivergence(GrantProblem.NOT_APPROVED, m, "app", "ops", Optional.empty()));
        assertThat(f.evidence()).extracting(Finding.Evidence::values).containsExactly(new java.util.TreeMap<>(
                Map.of("admin", "false", "inherit", "false", "set", "false", "grantor", BOSS)));
        assertThat(f.coverage()).extracting(Coverage::partition, Coverage::type).containsExactly(org.assertj.core.groups.Tuple.tuple("cluster", "pg.membership"));
        assertThat(f.qualifications()).isEqualTo(codes("cross-consistency-scope"));
        // The other direction is another membership.
        w.approveMembership("ops", "app", "ais");
        assertThat(findings(w.evaluate(), Rule.G08)).hasSize(2);
    }

    @Test
    void everyOptionThatWasNotApprovedIsTooMuchAndEveryOneThatIsNotThereIsMissing() {
        for (String has : List.of("", "a", "i", "s", "ai", "as", "is", "ais")) {
            for (String approved : List.of("", "a", "i", "s", "ai", "as", "is", "ais")) {
                DatabaseWorld w = new DatabaseWorld();
                w.approveMembership("app", "ops", approved);
                RoleMembership m = membership(APP, OPS, has, BOSS);
                w.roleMemberships.add(m);
                boolean more = has.chars().anyMatch(c -> approved.indexOf(c) < 0);
                boolean less = approved.chars().anyMatch(c -> has.indexOf(c) < 0);
                Evaluation e = w.evaluate();
                List<Object> expected = new ArrayList<>();
                if (more) {
                    expected.add(new DatabaseMembershipDivergence(GrantProblem.MORE_THAN_APPROVED, m, "app", "ops", Optional.of(options(approved))));
                }
                if (less) {
                    expected.add(new ApprovedDatabaseMembershipMissing(ShortfallProblem.PARTIAL, "app", "ops", options(approved), options(has)));
                }
                assertThat(e.findings()).as(has + " / " + approved).extracting(f -> (Object) f.detail()).containsExactlyInAnyOrderElementsOf(expected);
            }
        }
    }

    @Test
    void severalGrantorsSatisfyAnApprovalTogetherAndAreJudgedOneByOne() {
        DatabaseWorld w = new DatabaseWorld();
        w.approveMembership("app", "ops", "is");
        w.roleMemberships.add(membership(APP, OPS, "i", BOSS));
        assertThat(only(w).detail()).isInstanceOf(ApprovedDatabaseMembershipMissing.class);
        w.roleMemberships.add(membership(APP, OPS, "s", OPS));
        assertThat(w.evaluate().findings()).isEmpty();
        assertThat(w.ofMembership("app", "ops").evidence()).hasSize(2);
        RoleMembership more = membership(APP, OPS, "a", APP);
        w.roleMemberships.add(more);
        assertThat(only(w).object()).isEqualTo(more.ref());
    }

    @Test
    void anApprovedMembershipThatIsNotThere() {
        DatabaseWorld w = new DatabaseWorld();
        w.approveMembership("app", "ops", "");
        w.rule(Rule.G08, true, Severity.MEDIUM);
        Finding f = only(w);
        assertThat(f.object()).isEqualTo(ref("governance.approved-database-membership", "\"app\" to \"ops\""));
        assertThat(f.severity()).isEqualTo(Severity.LOW);
        assertThat(f.detail()).isEqualTo(new ApprovedDatabaseMembershipMissing(ShortfallProblem.MISSING, "app", "ops", options(""), options("")));
        assertThat(f.evidence()).isEmpty();
        assertThat(f.coverage()).extracting(Coverage::type).containsExactlyInAnyOrder("pg.membership", "pg.granted-role", "pg.member", "pg.role");
        // One that was revoked is not there either.
        w.roleMemberships.add(seen(membership(APP, OPS, "", BOSS), observed("cluster", Standing.NOT_OBSERVED, Age.STALE)));
        assertThat(only(w).object()).isEqualTo(f.object());
        assertThat(w.of(membership(APP, OPS, "", BOSS).ref()).outcome()).isEqualTo(Outcome.ABSENT);
        assertThat(only(w).condition()).isEqualTo(f.condition());
    }

    @Test
    void nothingIsMissingWithoutACompleteReading() {
        for (String type : List.of("pg.membership", "pg.granted-role", "pg.member", "pg.role")) {
            for (boolean blocking : new boolean[] {true, false}) {
                DatabaseWorld w = new DatabaseWorld();
                w.approveMembership("app", "ops", "i");
                w.spoil("pg", type, blocking, "coverage-partial");
                undecided(w.ofMembership("app", "ops"), "absence-not-established", "coverage-partial");
                assertThat(findings(w.evaluate(), Rule.G08)).isEmpty();
            }
            DatabaseWorld w = new DatabaseWorld();
            w.approveMembership("app", "ops", "i");
            w.coverage.removeIf(c -> c.type().equals(type));
            undecided(w.ofMembership("app", "ops"), "absence-not-established", "coverage-not-reported");
        }
    }

    @Test
    void aMembershipThatCannotBeResolvedIsNotJudgedAndHidesNoApproval() {
        RoleMembership m = membership(APP, OPS, "is", BOSS);
        Observed other = new Observed("cluster", Standing.QUALIFIED, codes("cross-consistency-scope"), World.OLD_RUN, new UUID(1, 1), World.NOW.minusSeconds(60), Age.FRESH);
        List<RoleMembership> doubts = List.of(
                new RoleMembership(m.ref(), Optional.empty(), m.member(), m.grantor(), m.options(), m.observed()),
                new RoleMembership(m.ref(), m.role(), Optional.empty(), m.grantor(), m.options(), m.observed()),
                new RoleMembership(m.ref(), Optional.of(new Reference(role(APP), other)), m.member(), m.grantor(), m.options(), m.observed()),
                new RoleMembership(m.ref(), m.role(), Optional.of(new Reference(role(OPS), observed("cluster", Standing.QUALIFIED, Age.FRESH,
                        "observation-unresolved-reference"))), m.grantor(), m.options(), m.observed()),
                new RoleMembership(m.ref(), m.role(), Optional.of(to(role("99"), "cluster")), m.grantor(), m.options(), m.observed()),
                seen(m, observed("cluster", Standing.QUALIFIED, Age.STALE, "evidence-not-fresh")),
                seen(m, observed("cluster", Standing.UNKNOWN, Age.STALE)));
        for (RoleMembership d : doubts) {
            DatabaseWorld w = new DatabaseWorld();
            w.approveMembership("app", "ops", "is");
            w.approveMembership("boss", "ops", "is");
            w.approveMembership("app", "boss", "is");
            w.roleMemberships.add(d);
            assertThat(w.of(m.ref()).outcome()).isEqualTo(Outcome.NOT_EVALUABLE);
            undecided(w.ofMembership("app", "ops"), "membership-not-resolved");
            // Which role a row names never changes: one that names two others hides nothing about this one.
            boolean known = d.role().isPresent() && d.member().map(x -> !x.to().nativeId().equals("99")).orElse(false);
            assertThat(w.ofMembership("boss", "ops").outcome()).isEqualTo(d.role().isPresent() ? Outcome.VIOLATION : Outcome.NOT_EVALUABLE);
            assertThat(w.ofMembership("app", "boss").outcome()).isEqualTo(known || d.role().isEmpty() && d.member().isPresent()
                    ? Outcome.VIOLATION : Outcome.NOT_EVALUABLE);
            assertThat(((ControlNotEvaluable) findings(w.evaluate(), Rule.G05).stream().filter(f -> f.object().equals(CONTROL)).findFirst()
                    .orElseThrow().detail()).objects()).isNotEmpty();
        }
    }

    @Test
    void aRoleThatIsNotCurrentHasNoName() {
        DatabaseWorld w = new DatabaseWorld();
        w.approveMembership("app", "ops", "is");
        RoleMembership m = membership(APP, OPS, "is", BOSS);
        w.roleMemberships.add(m);
        w.loginRoles.replaceAll(r -> r.name().equals("ops") ? new Facts.LoginRole(r.ref(), "ops", true, observed("cluster", Standing.UNKNOWN, Age.STALE)) : r);
        undecided(w.of(m.ref()), "role-not-current");
        undecided(w.ofMembership("app", "ops"), "membership-not-resolved");
    }

    // --- Privileges ---------------------------------------------------------------------------------------

    @Test
    void privilegesOnEveryKindOfObject() {
        Map<ObjectName, String[]> kinds = Map.of(CRM, new String[] {"CREATE", "CONNECT*"}, SALES, new String[] {"USAGE"}, ORDERS, new String[] {"SELECT", "UPDATE*"});
        kinds.forEach((on, p) -> {
            DatabaseWorld w = new DatabaseWorld();
            PrivilegeGrant g = grant(on, APP, BOSS, p);
            w.privilegeGrants.add(g);
            Finding f = only(w);
            assertThat(f.object()).isEqualTo(g.ref());
            assertThat(f.severity()).isEqualTo(Severity.HIGH);
            assertThat(f.detail()).isEqualTo(new DatabaseGrantDivergence(GrantProblem.NOT_APPROVED, g, on, "app", Optional.empty()));
            assertThat(f.coverage()).extracting(Coverage::partition, Coverage::type)
                    .containsExactly(org.assertj.core.groups.Tuple.tuple(on.partition(), "pg.acl-entry"));
            w.approveGrant(on, "app", p);
            assertThat(w.evaluate().findings()).isEmpty();
            compliant(w.of(g.ref()), "as-approved");
            compliant(w.ofGrant(on, "app"), "as-approved");
            w.privilegeGrants.clear();
            Finding missing = only(w);
            assertThat(missing.severity()).isEqualTo(Severity.LOW);
            assertThat(missing.detail()).isEqualTo(new ApprovedDatabaseGrantMissing(ShortfallProblem.MISSING, on, "app", privileges(p), privileges()));
            assertThat(missing.coverage()).extracting(Coverage::partition).contains(on.partition(), "cluster");
            assertThat(missing.coverage()).extracting(Coverage::type).contains("pg.role", "pg.acl-entry", "pg.owned-by", "pg.acl-on", "pg.acl-grantee");
        });
    }

    @Test
    void moreAndLessThanApprovedAreTwoFindings() {
        DatabaseWorld w = new DatabaseWorld();
        w.approveGrant(ORDERS, "app", "SELECT", "INSERT");
        PrivilegeGrant g = grant(ORDERS, APP, BOSS, "SELECT", "DELETE");
        w.privilegeGrants.add(g);
        assertThat(w.evaluate().findings()).extracting(f -> (Object) f.detail()).containsExactlyInAnyOrder(
                new DatabaseGrantDivergence(GrantProblem.MORE_THAN_APPROVED, g, ORDERS, "app", Optional.of(privileges("SELECT", "INSERT"))),
                new ApprovedDatabaseGrantMissing(ShortfallProblem.PARTIAL, ORDERS, "app", privileges("SELECT", "INSERT"), privileges("SELECT", "DELETE")));
    }

    @Test
    void theRightToGrantOnIsAPrivilegeOfItsOwn() {
        DatabaseWorld w = new DatabaseWorld();
        w.approveGrant(ORDERS, "app", "SELECT");
        w.privilegeGrants.add(grant(ORDERS, APP, BOSS, "SELECT*"));
        assertThat(only(w).detail()).isInstanceOf(DatabaseGrantDivergence.class);
        DatabaseWorld v = new DatabaseWorld();
        v.approveGrant(ORDERS, "app", "SELECT*");
        v.privilegeGrants.add(grant(ORDERS, APP, BOSS, "SELECT"));
        assertThat(((ApprovedDatabaseGrantMissing) only(v).detail()).problem()).isEqualTo(ShortfallProblem.PARTIAL);
        String partial = only(v).condition();
        v.privilegeGrants.clear();
        assertThat(only(v).condition()).as("an acceptance of a part does not cover the whole").isNotEqualTo(partial);
    }

    @Test
    void twoRowsOfOnePairSatisfyAnApprovalTogether() {
        DatabaseWorld w = new DatabaseWorld();
        w.approveGrant(ORDERS, "app", "SELECT", "INSERT*");
        w.privilegeGrants.add(grant(ORDERS, APP, BOSS, "SELECT"));
        w.privilegeGrants.add(grant(ORDERS, APP, OPS, "INSERT*"));
        assertThat(w.evaluate().findings()).isEmpty();
        assertThat(w.ofGrant(ORDERS, "app").evidence()).extracting(Finding.Evidence::role).containsExactly("grant", "grant", "object");
    }

    @Test
    void whatAnOwnerHasIsNotAGrantAndSaysNothingAboutTheOwner() {
        DatabaseWorld w = new DatabaseWorld();
        PrivilegeGrant own = grant(ORDERS, BOSS, BOSS, "SELECT", "INSERT");
        w.privilegeGrants.add(own);
        assertThat(w.evaluate().findings()).isEmpty();
        assertThat(w.of(own.ref()).outcome()).isEqualTo(Outcome.NOT_APPLICABLE);
        assertThat(why(w.of(own.ref()))).containsExactly("owner-privilege");
        assertThat(World.assessment(w.evaluate(), Rule.G05, CONTROL).outcome()).isEqualTo(Outcome.COMPLIANT);
        // An owner that cannot be told could be the grantee.
        NamedObject o = object(ORDERS, false, BOSS);
        w.replace(new NamedObject(o.ref(), o.name(), false, Optional.empty(), o.observed()));
        undecided(w.of(own.ref()), "owner-not-observed");
        w.replace(new NamedObject(o.ref(), o.name(), false, Optional.of(new Reference(role(BOSS), observed(ORDERS.partition(), Standing.UNKNOWN, Age.STALE))), o.observed()));
        undecided(w.of(own.ref()), "owner-not-observed");
    }

    @Test
    void becomingTheOwnerDoesNotCloseAFinding() {
        DatabaseWorld w = new DatabaseWorld();
        w.privilegeGrants.add(grant(ORDERS, APP, BOSS, "SELECT"));
        Finding before = only(w);
        w.replace(object(ORDERS, false, APP));
        assertThat(w.evaluate().findings()).isEmpty();
        assertThat(Comparison.compare(World.NOW, List.of(Open.of(before)), w.evaluate())).extracting(Comparison.Transition::change)
                .containsExactly(Change.NOT_VERIFIABLE);
        // Approved, it is as approved, whoever owns the object.
        w.approveGrant(ORDERS, "app", "SELECT");
        assertThat(Comparison.compare(World.NOW, List.of(Open.of(before)), w.evaluate())).extracting(Comparison.Transition::change)
                .containsExactly(Change.CLOSED_COMPLIANT);
    }

    @Test
    void theRowOfAGranteeThatBecameTheOwnerIsGoneAndClosesNothing() {
        DatabaseWorld w = new DatabaseWorld();
        PrivilegeGrant g = grant(ORDERS, APP, BOSS, "SELECT");
        w.privilegeGrants.add(g);
        List<Open> open = List.of(Open.of(only(w)));
        // As a server writes the list for the new owner: the old row is gone.
        w.privilegeGrants.set(0, seen(g, observed(ORDERS.partition(), Standing.NOT_OBSERVED, Age.STALE)));
        w.privilegeGrants.add(grant(ORDERS, APP, APP, "INSERT", "SELECT"));
        w.replace(object(ORDERS, false, APP));
        assertThat(w.evaluate().findings()).isEmpty();
        assertThat(w.of(g.ref()).outcome()).isEqualTo(Outcome.NOT_APPLICABLE);
        assertThat(changes(open, w)).containsExactly(Change.NOT_VERIFIABLE);
        // Nobody can tell who owns it, or whether it is there.
        NamedObject o = object(ORDERS, false, APP);
        w.replace(new NamedObject(o.ref(), o.name(), false, Optional.empty(), o.observed()));
        undecided(w.of(g.ref()), "owner-not-observed");
        w.replace(new NamedObject(o.ref(), o.name(), false, o.owner(), observed(ORDERS.partition(), Standing.UNKNOWN, Age.FRESH)));
        undecided(w.of(g.ref()), "object-not-current");
        assertThat(changes(open, w)).containsExactly(Change.NOT_VERIFIABLE);
        // What was too much is approved, belongs to somebody else, or is on an object that is gone.
        w.replace(o);
        w.approveGrant(ORDERS, "app", "SELECT");
        assertThat(changes(open, w)).containsExactly(Change.CLOSED_ABSENT);
        w.approvedGrants.clear();
        w.approveGrant(ORDERS, "app", "INSERT");
        assertThat(changes(open, w)).as("another privilege was approved").containsExactly(Change.NOT_VERIFIABLE);
        w.approvedGrants.clear();
        w.replace(object(ORDERS, false, OPS));
        assertThat(changes(open, w)).containsExactly(Change.CLOSED_ABSENT);
        w.replace(new NamedObject(o.ref(), o.name(), false, o.owner(), observed(ORDERS.partition(), Standing.NOT_OBSERVED, Age.STALE)));
        w.privilegeGrants.remove(1);
        assertThat(changes(open, w)).containsExactly(Change.CLOSED_ABSENT);
        // Which object or whom the row was about was never seen.
        w.replace(o);
        w.privilegeGrants.set(0, new PrivilegeGrant(g.ref(), g.on(), false, Optional.empty(), g.grantor(), g.privileges(), w.privilegeGrants.getFirst().observed()));
        undecided(w.of(g.ref()), "reference-not-current");
        // Of a row that may still be there it does not matter who owns the object.
        w.replace(object(ORDERS, false, APP));
        w.privilegeGrants.set(0, seen(g, observed(ORDERS.partition(), Standing.UNKNOWN, Age.FRESH)));
        undecided(w.of(g.ref()), "observation-not-current");
        // Everybody owns nothing.
        PrivilegeGrant everybody = grant(ORDERS, null, BOSS, "SELECT");
        w.privilegeGrants.set(0, everybody);
        open = List.of(Open.of(only(w)));
        w.privilegeGrants.set(0, seen(everybody, observed(ORDERS.partition(), Standing.NOT_OBSERVED, Age.STALE)));
        assertThat(changes(open, w)).containsExactly(Change.CLOSED_ABSENT);
    }

    private static List<Change> changes(List<Open> open, DatabaseWorld w) {
        return Comparison.compare(World.NOW, open, w.evaluate()).stream().filter(t -> t.key().equals(open.getFirst().key())).map(Comparison.Transition::change).toList();
    }

    @Test
    void anApprovalForTheOwnerHoldsByItselfOnlyWhereNobodyWroteAList() {
        DatabaseWorld w = new DatabaseWorld();
        w.approveGrant(ORDERS, "boss", "SELECT", "INSERT*");
        w.replace(object(ORDERS, true, BOSS));
        compliant(w.ofGrant(ORDERS, "boss"), "owner-privilege");
        w.replace(object(ORDERS, true, OPS));
        assertThat(((ApprovedDatabaseGrantMissing) only(w).detail()).problem()).isEqualTo(ShortfallProblem.MISSING);
        NamedObject o = object(ORDERS, true, BOSS);
        w.replace(new NamedObject(o.ref(), o.name(), true, Optional.empty(), o.observed()));
        undecided(w.ofGrant(ORDERS, "boss"), "reference-not-current");
        // The owner took a privilege away from itself.
        w.replace(object(ORDERS, false, BOSS));
        w.privilegeGrants.add(grant(ORDERS, BOSS, BOSS, "SELECT"));
        assertThat(((ApprovedDatabaseGrantMissing) only(w).detail()).problem()).isEqualTo(ShortfallProblem.PARTIAL);
    }

    @Test
    void whatTheServerGivesEverybodyOnADatabase() {
        DatabaseWorld w = new DatabaseWorld();
        PrivilegeGrant own = grant(CRM, null, BOSS, "CONNECT", "TEMPORARY");
        w.privilegeGrants.add(own);
        assertThat(w.evaluate().findings()).isEmpty();
        compliant(w.of(own.ref()), "built-in-default");
        // Given by somebody else, it is a grant like any other.
        PrivilegeGrant others = grant(CRM, null, APP, "CONNECT");
        w.privilegeGrants.add(others);
        assertThat(only(w).object()).isEqualTo(others.ref());
        assertThat(((DatabaseGrantDivergence) only(w).detail()).grantee()).isEmpty();
        w.privilegeGrants.remove(others);
        NamedObject o = object(CRM, false, BOSS);
        w.replace(new NamedObject(o.ref(), o.name(), false, Optional.empty(), o.observed()));
        undecided(w.of(own.ref()), "grantor-or-owner-not-observed");
        w.replace(o);
        w.privilegeGrants.clear();
        w.privilegeGrants.add(new PrivilegeGrant(own.ref(), own.on(), true, Optional.empty(), Optional.empty(), own.privileges(), own.observed()));
        undecided(w.of(own.ref()), "grantor-or-owner-not-observed");
        // Anything more is not the server's.
        w.privilegeGrants.clear();
        w.privilegeGrants.add(grant(CRM, null, BOSS, "CONNECT", "CREATE"));
        assertThat(((DatabaseGrantDivergence) only(w).detail()).problem()).isEqualTo(GrantProblem.NOT_APPROVED);
        // Approved for a part: the rest is still the server's own.
        w.approveGrant(CRM, null, "CREATE");
        assertThat(w.evaluate().findings()).isEmpty();
    }

    @Test
    void everybodyIsGivenNothingByItselfOnASchemaOrARelation() {
        for (ObjectName on : List.of(SALES, ORDERS)) {
            DatabaseWorld w = new DatabaseWorld();
            w.privilegeGrants.add(grant(on, null, BOSS, "USAGE"));
            assertThat(((DatabaseGrantDivergence) only(w).detail()).grantee()).isEmpty();
            w.approveGrant(on, null, "USAGE");
            assertThat(w.evaluate().findings()).isEmpty();
            w.privilegeGrants.clear();
            w.replace(object(on, true, BOSS));
            assertThat(((ApprovedDatabaseGrantMissing) only(w).detail()).problem()).isEqualTo(ShortfallProblem.MISSING);
        }
    }

    @Test
    void approvedForEverybodyOnADatabase() {
        DatabaseWorld w = new DatabaseWorld();
        w.approveGrant(CRM, null, "CONNECT");
        w.replace(object(CRM, true, BOSS));
        compliant(w.ofGrant(CRM, null), "as-approved");
        // Taken away: a list was written, and it is not in it.
        w.replace(object(CRM, false, BOSS));
        Finding f = only(w);
        assertThat(f.object().nativeId()).isEqualTo("database \"crm\" to public");
        assertThat(f.coverage()).extracting(Coverage::type).doesNotContain("pg.role");
        w.approvedGrants.clear();
        assertThat(w.evaluate().findings()).as("nobody said that it should be there").isEmpty();
        w.approveGrant(CRM, null, "CONNECT", "CREATE");
        w.replace(object(CRM, true, BOSS));
        assertThat(((ApprovedDatabaseGrantMissing) only(w).detail()).problem()).isEqualTo(ShortfallProblem.PARTIAL);
    }

    @Test
    void aSequenceIsARelationThatCanBeUsed() {
        DatabaseWorld w = new DatabaseWorld();
        w.approveGrant(ORDERS, "app", "USAGE", "SELECT", "UPDATE");
        w.privilegeGrants.add(grant(ORDERS, APP, BOSS, "USAGE", "SELECT", "UPDATE"));
        assertThat(w.evaluate().findings()).isEmpty();
    }

    @Test
    void aPrivilegeThatNobodyCanApproveIsNotTooMuch() {
        DatabaseWorld w = new DatabaseWorld();
        PrivilegeGrant g = grant(ORDERS, APP, BOSS, "SELECT", "LEVITATE");
        w.privilegeGrants.add(g);
        assertThat(only(w).object()).as("the part that is known was not approved").isEqualTo(g.ref());
        w.approveGrant(ORDERS, "app", "SELECT");
        undecided(w.of(g.ref()), "privilege-not-recognized");
        assertThat(findings(w.evaluate(), Rule.G08)).isEmpty();
        DatabaseWorld v = new DatabaseWorld();
        PrivilegeGrant h = grant(ORDERS, APP, BOSS, "LEVITATE");
        v.privilegeGrants.add(h);
        undecided(v.of(h.ref()), "privilege-not-recognized");
    }

    @Test
    void aGrantThatCannotBeResolvedHidesOnlyWhatItCouldBe() {
        PrivilegeGrant g = grant(ORDERS, APP, BOSS, "SELECT");
        Observed old = observed(ORDERS.partition(), Standing.UNKNOWN, Age.STALE);
        Map<PrivilegeGrant, Set<String>> hidden = Map.of(
                new PrivilegeGrant(g.ref(), Optional.empty(), false, g.grantee(), g.grantor(), g.privileges(), g.observed()), Set.of("app", "other table"),
                new PrivilegeGrant(g.ref(), g.on(), false, Optional.empty(), g.grantor(), g.privileges(), g.observed()), Set.of("app", "ops", "public"),
                seen(g, old), Set.of("app"),
                seen(grant(ORDERS, null, BOSS, "SELECT"), old), Set.of("public"),
                seen(new PrivilegeGrant(g.ref(), Optional.empty(), false, Optional.empty(), g.grantor(), g.privileges(), g.observed()),
                        observed(null, Standing.UNKNOWN, Age.STALE)), Set.of("app", "ops", "public", "other table", "schema"));
        ObjectName other = new ObjectName(ObjectKind.RELATION, "crm", "sales", "other");
        hidden.forEach((row, expected) -> {
            DatabaseWorld w = new DatabaseWorld();
            w.databaseObjects.add(object(other, false, BOSS));
            w.approveGrant(ORDERS, "app", "SELECT");
            w.approveGrant(ORDERS, "ops", "SELECT");
            w.approveGrant(ORDERS, null, "SELECT");
            w.approveGrant(other, "app", "SELECT");
            w.approveGrant(SALES, "app", "USAGE");
            w.privilegeGrants.add(row);
            assertThat(w.of(row.ref()).outcome()).isEqualTo(Outcome.NOT_EVALUABLE);
            Map<String, Assessment> all = Map.of("app", w.ofGrant(ORDERS, "app"), "ops", w.ofGrant(ORDERS, "ops"), "public", w.ofGrant(ORDERS, null),
                    "other table", w.ofGrant(other, "app"), "schema", w.ofGrant(SALES, "app"));
            all.forEach((name, a) -> assertThat(a.outcome()).as(row + " " + name).isEqualTo(expected.contains(name) ? Outcome.NOT_EVALUABLE : Outcome.VIOLATION));
        });
    }

    @Test
    void anObjectThatIsNotCurrentOrHasNoName() {
        DatabaseWorld w = new DatabaseWorld();
        w.approveGrant(ORDERS, "app", "SELECT");
        PrivilegeGrant g = grant(ORDERS, APP, BOSS, "SELECT");
        NamedObject o = object(ORDERS, false, BOSS);
        w.replace(new NamedObject(o.ref(), o.name(), false, o.owner(), observed(ORDERS.partition(), Standing.UNKNOWN, Age.STALE)));
        undecided(w.ofGrant(ORDERS, "app"), "object-not-current");
        w.privilegeGrants.add(g);
        undecided(w.of(g.ref()), "object-not-current");
        w.privilegeGrants.clear();
        w.replace(new NamedObject(o.ref(), Optional.empty(), false, o.owner(), observed(ORDERS.partition(), Standing.QUALIFIED, Age.FRESH, "fact-not-observed")));
        undecided(w.ofGrant(ORDERS, "app"), "object-name-not-observed");
        // One that was dropped is not in the way, and one of another kind or place neither.
        w.replace(new NamedObject(o.ref(), Optional.empty(), false, o.owner(), observed(ORDERS.partition(), Standing.NOT_OBSERVED, Age.STALE)));
        assertThat(only(w).detail()).isInstanceOf(ApprovedDatabaseGrantMissing.class);
        w.databaseObjects.add(new NamedObject(ref("pg.schema", "x"), Optional.empty(), false, Optional.empty(), observed("database:crm", Standing.UNKNOWN, Age.STALE)));
        assertThat(findings(w.evaluate(), Rule.G08)).hasSize(1);
        w.databaseObjects.add(new NamedObject(ref("pg.relation", "y"), Optional.empty(), false, Optional.empty(), observed(null, Standing.UNKNOWN, Age.STALE)));
        undecided(w.ofGrant(ORDERS, "app"), "object-name-not-observed");
    }

    @Test
    void aPrivilegeIsMissingOnlyIfEverythingWasRead() {
        for (String type : List.of("pg.relation", "pg.owned-by", "pg.acl-entry", "pg.acl-on", "pg.acl-grantee", "pg.role")) {
            DatabaseWorld w = new DatabaseWorld();
            w.approveGrant(ORDERS, "app", "SELECT");
            w.spoil("pg", type, false, "evidence-stale");
            undecided(w.ofGrant(ORDERS, "app"), "absence-not-established", "evidence-stale");
            w.coverage.removeIf(c -> c.type().equals(type));
            undecided(w.ofGrant(ORDERS, "app"), "absence-not-established", "coverage-not-reported");
        }
        DatabaseWorld w = new DatabaseWorld();
        w.approveGrant(new ObjectName(ObjectKind.RELATION, "crm", "hidden", "t"), "app", "SELECT");
        w.approveGrant(new ObjectName(ObjectKind.SCHEMA, "gone", "", "s"), null, "USAGE");
        assertThat(findings(w.evaluate(), Rule.G08)).isEmpty();
        assertThat(w.evaluate().assessments()).filteredOn(a -> a.object().type().equals("governance.approved-database-grant"))
                .extracting(Assessment::outcome).containsExactly(Outcome.NOT_EVALUABLE, Outcome.NOT_EVALUABLE);
    }

    @Test
    void aRevokedPrivilegeClosesItsFindingAndALostReadingDoesNot() {
        DatabaseWorld w = new DatabaseWorld();
        PrivilegeGrant g = grant(ORDERS, APP, BOSS, "SELECT");
        w.privilegeGrants.add(g);
        Open open = Open.of(only(w));
        w.privilegeGrants.set(0, seen(g, observed(ORDERS.partition(), Standing.NOT_OBSERVED, Age.STALE)));
        assertThat(Comparison.compare(World.NOW, List.of(open), w.evaluate())).extracting(Comparison.Transition::change).containsExactly(Change.CLOSED_ABSENT);
        w.spoil("pg", "pg.acl-entry", true, "coverage-failed");
        assertThat(Comparison.compare(World.NOW, List.of(open), w.evaluate())).filteredOn(t -> t.key().equals(open.key()))
                .extracting(Comparison.Transition::change).containsExactly(Change.NOT_VERIFIABLE);
        w.privilegeGrants.set(0, grant(ORDERS, APP, BOSS, "SELECT", "INSERT"));
        assertThat(Comparison.compare(World.NOW, List.of(open), w.evaluate())).filteredOn(t -> t.key().equals(open.key()))
                .extracting(Comparison.Transition::change).containsExactly(Change.CHANGED);
    }

    // --- The document -------------------------------------------------------------------------------------

    @Test
    void theControlNeedsEverythingItReads() {
        for (List<String> types : DatabasePrivileges.READ) {
            for (String type : types) {
                DatabaseWorld w = new DatabaseWorld();
                w.spoil("pg", type, true, "coverage-failed");
                assertThat(World.assessment(w.evaluate(), Rule.G05, CONTROL).outcome()).as(type).isEqualTo(Outcome.VIOLATION);
                w.coverage.removeIf(c -> c.type().equals(type));
                assertThat(World.assessment(w.evaluate(), Rule.G05, CONTROL).outcome()).as(type).isEqualTo(Outcome.VIOLATION);
            }
        }
    }

    @Test
    void withoutThePartNothingIsJudged() {
        DatabaseWorld w = new DatabaseWorld();
        String with = Declarations.decode(w.declarations).digest();
        w.databaseObjects.clear();
        w.declarations.put("desiredDatabaseServers", List.of());
        assertThat(w.evaluate().assessments()).noneMatch(a -> a.rule() == Rule.G08 || a.object().equals(CONTROL));
        String empty = Declarations.decode(w.declarations).digest();
        w.declarations.remove("desiredDatabaseServers");
        assertThat(w.evaluate().assessments()).noneMatch(a -> a.rule() == Rule.G08 || a.object().equals(CONTROL));
        assertThat(Declarations.decode(w.declarations).desiredDatabaseServers()).isEmpty();
        assertThat(Set.of(with, empty, Declarations.decode(w.declarations).digest())).hasSize(3);
        w.privilegeGrants.add(grant(ORDERS, APP, BOSS, "SELECT"));
        assertThatIllegalArgumentException().isThrownBy(w::evaluate).withMessageContaining("perimeter");
    }

    @Test
    void theRuleCanBeDisabledAndItsSeverityChosen() {
        DatabaseWorld w = new DatabaseWorld();
        w.privilegeGrants.add(grant(ORDERS, APP, BOSS, "SELECT"));
        w.rule(Rule.G08, true, Severity.MEDIUM);
        assertThat(only(w).severity()).isEqualTo(Severity.MEDIUM);
        w.list("rules").clear();
        w.rule(Rule.G08, false, null);
        assertThat(w.evaluate().findings()).isEmpty();
        assertThat(World.assessment(w.evaluate(), Rule.G05, CONTROL).outcome()).isEqualTo(Outcome.NOT_APPLICABLE);
        World without = new World();
        without.rule(Rule.G08, true, Severity.LOW);
        refused(without, "rule-not-switched-on", "$.rules[0]");
        World accepted = new World();
        accepted.list("exceptions").add(map("findingKey", "G08:" + "0".repeat(64), "condition", "0".repeat(64), "reason", "x", "approvedBy", "y",
                "expiresAt", "2027-01-01T00:00:00Z"));
        refused(accepted, "rule-not-switched-on", "$.exceptions[0]");
    }

    @Test
    void anAcceptedFinding() {
        DatabaseWorld w = new DatabaseWorld();
        w.privilegeGrants.add(grant(ORDERS, APP, BOSS, "SELECT"));
        w.accept(only(w), "2027-01-01T00:00:00Z");
        assertThat(only(w).acceptance()).isPresent();
        w.privilegeGrants.set(0, grant(ORDERS, APP, BOSS, "SELECT*"));
        assertThat(only(w).acceptance()).isEmpty();
        DatabaseWorld m = new DatabaseWorld();
        m.roleMemberships.add(membership(APP, OPS, "i", BOSS));
        m.accept(only(m), "2027-01-01T00:00:00Z");
        assertThat(only(m).acceptance()).isPresent();
        m.roleMemberships.set(0, membership(APP, OPS, "ai", BOSS));
        assertThat(only(m).acceptance()).as("it gives more than what was accepted").isEmpty();
    }

    @Test
    void whatTheServerGivesEverybodyIsNotGivenToOneRoleNorOnASchema() {
        DatabaseWorld w = new DatabaseWorld();
        w.privilegeGrants.add(grant(CRM, APP, BOSS, "CONNECT"));
        assertThat(only(w).detail()).isInstanceOf(DatabaseGrantDivergence.class);
        w.privilegeGrants.set(0, grant(SALES, null, BOSS, "CONNECT"));
        undecided(w.of(w.privilegeGrants.getFirst().ref()), "privilege-not-recognized");
    }

    @Test
    void aFindingOfAnAbsenceNeedsACleanReading() {
        DatabaseWorld w = new DatabaseWorld();
        w.approveMembership("app", "ops", "i");
        w.approveGrant(ORDERS, "app", "SELECT");
        for (Finding f : w.evaluate().findings()) {
            assertThatIllegalArgumentException().isThrownBy(() -> new Finding(f.key(), f.rule(), f.severity(), f.object(), f.detail(), f.condition(),
                    f.evidence(), List.of(), f.qualifications(), f.acceptance()));
        }
    }

    @Test
    void aWithdrawnApprovalClosesItsFinding() {
        DatabaseWorld w = new DatabaseWorld();
        w.approveMembership("app", "ops", "i");
        w.approveGrant(ORDERS, "app", "SELECT");
        w.privilegeGrants.add(grant(SALES, APP, BOSS, "USAGE"));
        List<OpenFinding> open = w.evaluate().findings().stream().map(f -> new OpenFinding(f.key(), f.object())).toList();
        assertThat(open).hasSize(3);
        assertThat(withdrawn(w, open)).as("still approved").isEmpty();
        w.approvedMemberships.clear();
        w.approvedGrants.clear();
        w.privilegeGrants.clear();
        assertThat(withdrawn(w, open)).as("the row that is no longer there was no approval").extracting(Assessment::object).extracting(EntityRef::type)
                .containsExactlyInAnyOrder("governance.approved-database-membership", "governance.approved-database-grant");
        w.rule(Rule.G08, false, null);
        assertThat(withdrawn(w, open)).isEmpty();
        w.list("rules").clear();
        w.declarations.put("desiredDatabaseServers", List.of());
        w.databaseObjects.clear();
        assertThat(withdrawn(w, open)).isEmpty();
    }

    private static List<Assessment> withdrawn(World w, List<OpenFinding> open) {
        return GovernanceRules.withWithdrawn(Declarations.decode(w.declarations), w.evaluate(), open).assessments().stream()
                .filter(a -> why(a).contains(GovernanceRules.WITHDRAWN)).toList();
    }

    @Test
    void twoNamesNeverGiveOneIdentifier() {
        ObjectName a = new ObjectName(ObjectKind.RELATION, "d", "s", "t\" to \"x");
        ObjectName b = new ObjectName(ObjectKind.RELATION, "d", "s", "t");
        assertThat(GovernanceRules.approvedGrant("pg", a, "y").nativeId()).isEqualTo("relation \"d\".\"s\".\"t\"\" to \"\"x\" to \"y\"");
        assertThat(GovernanceRules.approvedGrant("pg", b, "x\" to \"y")).isNotEqualTo(GovernanceRules.approvedGrant("pg", a, "y"));
        assertThat(GovernanceRules.approvedGrant("pg", b, "public")).isNotEqualTo(GovernanceRules.approvedGrant("pg", b, ""));
        assertThat(GovernanceRules.approvedMembership("pg", "a\" to \"b", "c")).isNotEqualTo(GovernanceRules.approvedMembership("pg", "a", "b\" to \"c"));
    }

    @Test
    void theDocumentIsReadStrictly() {
        refused("unknown-key", "$.desiredDatabaseServers[0]", w -> server(w).put("x", 1));
        refused("missing-key", "$.desiredDatabaseServers[0].grants", w -> server(w).remove("grants"));
        refused("outside-perimeter", "$.desiredDatabaseServers[0]", w -> server(w).put("source", "k8s"));
        refused("outside-perimeter", "$.desiredDatabaseServers[0]", w -> w.declarations.remove("databaseServers"));
        refused("duplicate", "$.desiredDatabaseServers[1]", w -> w.list("desiredDatabaseServers").add(map("source", "pg", "memberships", List.of(), "grants", List.of())));
        refused("duplicate", "$.desiredDatabaseServers[0].memberships[1]", w -> {
            w.approveMembership("app", "ops", "i");
            w.approveMembership("app", "ops", "s");
        });
        refused("not-a-boolean", "$.desiredDatabaseServers[0].memberships[0].set", w -> {
            w.approveMembership("app", "ops", "i");
            entry(w.approvedMemberships).put("set", "true");
        });
        refused("invalid-name", "$.desiredDatabaseServers[0].memberships[0].role", w -> w.approveMembership("é".repeat(32), "ops", "i"));
        refused("duplicate", "$.desiredDatabaseServers[0].grants[1]", w -> {
            w.approveGrant(ORDERS, "app", "SELECT");
            w.approveGrant(ORDERS, "app", "INSERT");
        });
        refused("no-privilege", "$.desiredDatabaseServers[0].grants[0].privileges", w -> w.approveGrant(ORDERS, "app"));
        refused("unknown-value", "$.desiredDatabaseServers[0].grants[0].privileges[0]", w -> w.approveGrant(ORDERS, "app", "CONNECT"));
        refused("unknown-value", "$.desiredDatabaseServers[0].grants[0].privileges[0]", w -> w.approveGrant(SALES, "app", "SELECT"));
        refused("unknown-value", "$.desiredDatabaseServers[0].grants[0].privileges[0]", w -> w.approveGrant(CRM, "app", "TEMP"));
        refused("duplicate", "$.desiredDatabaseServers[0].grants[0].privileges[1]", w -> changed(w, "privileges", List.of("SELECT", "SELECT")));
        refused("unknown-value", "$.desiredDatabaseServers[0].grants[0].grantable[0]", w -> changed(w, "grantable", List.of("INSERT")));
        refused("grantable-by-everybody", "$.desiredDatabaseServers[0].grants[0].grantable", w -> w.approveGrant(ORDERS, null, "SELECT*"));
        refused("unknown-value", "$.desiredDatabaseServers[0].grants[0].grantee.public", w -> changed(w, "grantee", map("public", false)));
        refused("unknown-key", "$.desiredDatabaseServers[0].grants[0].grantee", w -> changed(w, "grantee", map("public", true, "role", "app")));
        refused("missing-key", "$.desiredDatabaseServers[0].grants[0].grantee.role", w -> changed(w, "grantee", map()));
        refused("unknown-value", "$.desiredDatabaseServers[0].grants[0].on.kind", w -> changed(w, "on", map("kind", "function", "name", "f")));
        refused("unknown-key", "$.desiredDatabaseServers[0].grants[0].on", w -> changed(w, "on", map("kind", "database", "name", "f", "schema", "x")));
        refused("missing-key", "$.desiredDatabaseServers[0].grants[0].on.schema", w -> changed(w, "on", map("kind", "relation", "database", "d", "name", "f")));
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> entry(List<Object> list) {
        return (Map<String, Object>) list.getFirst();
    }

    private static Map<String, Object> server(DatabaseWorld w) {
        return entry(w.list("desiredDatabaseServers"));
    }

    private static void changed(DatabaseWorld w, String key, Object value) {
        w.approveGrant(ORDERS, "app", "SELECT");
        entry(w.approvedGrants).put(key, value);
    }

    private static void refused(String code, String path, Consumer<DatabaseWorld> change) {
        DatabaseWorld w = new DatabaseWorld();
        change.accept(w);
        refused(w, code, path);
    }

    private static void refused(World w, String code, String path) {
        assertThatExceptionOfType(InvalidDeclarationsException.class).isThrownBy(() -> Declarations.decode(w.declarations))
                .satisfies(e -> assertThat(List.of(e.code(), e.path())).containsExactly(code, path));
    }

    @Test
    void contradictoryFactsAreRefused() {
        PrivilegeGrant g = grant(ORDERS, APP, BOSS, "SELECT");
        assertThatIllegalArgumentException().isThrownBy(() -> new DatabaseFacts(List.of(), List.of(), List.of(g, g)));
        assertThatIllegalArgumentException().isThrownBy(() -> new PrivilegeGrant(g.ref(), g.on(), true, g.grantee(), g.grantor(), g.privileges(), current("cluster")));
        assertThatIllegalArgumentException().isThrownBy(() -> DatabaseFacts.Privileges.of(List.of("SELECT"), List.of("INSERT")));
        assertThatIllegalArgumentException().isThrownBy(() -> new ObjectName(ObjectKind.DATABASE, "crm", "", "crm"));
        assertThatIllegalArgumentException().isThrownBy(() -> new ObjectName(ObjectKind.SCHEMA, "crm", "s", "s"));
        assertThatIllegalArgumentException().isThrownBy(() -> new ObjectName(ObjectKind.RELATION, "crm", "", "t"));
    }
}
