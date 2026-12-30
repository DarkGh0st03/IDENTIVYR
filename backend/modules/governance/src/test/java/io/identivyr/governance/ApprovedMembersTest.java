package io.identivyr.governance;

import static io.identivyr.governance.World.current;
import static io.identivyr.governance.World.findings;
import static io.identivyr.governance.World.group;
import static io.identivyr.governance.World.map;
import static io.identivyr.governance.World.observed;
import static io.identivyr.governance.World.user;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatExceptionOfType;

import io.identivyr.access.EntityRef;
import io.identivyr.access.Reason;
import io.identivyr.governance.Assessment.Outcome;
import io.identivyr.governance.Facts.Account;
import io.identivyr.governance.Facts.Group;
import io.identivyr.governance.Facts.Link;
import io.identivyr.governance.Finding.ApprovedMemberMissing;
import io.identivyr.governance.GovernanceRules.OpenFinding;
import io.identivyr.governance.Observed.Age;
import io.identivyr.governance.Observed.Standing;
import io.identivyr.observation.projection.Projection.Applicability;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.stream.Collectors;
import org.junit.jupiter.api.Test;

/** G04 for a group whose members are all listed: an approved member that is not one (ADR-051 point 20). */
class ApprovedMembersTest {

    private static final String ANNA = "11111111-1111-1111-1111-111111111111";
    private static final EntityRef ADMINS = group("g1");
    private static final EntityRef APPROVAL = new EntityRef("ad", "governance.approved-member", "admins/ad.user/" + ANNA);

    private static World world() {
        World w = new World();
        w.groups.add(new Group(ADMINS, "Admins", current("subtree:ou=x")));
        w.accounts.add(account(ANNA, "anna", current("subtree:ou=x")));
        w.list("privilegedGroups").add(map("source", "ad", "name", "admins", "complete", true, "members",
                new ArrayList<>(List.of(map("type", "ad.user", "name", "anna", "id", ANNA)))));
        return w;
    }

    private static Account account(String id, String name, Observed o) {
        return new Account(user(id), name, Optional.of(true), World.without(Link.NO_IDENTIFIER, "no-identifier"), o);
    }

    private static Assessment approval(World w) {
        return World.assessment(w.evaluate(), Rule.G04, APPROVAL);
    }

    private static Set<String> why(Assessment a) {
        return a.reasons().stream().map(Reason::code).collect(Collectors.toSet());
    }

    private static void undecided(World w, String code) {
        assertThat(approval(w).outcome()).isEqualTo(Outcome.NOT_EVALUABLE);
        assertThat(why(approval(w))).contains(code);
        assertThat(findings(w.evaluate(), Rule.G04)).isEmpty();
    }

    private static Finding only(World w) {
        List<Finding> all = findings(w.evaluate(), Rule.G04);
        assertThat(all).hasSize(1);
        return all.getFirst();
    }

    @Test
    void aMemberIsThere() {
        World w = world();
        w.members.add(List.of(user(ANNA), ADMINS));
        assertThat(findings(w.evaluate(), Rule.G04)).isEmpty();
        assertThat(approval(w).outcome()).isEqualTo(Outcome.COMPLIANT);
        assertThat(why(approval(w))).containsExactly("is-a-member");
        assertThat(approval(w).evidence()).hasSize(2);
    }

    @Test
    void aMemberIsNotThere() {
        World w = world();
        w.rule(Rule.G04, true, Severity.MEDIUM);
        Finding f = only(w);
        assertThat(f.object()).isEqualTo(APPROVAL);
        assertThat(f.severity()).isEqualTo(Severity.LOW);
        ApprovedMemberMissing d = (ApprovedMemberMissing) f.detail();
        assertThat(d.group()).isEqualTo(ADMINS);
        assertThat(d.member()).isEqualTo(user(ANNA));
        assertThat(d.answer().definitive()).isTrue();
        assertThat(f.coverage()).hasSize(5);
    }

    @Test
    void anAccountThatIsNotSeenIsNotMissingAndOneOfTheSameNameIsAnother() {
        World w = world();
        w.accounts.set(0, account(ANNA, "anna", observed("subtree:ou=x", Standing.NOT_OBSERVED, Age.STALE)));
        undecided(w, "member-not-observed");
        w.accounts.clear();
        undecided(w, "member-not-observed");
        EntityRef again = user("22222222-2222-2222-2222-222222222222");
        w.accounts.add(account(again.nativeId(), "anna", current("subtree:ou=x")));
        w.members.add(List.of(again, ADMINS));
        assertThat(only(w).object()).isEqualTo(again);
        assertThat(approval(w).outcome()).isEqualTo(Outcome.NOT_EVALUABLE);
    }

    @Test
    void whatWasNotReadDecidesNothing() {
        for (String type : List.of("ad.user", "ad.computer", "ad.group", "ad.member-of", "ad.primary-group")) {
            for (boolean blocking : new boolean[] {true, false}) {
                World w = world();
                w.spoil("ad", type, blocking, "coverage-partial");
                undecided(w, "absence-not-established");
            }
            World w = world();
            w.coverage.removeIf(c -> c.source().equals("ad") && c.type().equals(type));
            undecided(w, "coverage-not-reported");
        }
        World notCurrent = world();
        notCurrent.accounts.set(0, account(ANNA, "anna", observed("subtree:ou=x", Standing.UNKNOWN, Age.STALE)));
        undecided(notCurrent, "member-not-current");
        World outside = world();
        outside.accounts.clear();
        outside.members.add(List.of(user(ANNA), ADMINS));
        undecided(outside, "member-not-observed");
        World unknown = world();
        unknown.memberships = World.answering(World::unknownMembership);
        undecided(unknown, "membership-not-established");
        World stale = world();
        stale.memberships = World.answering(World::staleDenial);
        undecided(stale, "membership-not-established");
        World uncertain = world();
        uncertain.memberships = World.answering((p, g) -> World.membership(p, g, Applicability.UNCERTAIN));
        undecided(uncertain, "membership-not-established");
        World nobody = world();
        nobody.memberships = null;
        undecided(nobody, "no-membership-evaluator");
        World gone = world();
        gone.groups.set(0, new Group(ADMINS, "admins", observed("subtree:ou=x", Standing.UNKNOWN, Age.STALE)));
        undecided(gone, "privileged-group-not-current");
        World twice = world();
        twice.groups.add(new Group(group("g2"), "ADMINS", current("subtree:ou=x")));
        undecided(twice, "ambiguous-name");
    }

    @Test
    void withoutTheSwitchNothingIsMissing() {
        World w = world();
        String with = Declarations.decode(w.declarations).digest();
        entry(w).put("complete", false);
        assertThat(findings(w.evaluate(), Rule.G04)).isEmpty();
        assertThat(w.evaluate().assessments()).noneMatch(a -> a.object().type().equals("governance.approved-member"));
        entry(w).remove("complete");
        assertThat(findings(w.evaluate(), Rule.G04)).isEmpty();
        assertThat(w.evaluate().assessments()).noneMatch(a -> a.object().type().equals("governance.approved-member"));
        assertThat(Declarations.decode(w.declarations).digest()).isNotEqualTo(with);
    }

    @Test
    void aWithdrawnMemberClosesItsFinding() {
        World w = world();
        List<OpenFinding> open = List.of(new OpenFinding(only(w).key(), APPROVAL));
        assertThat(withdrawn(w, open)).isEmpty();
        Object members = entry(w).put("members", List.of());
        assertThat(withdrawn(w, open)).extracting(Assessment::object).containsExactly(APPROVAL);
        entry(w).put("complete", false);
        assertThat(withdrawn(w, open)).as("nobody asks any more whether everybody is there").isEmpty();
        entry(w).put("complete", true);
        w.rule(Rule.G04, false, null);
        assertThat(withdrawn(w, open)).isEmpty();
        assertThat(members).isNotNull();
    }

    private static List<Assessment> withdrawn(World w, List<OpenFinding> open) {
        return GovernanceRules.withWithdrawn(Declarations.decode(w.declarations), w.evaluate(), open).assessments().stream()
                .filter(a -> why(a).contains(GovernanceRules.WITHDRAWN)).toList();
    }

    @Test
    void theSwitchNeedsIdentifiersAndANameWithoutASlash() {
        World w = world();
        entry(w).put("members", List.of(map("type", "ad.user", "name", "anna")));
        refused(w, "missing-key", "$.privilegedGroups[0].members[0].id");
        entry(w).put("complete", false);
        Declarations.decode(w.declarations);
        World slash = world();
        entry(slash).put("name", "a/b");
        refused(slash, "invalid-name", "$.privilegedGroups[0].name");
        World text = world();
        entry(text).put("complete", "true");
        refused(text, "not-a-boolean", "$.privilegedGroups[0].complete");
    }

    private static void refused(World w, String code, String path) {
        assertThatExceptionOfType(InvalidDeclarationsException.class).isThrownBy(() -> Declarations.decode(w.declarations))
                .satisfies(e -> assertThat(List.of(e.code(), e.path())).containsExactly(code, path));
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> entry(World w) {
        return (Map<String, Object>) w.list("privilegedGroups").getFirst();
    }
}
