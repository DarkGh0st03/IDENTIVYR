package io.identivyr.governance;

import static io.identivyr.governance.World.NOW;
import static io.identivyr.governance.World.RUN;
import static io.identivyr.governance.World.group;
import static io.identivyr.governance.World.map;
import static io.identivyr.governance.World.user;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatIllegalArgumentException;
import static org.assertj.core.api.Assertions.catchThrowableOfType;

import io.identivyr.access.EntityRef;
import io.identivyr.access.Reason;
import io.identivyr.governance.Assessment.Outcome;
import io.identivyr.governance.DatabaseFacts.Reference;
import io.identivyr.governance.Facts.Group;
import io.identivyr.governance.Finding.EntrustedAccount;
import io.identivyr.governance.Finding.EntrustedMembership;
import io.identivyr.governance.Finding.EntrustedProblem;
import io.identivyr.governance.MidpointFacts.DirectoryObject;
import io.identivyr.governance.MidpointFacts.Given;
import io.identivyr.governance.MidpointFacts.Origin;
import io.identivyr.governance.MidpointFacts.Person;
import io.identivyr.governance.MidpointFacts.Role;
import io.identivyr.governance.Observed.Age;
import io.identivyr.governance.Observed.Standing;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.function.Consumer;
import java.util.stream.Collectors;
import java.util.stream.Stream;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.EnumSource;
import org.junit.jupiter.params.provider.MethodSource;

/** G09: the members of the group Sales, and the state of their accounts, as the midPoint {@code mp} decided or not. */
class EntrustedGroupsTest {

    private static final String SALES = "b0000000-0000-0000-0000-000000000001";
    private static final String OTHER = "b0000000-0000-0000-0000-000000000002";
    private static final EntityRef SALES_ROLE = mp("role", SALES);
    /** The directory was read a minute ago, midPoint half a minute ago, and nothing in it changed for a day. */
    private static final Instant READ_AT = NOW.minusSeconds(30);
    private static final Instant DIRECTORY_AT = NOW.minusSeconds(60);
    private static final Instant CHANGED = NOW.minusSeconds(86_400);

    private static EntityRef mp(String type, String id) {
        return new EntityRef("mp", "midpoint." + type, id);
    }

    private static Observed seen() {
        return seen(Standing.CURRENT, READ_AT);
    }

    private static Observed seen(Standing standing, Instant since, String... reasons) {
        return new Observed("source", standing, World.codes(reasons), RUN, new UUID(2, 2), since, Age.FRESH);
    }

    private static Reference to(EntityRef ref) {
        return new Reference(ref, seen());
    }

    /** Ada has the role and is a member; Bob has neither, with an account of midPoint's; Carl's account is not midPoint's. */
    private static final class Company {

        final World w = new World();

        Company() {
            w.groups.add(new Group(group("g1"), "Sales", World.current("subtree:ou=x")));
            w.clean("mp", "source", EntrustedGroups.READ.toArray(String[]::new));
            w.declarations.put("midpointGroups", new ArrayList<>(List.of(entry("Sales", "mp", SALES))));
            w.midpointGroups.add(new DirectoryObject(mp("directory-group", "mg1"), Optional.of("g1"), true, Optional.empty(), seen()));
            w.midpointRoles.add(new Role(SALES_ROLE, Optional.of(CHANGED), List.of(to(mp("directory-group", "mg1"))), seen()));
            w.midpointRoles.add(new Role(mp("role", OTHER), Optional.of(CHANGED), List.of(), seen()));
            person("ada", true, SALES);
            give("ada", SALES, Origin.GIVEN);
            w.members.add(List.of(user("ada"), group("g1")));
            person("bob", true);
            w.accounts.add(World.account("carl", true, World.without(Facts.Link.NO_IDENTIFIER)));
        }

        static Map<String, Object> entry(String group, String midpoint, String role) {
            return map("group", map("source", "ad", "name", group), "midpoint", midpoint, "role", role, "reason", "r", "approvedBy", "a");
        }

        /** Somebody in midPoint, with an account that both sides know. */
        void person(String name, boolean enabled, String... roles) {
            w.accounts.add(World.account(name, enabled, World.without(Facts.Link.NO_IDENTIFIER)));
            w.midpointAccounts.add(new DirectoryObject(mp("account", "a-" + name), Optional.of(name), true, Optional.of(enabled), seen()));
            w.midpointPeople.add(new Person(mp("person", name), Optional.of(enabled), Optional.of(CHANGED), List.of(to(mp("account", "a-" + name))),
                    Stream.of(roles).map(r -> to(mp("role", r))).toList(), List.of(), seen()));
        }

        void give(String person, String role, Origin... origins) {
            List<Given> given = new ArrayList<>();
            for (int i = 0; i < origins.length; i++) {
                given.add(new Given(mp("assignment", person + "/" + role + i), mp("role", role), origins[i], seen(), seen()));
            }
            change(person, p -> new Person(p.ref(), p.enabled(), p.changedAt(), p.accounts(), p.roles(), given, p.observed()));
        }

        void change(String person, java.util.function.UnaryOperator<Person> change) {
            w.midpointPeople.replaceAll(p -> p.ref().nativeId().equals(person) ? change.apply(p) : p);
        }

        void changedAt(String person, Instant at) {
            change(person, p -> new Person(p.ref(), p.enabled(), Optional.ofNullable(at), p.accounts(), p.roles(), p.given(), p.observed()));
        }

        void observed(String person, Observed o) {
            change(person, p -> new Person(p.ref(), p.enabled(), p.changedAt(), p.accounts(), p.roles(), p.given(), o));
        }

        void links(String person, List<Reference> accounts) {
            change(person, p -> new Person(p.ref(), p.enabled(), p.changedAt(), accounts, p.roles(), p.given(), p.observed()));
        }

        void roles(String person, Reference... roles) {
            change(person, p -> new Person(p.ref(), p.enabled(), p.changedAt(), p.accounts(), List.of(roles), p.given(), p.observed()));
        }

        void account(String name, java.util.function.UnaryOperator<DirectoryObject> change) {
            w.midpointAccounts.replaceAll(a -> a.ref().nativeId().equals("a-" + name) ? change.apply(a) : a);
        }

        void role(java.util.function.UnaryOperator<Role> change) {
            w.midpointRoles.replaceAll(r -> r.ref().equals(SALES_ROLE) ? change.apply(r) : r);
        }

        void inDirectory(String name, Optional<Boolean> enabled, Observed observed) {
            w.accounts.replaceAll(a -> a.ref().equals(user(name)) ? new Facts.Account(a.ref(), a.name(), enabled, a.association(), observed) : a);
        }

        void enabledInDirectory(String name, boolean enabled) {
            inDirectory(name, Optional.of(enabled), World.current("subtree:ou=x"));
        }

        void member(String name) {
            w.members.add(List.of(user(name), group("g1")));
        }

        void noMember(String name) {
            w.members.remove(List.of(user(name), group("g1")));
        }

        /** What is said about somebody and the group, or about the state of an account if {@code group} is false. */
        Assessment said(EntityRef object, boolean group) {
            Evaluation e = w.evaluate();
            EntityRef about = group ? new EntityRef("ad", EntrustedGroups.GROUP, "sales") : new EntityRef("mp", EntrustedGroups.STATE, "mp");
            return e.assessments().stream().filter(a -> a.rule() == Rule.G09 && a.object().equals(object) && a.related().equals(Optional.of(about)))
                    .findFirst().orElseThrow();
        }

        void says(EntityRef object, boolean group, Outcome outcome, String... reasons) {
            Assessment a = said(object, group);
            assertThat(a.outcome()).as(a.toString()).isEqualTo(outcome);
            assertThat(a.reasons().stream().map(Reason::code).toList()).as(a.toString()).containsAll(List.of(reasons));
        }

        void member(String name, Outcome outcome, String... reasons) {
            says(user(name), true, outcome, reasons);
        }

        void state(String name, Outcome outcome, String... reasons) {
            says(user(name), false, outcome, reasons);
        }

        /** The problems found, each with the object that it is about. */
        Set<String> found() {
            return World.findings(w.evaluate(), Rule.G09).stream().map(f -> f.object().nativeId() + " " + switch (f.detail()) {
                case EntrustedMembership d -> d.problem();
                case EntrustedAccount d -> d.problem();
                default -> throw new AssertionError(f);
            }).collect(Collectors.toSet());
        }

        Finding only() {
            List<Finding> all = World.findings(w.evaluate(), Rule.G09);
            assertThat(all).hasSize(1);
            return all.getFirst();
        }
    }

    private final Company c = new Company();

    // --- Members --------------------------------------------------------------------------------

    @Test
    @DisplayName("Everything as decided: nothing found, everybody looked at, and the control can see")
    void agreement() {
        assertThat(c.found()).isEmpty();
        c.member("ada", Outcome.COMPLIANT, "given-by-midpoint");
        c.member("bob", Outcome.COMPLIANT, "neither-given-nor-member");
        c.member("carl", Outcome.COMPLIANT, "neither-given-nor-member");
        c.says(mp("person", "ada"), true, Outcome.COMPLIANT, "judged-by-account");
        c.state("ada", Outcome.COMPLIANT, "state-as-in-midpoint");
        c.state("bob", Outcome.COMPLIANT, "no-entrusted-group");
        c.state("carl", Outcome.COMPLIANT, "not-an-account-of-midpoint");
        Evaluation e = c.w.evaluate();
        assertThat(e.assessments().stream().filter(a -> a.rule() == Rule.G05 && a.object().nativeId().equals("G09"))
                .map(a -> a.object().source() + " " + a.outcome())).containsExactlyInAnyOrder("ad COMPLIANT", "mp COMPLIANT");
    }

    @ParameterizedTest
    @EnumSource(Origin.class)
    @DisplayName("Where the assignment comes from decides whether a member is as decided")
    void origin(Origin origin) {
        c.give("ada", SALES, origin);
        switch (origin) {
            case GIVEN, BY_RULE -> c.member("ada", Outcome.COMPLIANT, "given-by-midpoint");
            case FROM_DIRECTORY -> assertThat(c.found()).containsExactly("ada COPIED_FROM_DIRECTORY");
            case UNKNOWN -> c.member("ada", Outcome.NOT_EVALUABLE, "midpoint-origin-not-known");
        }
    }

    @Test
    void originsTogether() {
        c.give("ada", SALES, Origin.FROM_DIRECTORY, Origin.GIVEN);
        c.member("ada", Outcome.COMPLIANT, "given-by-midpoint");
        c.give("ada", SALES, Origin.FROM_DIRECTORY, Origin.UNKNOWN);
        c.member("ada", Outcome.NOT_EVALUABLE, "midpoint-origin-not-known");
        c.give("ada", OTHER, Origin.GIVEN);
        c.member("ada", Outcome.NOT_EVALUABLE, "midpoint-origin-not-known");
        c.change("ada", p -> new Person(p.ref(), p.enabled(), p.changedAt(), p.accounts(), p.roles(), List.of(
                new Given(mp("assignment", "x"), SALES_ROLE, Origin.FROM_DIRECTORY, seen(), seen()),
                new Given(mp("assignment", "y"), SALES_ROLE, Origin.GIVEN, seen(Standing.NOT_OBSERVED, READ_AT), seen())), p.observed()));
        assertThat(c.found()).as("an assignment that is no longer there gives nothing").containsExactly("ada COPIED_FROM_DIRECTORY");
        c.change("ada", p -> new Person(p.ref(), p.enabled(), p.changedAt(), p.accounts(), p.roles(), List.of(
                new Given(mp("assignment", "x"), SALES_ROLE, Origin.GIVEN, seen(), seen(Standing.QUALIFIED, READ_AT, "x"))), p.observed()));
        c.member("ada", Outcome.NOT_EVALUABLE, "midpoint-origin-not-known");
    }

    @Test
    @DisplayName("A member whom midPoint does not know, and one whom it knows without the role")
    void notGiven() {
        c.member("carl");
        c.member("bob");
        assertThat(c.found()).containsExactlyInAnyOrder("carl NOT_GIVEN_BY_MIDPOINT", "bob NOT_GIVEN_BY_MIDPOINT");
        Map<String, Finding> by = World.findings(c.w.evaluate(), Rule.G09).stream().collect(Collectors.toMap(f -> f.object().nativeId(), f -> f));
        assertThat(by.values()).allMatch(f -> f.severity() == Severity.HIGH && f.qualifications().isEmpty());
        EntrustedMembership carl = (EntrustedMembership) by.get("carl").detail();
        assertThat(carl.person()).isEmpty();
        assertThat(carl.account()).contains(user("carl"));
        assertThat(carl.group()).isEqualTo(group("g1"));
        assertThat(carl.role()).isEqualTo(SALES_ROLE);
        assertThat(carl.answer()).isPresent();
        assertThat(((EntrustedMembership) by.get("bob").detail()).person()).contains(mp("person", "bob"));
        assertThat(by.get("bob").condition()).isNotEqualTo(by.get("carl").condition());
        assertThat(by.get("carl").coverage()).extracting(Facts.Coverage::source).contains("ad", "mp");
    }

    @Test
    @DisplayName("A disabled account that is a member can use nothing, and one whose state was not read is not judged")
    void disabledMember() {
        c.member("carl");
        c.enabledInDirectory("carl", false);
        c.member("carl", Outcome.COMPLIANT, "account-disabled");
        c.inDirectory("carl", Optional.empty(), World.current("subtree:ou=x"));
        c.member("carl", Outcome.NOT_EVALUABLE, "account-state-not-observed");
    }

    @Test
    void computer() {
        EntityRef pc = new EntityRef("ad", "ad.computer", "pc");
        c.w.nonHumans.add(new Facts.NonHuman(pc, "", "PC$", false, World.current("subtree:ou=x")));
        c.w.members.add(List.of(pc, group("g1")));
        assertThat(c.found()).containsExactly("pc NOT_GIVEN_BY_MIDPOINT");
    }

    @Test
    @DisplayName("Given and not a member: found for an active person only, whether or not somebody copied the role")
    void missing() {
        c.noMember("ada");
        assertThat(c.found()).containsExactly("ada GIVEN_BUT_MISSING");
        Finding f = c.only();
        assertThat(f.severity()).isEqualTo(Severity.MEDIUM);
        assertThat(f.object()).isEqualTo(user("ada"));
        c.give("ada", SALES, Origin.FROM_DIRECTORY);
        assertThat(c.found()).containsExactly("ada GIVEN_BUT_MISSING");
        c.change("ada", p -> new Person(p.ref(), Optional.of(false), p.changedAt(), p.accounts(), p.roles(), p.given(), p.observed()));
        c.member("ada", Outcome.COMPLIANT, "person-not-active");
        c.change("ada", p -> new Person(p.ref(), Optional.empty(), p.changedAt(), p.accounts(), p.roles(), p.given(), p.observed()));
        c.member("ada", Outcome.NOT_EVALUABLE, "midpoint-person-state-not-observed");
    }

    @Test
    @DisplayName("Given to somebody without an account in the directory: the finding is about the person of midPoint")
    void withoutAccount() {
        c.links("ada", List.of());
        c.noMember("ada");
        assertThat(c.found()).containsExactly("ada GIVEN_BUT_MISSING");
        assertThat(c.only().object()).isEqualTo(mp("person", "ada"));
        assertThat(((EntrustedMembership) c.only().detail()).account()).isEmpty();
        c.roles("ada", new Reference(SALES_ROLE, seen(Standing.NOT_OBSERVED, READ_AT)));
        c.says(mp("person", "ada"), true, Outcome.COMPLIANT, "role-not-given");
    }

    @Test
    @DisplayName("An account that midPoint believes in and the directory no longer has, or never showed")
    void accountGoneFromTheDirectory() {
        c.inDirectory("ada", Optional.of(true), World.observed("subtree:ou=x", Standing.NOT_OBSERVED, Age.FRESH));
        c.noMember("ada");
        c.member("ada", Outcome.ABSENT);
        assertThat(c.found()).containsExactly("ada GIVEN_BUT_MISSING");
        assertThat(c.only().object()).isEqualTo(mp("person", "ada"));
        c.w.accounts.removeIf(a -> a.ref().equals(user("ada")));
        c.says(mp("person", "ada"), true, Outcome.NOT_EVALUABLE, "directory-account-not-observed");
        c.account("ada", a -> new DirectoryObject(a.ref(), Optional.empty(), true, a.enabled(), a.observed()));
        c.says(mp("person", "ada"), true, Outcome.NOT_EVALUABLE, "midpoint-account-without-identifier");
        c.account("ada", a -> new DirectoryObject(a.ref(), Optional.of("ada"), false, a.enabled(), a.observed()));
        assertThat(c.found()).containsExactly("ada GIVEN_BUT_MISSING");
        c.w.spoil("ad", "ad.user", true, "coverage-partial");
        c.says(mp("person", "ada"), true, Outcome.NOT_EVALUABLE, "accounts-not-completely-read");
    }

    @Test
    @DisplayName("An account that midPoint takes for deleted and that the directory has: nobody can say that it is missing")
    void goneForMidpointOnly() {
        c.account("ada", a -> new DirectoryObject(a.ref(), Optional.of("ada"), false, a.enabled(), a.observed()));
        c.says(mp("person", "ada"), true, Outcome.NOT_EVALUABLE, "midpoint-account-not-there");
        assertThat(c.found()).isEmpty();
        c.inDirectory("ada", Optional.of(true), World.observed("subtree:ou=x", Standing.NOT_OBSERVED, Age.FRESH));
        assertThat(c.found()).containsExactly("ada GIVEN_BUT_MISSING");
    }

    @Test
    void aMemberThatNobodyObserved() {
        c.w.members.add(List.of(user("ghost"), group("g1")));
        c.member("ghost", Outcome.NOT_EVALUABLE, "member-not-observed");
    }

    // --- What midPoint says about an account ----------------------------------------------------

    @Test
    void accountInDoubt() {
        c.member("bob");
        c.account("bob", a -> new DirectoryObject(a.ref(), a.directoryId(), false, a.enabled(), a.observed()));
        c.member("bob", Outcome.NOT_EVALUABLE, "midpoint-account-not-there");
        c.account("bob", a -> new DirectoryObject(a.ref(), a.directoryId(), true, a.enabled(), seen(Standing.QUALIFIED, READ_AT, "x")));
        c.member("bob", Outcome.NOT_EVALUABLE, "midpoint-account-not-current");
        c.account("bob", a -> new DirectoryObject(a.ref(), a.directoryId(), true, a.enabled(), seen()));
        c.links("bob", List.of(new Reference(mp("account", "a-bob"), seen(Standing.QUALIFIED, READ_AT, "x"))));
        c.member("bob", Outcome.NOT_EVALUABLE, "midpoint-account-not-current");
        c.links("bob", List.of(to(mp("account", "a-bob"))));
        c.links("ada", List.of(to(mp("account", "a-ada")), to(mp("account", "a-bob"))));
        c.member("bob", Outcome.NOT_EVALUABLE, "midpoint-account-of-several-people");
        c.state("bob", Outcome.NOT_EVALUABLE, "midpoint-account-of-several-people");
    }

    @Test
    @DisplayName("A person, an account or a link that midPoint no longer has: a doubt if it was there after the directory was read, else a note")
    void former() {
        c.member("bob");
        for (Instant lastSeen : List.of(DIRECTORY_AT.minusSeconds(1), DIRECTORY_AT)) {
            boolean before = lastSeen.isBefore(DIRECTORY_AT);
            Company person = new Company();
            person.member("bob");
            person.observed("bob", seen(Standing.NOT_OBSERVED, lastSeen));
            Company account = new Company();
            account.member("bob");
            account.account("bob", a -> new DirectoryObject(a.ref(), a.directoryId(), true, a.enabled(), seen(Standing.NOT_OBSERVED, lastSeen)));
            account.links("bob", List.of(new Reference(mp("account", "a-bob"), seen(Standing.NOT_OBSERVED, lastSeen))));
            for (Company x : List.of(person, account)) {
                if (before) {
                    assertThat(x.found()).containsExactly("bob NOT_GIVEN_BY_MIDPOINT");
                    assertThat(x.only().qualifications()).containsExactly(Reason.of("no-longer-in-midpoint"));
                } else {
                    x.member("bob", Outcome.NOT_EVALUABLE, "midpoint-changed-since-directory-was-read");
                }
            }
        }
        c.links("bob", List.of(new Reference(mp("account", "a-bob"), seen(Standing.NOT_OBSERVED, DIRECTORY_AT.minusSeconds(900)))));
        assertThat(c.found()).containsExactly("bob NOT_GIVEN_BY_MIDPOINT");
        assertThat(((EntrustedMembership) c.only().detail()).person()).isEmpty();
        c.changedAt("bob", DIRECTORY_AT);
        c.member("bob", Outcome.NOT_EVALUABLE, "midpoint-changed-since-directory-was-read");
    }

    // --- Two moments ----------------------------------------------------------------------------

    @Test
    @DisplayName("Changed less than five minutes before the directory was read, or after: not judged, with the two times")
    void changedMeanwhile() {
        c.noMember("ada");
        Instant limit = DIRECTORY_AT.minusSeconds(300);
        c.changedAt("ada", limit);
        c.member("ada", Outcome.NOT_EVALUABLE);
        assertThat(c.said(user("ada"), true).reasons()).containsExactly(new Reason("midpoint-changed-since-directory-was-read", limit + " " + DIRECTORY_AT));
        c.changedAt("ada", NOW);
        c.member("ada", Outcome.NOT_EVALUABLE, "midpoint-changed-since-directory-was-read");
        c.changedAt("ada", null);
        c.member("ada", Outcome.NOT_EVALUABLE, "midpoint-change-time-not-observed");
        c.changedAt("ada", limit.minusMillis(1));
        assertThat(c.found()).containsExactly("ada GIVEN_BUT_MISSING");
    }

    @Test
    @DisplayName("Also the role, and any role that the person has: it may have given the other one until a moment ago")
    void roleChangedMeanwhile() {
        c.member("bob");
        c.roles("bob", to(mp("role", OTHER)));
        assertThat(c.found()).containsExactly("bob NOT_GIVEN_BY_MIDPOINT");
        c.w.midpointRoles.replaceAll(r -> r.ref().nativeId().equals(OTHER) ? new Role(r.ref(), Optional.of(NOW), r.groups(), r.observed()) : r);
        c.member("bob", Outcome.NOT_EVALUABLE, "midpoint-changed-since-directory-was-read");
        c.member("ada", Outcome.COMPLIANT);
        c.role(r -> new Role(r.ref(), Optional.of(NOW), r.groups(), r.observed()));
        c.member("ada", Outcome.NOT_EVALUABLE, "midpoint-changed-since-directory-was-read");
        c.member("carl", Outcome.NOT_EVALUABLE, "midpoint-changed-since-directory-was-read");
    }

    @Test
    @DisplayName("midPoint read before the directory, or at the same moment, says nothing about it")
    void order() {
        c.member("bob");
        Observed early = seen(Standing.CURRENT, DIRECTORY_AT);
        c.observed("bob", early);
        c.member("bob", Outcome.NOT_EVALUABLE, "midpoint-read-before-directory");
        c.observed("bob", seen(Standing.CURRENT, DIRECTORY_AT.plusMillis(1)));
        assertThat(c.found()).containsExactly("bob NOT_GIVEN_BY_MIDPOINT");
        c.role(r -> new Role(r.ref(), r.changedAt(), r.groups(), early));
        c.member("carl", Outcome.NOT_EVALUABLE, "midpoint-read-before-directory");
    }

    @Test
    @DisplayName("The account and the group were read by two runs: midPoint after the later, unchanged since before the earlier")
    void twoRunsOfTheDirectory() {
        c.member("bob");
        Instant old = DIRECTORY_AT.minusSeconds(7200);
        Observed earlier = new Observed("subtree:ou=x", Standing.CURRENT, Set.of(), RUN, new UUID(1, 1), old, Age.FRESH);
        c.inDirectory("bob", Optional.of(true), earlier);
        c.changedAt("bob", DIRECTORY_AT.minusSeconds(3600));
        c.member("bob", Outcome.NOT_EVALUABLE, "midpoint-changed-since-directory-was-read");
        c.changedAt("bob", old.minusSeconds(301));
        assertThat(c.found()).containsExactly("bob NOT_GIVEN_BY_MIDPOINT");
        c.observed("bob", seen(Standing.CURRENT, DIRECTORY_AT.minusSeconds(60)));
        c.member("bob", Outcome.NOT_EVALUABLE, "midpoint-read-before-directory");
    }

    @Test
    @DisplayName("The group was read earlier than the account: a change in between may be why they differ")
    void theGroupReadEarlier() {
        c.member("bob");
        c.w.groups.set(c.w.groups.size() - 1, new Group(group("g1"), "Sales",
                new Observed("subtree:ou=x", Standing.CURRENT, Set.of(), RUN, new UUID(1, 1), DIRECTORY_AT.minusSeconds(7200), Age.FRESH)));
        c.changedAt("bob", DIRECTORY_AT.minusSeconds(3600));
        c.member("bob", Outcome.NOT_EVALUABLE, "midpoint-changed-since-directory-was-read");
    }

    @ParameterizedTest
    @EnumSource(value = Standing.class, names = {"QUALIFIED", "UNKNOWN", "OUT_OF_SCOPE"})
    @DisplayName("A person whom midPoint's last reading does not settle is not judged, member or not")
    void aPersonInDoubt(Standing standing) {
        c.member("bob");
        c.observed("bob", seen(standing, READ_AT, "x"));
        c.member("bob", Outcome.NOT_EVALUABLE, "midpoint-observation-not-current", "x");
        c.observed("ada", seen(standing, READ_AT, "x"));
        c.member("ada", Outcome.NOT_EVALUABLE, "midpoint-observation-not-current", "x");
    }

    @Test
    @DisplayName("What another midPoint says of the account does not count")
    void anotherMidpoint() {
        c.member("carl");
        c.w.clean("mp2", "source", EntrustedGroups.READ.toArray(String[]::new));
        c.w.list("midpointGroups").add(Company.entry("Other", "mp2", OTHER));
        EntityRef account = new EntityRef("mp2", "midpoint.account", "a-carl");
        c.w.midpointAccounts.add(new DirectoryObject(account, Optional.of("carl"), true, Optional.of(true), seen()));
        c.w.midpointPeople.add(new Person(new EntityRef("mp2", "midpoint.person", "carl"), Optional.of(true), Optional.of(CHANGED),
                List.of(to(account)), List.of(), List.of(), seen()));
        assertThat(((EntrustedMembership) c.only().detail()).person()).isEmpty();
    }

    // --- What was not read ----------------------------------------------------------------------

    static Stream<Arguments> notRead() {
        return Stream.concat(EntrustedGroups.READ.stream().flatMap(type -> Stream.of(true, false).map(blocking ->
                        not(type + (blocking ? " partial" : " fuzzy"), "midpoint-not-completely-read", c -> c.w.spoil("mp", type, blocking, "coverage-x")))),
                Stream.of(
                        not("role not there", "midpoint-role-not-current", c -> c.w.midpointRoles.removeFirst()),
                        not("role gone", "midpoint-role-not-current", c -> c.role(r -> new Role(r.ref(), r.changedAt(), r.groups(), seen(Standing.NOT_OBSERVED, READ_AT)))),
                        not("role without a group", "midpoint-role-is-not-of-this-group", c -> c.role(r -> new Role(r.ref(), r.changedAt(), List.of(), r.observed()))),
                        not("group link in doubt", "midpoint-role-is-not-of-this-group", c -> c.role(r -> new Role(r.ref(), r.changedAt(),
                                List.of(new Reference(mp("directory-group", "mg1"), seen(Standing.NOT_OBSERVED, READ_AT))), r.observed()))),
                        not("another group", "midpoint-role-is-not-of-this-group", c -> projects(c, Optional.of("g2"), true, seen())),
                        not("a group without identifier", "midpoint-role-is-not-of-this-group", c -> projects(c, Optional.empty(), true, seen())),
                        not("a group that midPoint takes for deleted", "midpoint-role-is-not-of-this-group", c -> projects(c, Optional.of("g1"), false, seen())),
                        not("a group in doubt", "midpoint-role-is-not-of-this-group", c -> projects(c, Optional.of("g1"), true, seen(Standing.UNKNOWN, READ_AT)))));
    }

    private static Arguments not(String what, String reason, Consumer<Company> change) {
        return Arguments.of(what, reason, change);
    }

    private static void projects(Company c, Optional<String> id, boolean there, Observed o) {
        c.w.midpointGroups.set(0, new DirectoryObject(mp("directory-group", "mg1"), id, there, Optional.empty(), o));
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("notRead")
    @DisplayName("midPoint not read completely, or not linked to the group: nothing is as decided and nothing is wrong, and the control says why")
    void unread(String what, String reason, Consumer<Company> change) {
        c.member("bob");
        c.member("carl");
        c.person("dan", true, SALES);
        change.accept(c);
        for (String who : List.of("ada", "bob", "carl", "dan")) {
            c.member(who, Outcome.NOT_EVALUABLE, reason);
        }
        c.says(mp("person", "ada"), true, Outcome.NOT_EVALUABLE, reason);
        assertThat(c.found()).isEmpty();
        Evaluation e = c.w.evaluate();
        assertThat(e.assessments()).filteredOn(a -> a.rule() == Rule.G09 && a.object().type().equals(EntrustedGroups.GROUP)).singleElement()
                .satisfies(a -> assertThat(a.outcome()).isEqualTo(Outcome.NOT_EVALUABLE));
        assertThat(World.findings(e, Rule.G05)).anyMatch(f -> f.object().nativeId().equals("G09"));
    }

    @Test
    void groupNotThere() {
        Group g = c.w.groups.getFirst();
        c.w.groups.add(new Group(group("old"), "SALES", World.observed("subtree:ou=x", Standing.NOT_OBSERVED, Age.FRESH)));
        c.member("ada", Outcome.COMPLIANT);
        c.w.groups.add(new Group(group("g2"), "SALES", World.current("subtree:ou=x")));
        Runnable nothing = () -> {
            List<Assessment> all = c.w.evaluate().assessments().stream().filter(a -> a.rule() == Rule.G09
                    && !a.related().equals(Optional.of(Declarations.midpoint("mp")))).toList();
            assertThat(all).singleElement().satisfies(a -> assertThat(a.reasons()).containsExactly(Reason.of("entrusted-group-not-current")));
        };
        nothing.run();
        c.w.groups.clear();
        nothing.run();
        c.w.groups.add(new Group(g.ref(), g.name(), World.observed("subtree:ou=x", Standing.QUALIFIED, Age.FRESH, "x")));
        nothing.run();
    }

    @Test
    void membershipNotEstablished() {
        c.w.memberships = World.answering(World::unknownMembership);
        c.member("ada", Outcome.NOT_EVALUABLE, "membership-not-established");
        c.w.memberships = null;
        c.member("ada", Outcome.NOT_EVALUABLE, "no-membership-evaluator");
        assertThat(World.findings(c.w.evaluate(), Rule.G05)).anyMatch(f -> f.object().equals(GovernanceRules.control(Rule.G09, "ad")));
        assertThat(World.findings(c.w.evaluate(), Rule.G05)).noneMatch(f -> f.object().equals(GovernanceRules.control(Rule.G09, "mp")));
    }

    @Test
    void theRoleOfAPersonInDoubt() {
        c.roles("ada", new Reference(SALES_ROLE, seen(Standing.QUALIFIED, READ_AT, "x")));
        c.member("ada", Outcome.NOT_EVALUABLE, "midpoint-membership-not-current");
        c.links("ada", List.of());
        c.says(mp("person", "ada"), true, Outcome.NOT_EVALUABLE, "midpoint-membership-not-current");
        c.observed("ada", seen(Standing.QUALIFIED, READ_AT, "x"));
        c.says(mp("person", "ada"), true, Outcome.NOT_EVALUABLE, "observation-not-current");
    }

    // --- The state of an account ----------------------------------------------------------------

    @Test
    @DisplayName("Enabled or disabled by somebody else, for who has the role or is a member; nobody else is looked at")
    void state() {
        c.account("ada", a -> new DirectoryObject(a.ref(), a.directoryId(), true, Optional.of(false), a.observed()));
        assertThat(c.found()).containsExactly("ada ENABLED_AGAINST_MIDPOINT");
        assertThat(c.only().severity()).isEqualTo(Severity.HIGH);
        assertThat(c.only().detail()).isEqualTo(new EntrustedAccount(EntrustedProblem.ENABLED_AGAINST_MIDPOINT, mp("account", "a-ada"), mp("person", "ada")));
        c.account("ada", a -> new DirectoryObject(a.ref(), a.directoryId(), true, Optional.of(true), a.observed()));
        c.enabledInDirectory("ada", false);
        assertThat(c.found()).containsExactly("ada DISABLED_AGAINST_MIDPOINT");
        assertThat(c.only().severity()).isEqualTo(Severity.MEDIUM);
        c.enabledInDirectory("bob", false);
        c.state("bob", Outcome.COMPLIANT, "no-entrusted-group");
        c.member("bob");
        assertThat(c.found()).containsExactlyInAnyOrder("ada DISABLED_AGAINST_MIDPOINT", "bob DISABLED_AGAINST_MIDPOINT");
    }

    @Test
    void stateNotKnown() {
        c.account("ada", a -> new DirectoryObject(a.ref(), a.directoryId(), true, Optional.empty(), a.observed()));
        c.state("ada", Outcome.NOT_EVALUABLE, "midpoint-account-state-not-observed");
        c.inDirectory("ada", Optional.empty(), World.current("subtree:ou=x"));
        c.state("ada", Outcome.NOT_EVALUABLE, "account-state-not-observed");
        c.changedAt("ada", NOW);
        c.state("ada", Outcome.NOT_EVALUABLE, "midpoint-changed-since-directory-was-read");
        c.changedAt("ada", CHANGED);
        c.w.spoil("mp", "midpoint.has-account", true, "x");
        c.state("ada", Outcome.NOT_EVALUABLE, "midpoint-not-completely-read");
    }

    // --- One fact, one finding ------------------------------------------------------------------

    @Test
    @DisplayName("Where G04 already has a finding, G09 does not say that midPoint didn't give it, and still says the rest")
    void afterG04() {
        c.member("carl");
        c.w.privileged("Sales", "Login-ada");
        assertThat(World.findings(c.w.evaluate(), Rule.G04)).extracting(f -> f.object().nativeId()).containsExactly("carl");
        c.member("carl", Outcome.NOT_APPLICABLE, "judged-by-g04");
        c.give("ada", SALES, Origin.FROM_DIRECTORY);
        c.person("dan", true, SALES);
        assertThat(c.found()).containsExactlyInAnyOrder("ada COPIED_FROM_DIRECTORY", "dan GIVEN_BUT_MISSING");
        c.w.rule(Rule.G04, false, null);
        assertThat(c.found()).contains("carl NOT_GIVEN_BY_MIDPOINT");
        World admitted = c.w;
        admitted.list("rules").clear();
        admitted.list("privilegedGroups").clear();
        admitted.privileged("Sales", "Login-ada", "Login-carl");
        assertThat(c.found()).as("admitted is approved, and still not midPoint's").contains("carl NOT_GIVEN_BY_MIDPOINT");
    }

    @Test
    @DisplayName("The enabled account of somebody who left is a finding of G01, and not another of G09")
    void afterG01() {
        c.account("ada", a -> new DirectoryObject(a.ref(), a.directoryId(), true, Optional.of(false), a.observed()));
        c.w.accounts.replaceAll(a -> a.ref().equals(user("ada")) ? World.account("ada", true, World.definitive(World.E2)) : a);
        assertThat(World.findings(c.w.evaluate(), Rule.G01)).hasSize(1);
        c.state("ada", Outcome.NOT_APPLICABLE, "judged-by-g01");
        c.noMember("ada");
        assertThat(c.found()).containsExactly("ada GIVEN_BUT_MISSING");
        c.w.rule(Rule.G01, false, null);
        assertThat(c.found()).contains("ada ENABLED_AGAINST_MIDPOINT");
    }

    // --- Over time ------------------------------------------------------------------------------

    @Test
    @DisplayName("A finding ends with a decision: the group, or the midPoint, is no longer declared")
    void withdrawn() {
        c.member("bob");
        c.account("ada", a -> new DirectoryObject(a.ref(), a.directoryId(), true, Optional.of(false), a.observed()));
        List<GovernanceRules.OpenFinding> open = World.findings(c.w.evaluate(), Rule.G09).stream()
                .map(f -> new GovernanceRules.OpenFinding(f.key(), f.object())).toList();
        assertThat(open).hasSize(2);
        Map<String, Integer> expected = new java.util.LinkedHashMap<>(Map.of("same", 0, "other group", 1, "none", 2, "no part", 0, "disabled", 0));
        expected.forEach((what, closed) -> {
            Company now = new Company();
            now.w.groups.add(new Group(group("g2"), "Support", World.current("subtree:ou=x")));
            switch (what) {
                case "same" -> { }
                case "other group" -> now.w.declarations.put("midpointGroups", List.of(Company.entry("Support", "mp", OTHER)));
                case "none" -> now.w.declarations.put("midpointGroups", List.of());
                case "no part" -> now.w.declarations.remove("midpointGroups");
                default -> {
                    now.w.declarations.put("midpointGroups", List.of());
                    now.w.rule(Rule.G09, false, null);
                }
            }
            if (!what.equals("same") && !what.equals("other group")) {
                now.w.midpointPeople.clear();
                now.w.midpointRoles.clear();
                now.w.midpointAccounts.clear();
                now.w.midpointGroups.clear();
            }
            Evaluation all = GovernanceRules.withWithdrawn(Declarations.decode(now.w.declarations), now.w.evaluate(), open);
            assertThat(all.assessments().stream().filter(a -> a.reasons().contains(Reason.of(GovernanceRules.ENTRUSTMENT_WITHDRAWN)))).as(what).hasSize(closed);
        });
    }

    @Test
    @DisplayName("The order of the facts changes nothing, and neither do facts of a midPoint that isn't declared: they are refused")
    void order2() {
        c.member("bob");
        c.member("carl");
        c.person("dan", true, SALES);
        Evaluation first = c.w.evaluate();
        for (int seed = 0; seed < 20; seed++) {
            assertThat(c.w.shuffled(seed).evaluate()).isEqualTo(first);
        }
        c.w.midpointRoles.add(new Role(new EntityRef("mp2", "midpoint.role", OTHER), Optional.empty(), List.of(), seen()));
        c.w.coverage.add(new Facts.Coverage("mp2", "source", "x", RUN, Set.of(), Set.of()));
        assertThatIllegalArgumentException().isThrownBy(c.w::evaluate);
    }

    // --- The declarations -----------------------------------------------------------------------

    @Test
    @DisplayName("Without the part there is no rule, and a document of before is the document it was")
    void withoutThePart() {
        World w = new World();
        assertThat(Declarations.decode(w.declarations).midpoints()).isEmpty();
        assertThat(w.evaluate().assessments()).noneMatch(a -> a.rule() == Rule.G09 || a.object().nativeId().equals("G09"));
        String digest = Declarations.decode(w.declarations).digest();
        assertThat(digest).isEqualTo("053806c4a6bbb21ada983885eac315e71371b77b31f6f141362a190ae1e9ac99");
        w.declarations.put("midpointGroups", List.of());
        assertThat(Declarations.decode(w.declarations).digest()).isNotEqualTo(digest);
        assertThat(w.evaluate().assessments()).noneMatch(a -> a.rule() == Rule.G09);
    }

    static Stream<Arguments> wrongParts() {
        return Stream.of(
                wrong("not-a-list", "", w -> w.declarations.put("midpointGroups", Map.of())),
                wrong("missing-key", "", w -> w.declarations.put("midpointGroups", null)),
                wrong("missing-key", "[0].reason", e("reason", null)), wrong("invalid-text", "[0].reason", e("reason", " ")),
                wrong("invalid-text", "[0].approvedBy", e("approvedBy", " ")),
                wrong("missing-key", "[0].role", e("role", null)), wrong("invalid-identifier", "[0].role", e("role", "Sales")),
                wrong("invalid-identifier", "[0].role", e("role", SALES.toUpperCase(java.util.Locale.ROOT))),
                wrong("missing-key", "[0].midpoint", e("midpoint", null)), wrong("source-with-two-roles", "[0]", e("midpoint", "ad")),
                wrong("source-with-two-roles", "[0]", e("midpoint", "hr")), wrong("source-with-two-roles", "[0]", e("midpoint", "k8s")),
                wrong("source-with-two-roles", "[0]", w -> {
                    w.server();
                    first(w).put("midpoint", "pg");
                }),
                wrong("unknown-key", "[0]", e("name", "x")), wrong("not-an-object", "[0].group", e("group", "Sales")),
                wrong("outside-perimeter", "[0].group", e("group", map("source", "ad9", "name", "Sales"))),
                wrong("outside-perimeter", "[0].group", e("group", map("source", "k8s", "name", "Sales"))),
                wrong("duplicate", "[1]", w -> w.list("midpointGroups").add(Company.entry("SALES", "mp", OTHER))),
                wrong("too-many-groups", "[64]", w -> {
                    for (int i = 1; i <= 64; i++) {
                        w.list("midpointGroups").add(Company.entry("g" + i, "mp", OTHER));
                    }
                }));
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> first(World w) {
        return (Map<String, Object>) w.list("midpointGroups").getFirst();
    }

    private static Consumer<World> e(String key, Object value) {
        return w -> first(w).put(key, value);
    }

    private static Arguments wrong(String code, String path, Consumer<World> change) {
        return Arguments.of(code, path, change);
    }

    @ParameterizedTest
    @MethodSource("wrongParts")
    void refused(String code, String path, Consumer<World> change) {
        change.accept(c.w);
        InvalidDeclarationsException e = catchThrowableOfType(InvalidDeclarationsException.class, () -> Declarations.decode(c.w.declarations));
        assertThat(e).isNotNull();
        assertThat(List.of(e.code(), e.path())).isEqualTo(List.of(code, "$.midpointGroups" + path));
    }

    @Test
    @DisplayName("Disabled, given a severity and accepted as the other rules, and only if the part is there")
    void configured() {
        c.member("carl");
        c.w.accept(c.only(), NOW.plusSeconds(60).toString());
        assertThat(c.only().acceptance()).isPresent();
        c.w.rule(Rule.G09, true, Severity.MEDIUM);
        assertThat(c.only().severity()).isEqualTo(Severity.MEDIUM);
        c.w.list("rules").clear();
        c.w.rule(Rule.G09, false, null);
        assertThat(c.w.evaluate().assessments()).noneMatch(a -> a.rule() == Rule.G09)
                .filteredOn(a -> a.object().nativeId().equals("G09")).hasSize(2).allMatch(a -> a.outcome() == Outcome.NOT_APPLICABLE);
        World w = new World();
        w.rule(Rule.G09, false, null);
        assertThat(catchThrowableOfType(InvalidDeclarationsException.class, () -> Declarations.decode(w.declarations)).code()).isEqualTo("rule-not-switched-on");
    }
}
