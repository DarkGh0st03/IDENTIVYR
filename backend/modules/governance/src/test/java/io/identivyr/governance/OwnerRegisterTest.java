package io.identivyr.governance;

import static io.identivyr.governance.World.current;
import static io.identivyr.governance.World.observed;
import static io.identivyr.governance.World.robot;
import static io.identivyr.governance.World.role;
import static io.identivyr.governance.World.serviceAccount;
import static io.identivyr.governance.World.user;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.identivyr.access.EntityRef;
import io.identivyr.access.Reason;
import io.identivyr.governance.Assessment.Outcome;
import io.identivyr.governance.Facts.Coverage;
import io.identivyr.governance.Facts.Employment;
import io.identivyr.governance.Facts.Link;
import io.identivyr.governance.Facts.LoginRole;
import io.identivyr.governance.Facts.NonHuman;
import io.identivyr.governance.Facts.Person;
import io.identivyr.governance.Finding.ControlNotEvaluable;
import io.identivyr.governance.Finding.NoValidOwner;
import io.identivyr.governance.Finding.OwnerProblem;
import io.identivyr.governance.Observed.Age;
import io.identivyr.governance.Observed.Standing;
import io.identivyr.governance.OwnerRegister.Declared;
import io.identivyr.governance.OwnerRegister.Entry;
import io.identivyr.governance.OwnerRegister.Nature;
import io.identivyr.governance.OwnerRegister.PersonKnown;
import io.identivyr.governance.OwnerRegister.Reading;
import io.identivyr.governance.OwnerRegister.SourceReading;
import io.identivyr.governance.OwnerRegister.Unmatched;
import java.util.EnumMap;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Random;
import java.util.Set;
import org.junit.jupiter.api.Test;

/** FR-028: the register joins the answers of G02 with the declarations, and adds none of its own. */
class OwnerRegisterTest {

    private static final int WORLDS = 3000;
    private static final String OU = "subtree:ou=x";

    private static OwnerRegister register(World w) {
        return OwnerRegister.of(Declarations.decode(w.declarations), w.facts(), w.evaluate());
    }

    private static Entry entry(OwnerRegister r, EntityRef ref) {
        return r.entries().stream().filter(e -> e.ref().equals(ref)).findFirst().orElseThrow();
    }

    private static SourceReading source(OwnerRegister r, String source) {
        return r.sources().stream().filter(s -> s.source().equals(source)).findFirst().orElseThrow();
    }

    private static EntityRef computer(String id) {
        return new EntityRef("ad", "ad.computer", id);
    }

    private static NonHuman account(String id, String name, Observed observed) {
        return new NonHuman(user(id), "", name, true, observed);
    }

    private static Optional<EntityRef> of(EntityRef person) {
        return Optional.of(person);
    }

    // --- Every answer of G02, for every type --------------------------------------------------------------

    @Test
    void everyAnswerOfTheRuleForEveryType() {
        Map<EntityRef, String> types = Map.of(serviceAccount("x"), "a", user("x"), "", computer("x"), "", role("x"), "");
        types.forEach((ref, namespace) -> {
            Map<String, Map.Entry<Outcome, String>> expected = Map.of("none", Map.entry(Outcome.VIOLATION, ""), "E1", Map.entry(Outcome.COMPLIANT, "owner-employed"),
                    "E3", Map.entry(Outcome.COMPLIANT, "owner-employed"), "E2", Map.entry(Outcome.VIOLATION, ""),
                    "E9", Map.entry(Outcome.NOT_EVALUABLE, "owner-not-current"), "E4", Map.entry(Outcome.NOT_EVALUABLE, "employment-status-not-recognized"));
            expected.forEach((owner, answer) -> {
                World w = world(ref, namespace, current("p"));
                w.people.add(new Person(World.employee("E4"), Employment.UNRECOGNIZED, current("source")));
                if (!owner.equals("none")) {
                    w.owner(ref, namespace, "x", owner);
                }
                Entry e = entry(register(w), ref);
                String what = ref.type() + " " + owner;
                assertThat(e.outcome()).as(what).contains(answer.getKey());
                assertThat(e.reasons()).as(what).isEqualTo(answer.getValue().isEmpty() ? Set.of() : World.codes(answer.getValue()));
                assertThat(e.owner()).as(what).isEqualTo(owner.equals("none") ? Optional.empty() : of(World.employee(owner)));
                assertThat(e.problem()).as(what).isEqualTo(switch (owner) {
                    case "none" -> Optional.of(OwnerProblem.NOT_DECLARED);
                    case "E2" -> Optional.of(OwnerProblem.OWNER_TERMINATED);
                    default -> Optional.empty();
                });
                assertThat(e.namespace()).isEqualTo(namespace);
                assertThat(e.name()).isEqualTo("x");
            });
            for (Standing standing : Standing.values()) {
                World w = world(ref, namespace, observed(partition(ref), standing, standing == Standing.CURRENT ? Age.FRESH : Age.STALE, "why"));
                w.owner(ref, namespace, "x", "E1");
                Entry e = entry(register(w), ref);
                assertThat(e.outcome()).as(ref.type() + " " + standing).contains(switch (standing) {
                    case CURRENT -> Outcome.COMPLIANT;
                    case NOT_OBSERVED -> Outcome.ABSENT;
                    default -> Outcome.NOT_EVALUABLE;
                });
                assertThat(e.observed().standing()).isEqualTo(standing);
                assertThat(e.owner()).as("the declaration stands, whatever was observed").contains(World.E1);
            }
        });
    }

    private static String partition(EntityRef ref) {
        return switch (ref.source()) {
            case "ad" -> OU;
            case "k8s" -> "namespace:a";
            default -> "cluster";
        };
    }

    private static World world(EntityRef ref, String namespace, Observed observed) {
        World w = new World();
        if (ref.source().equals("pg")) {
            w.server();
            w.loginRoles.add(new LoginRole(ref, "x", true, observed));
        } else {
            w.nonHumans.add(new NonHuman(ref, namespace, "x", true, observed));
        }
        return w;
    }

    @Test
    void theAnswersThatNeedNoOwner() {
        World w = new World();
        w.server("ann");
        w.nonHumans.add(new NonHuman(computer("pc"), "", "pc$", false, current(OU)));
        w.loginRoles.add(role("1", "readers", false));
        w.loginRoles.add(role("2", "ann", true));
        OwnerRegister r = register(w);
        assertThat(entry(r, computer("pc"))).satisfies(e -> {
            assertThat(e.outcome()).contains(Outcome.NOT_APPLICABLE);
            assertThat(e.reasons()).isEqualTo(World.codes("no-owner-required"));
        });
        assertThat(entry(r, role("1")).reasons()).isEqualTo(World.codes("login-not-allowed"));
        assertThat(entry(r, role("2")).reasons()).isEqualTo(World.codes("declared-personal"));
        assertThat(r.withoutIdentity()).isEmpty();
    }

    @Test
    void aPostgresqlRoleIsNeverCalledNonHuman() {
        World w = new World();
        w.server();
        w.loginRoles.add(role("1", "app", true));
        w.nonHumans.add(robot("sa"));
        w.nonHumans.add(new NonHuman(computer("pc"), "", "pc$", false, current(OU)));
        w.nonHumans.add(account("svc", "svc", current(OU)));
        w.nonHumans.add(account("maybe", "maybe", new Observed(OU, Standing.QUALIFIED,
                Set.of(new Reason("fact-not-observed", "has_service_principal_name")), World.RUN, World.OLD_RUN, World.NOW, Age.FRESH)));
        w.nonHumans.add(account("old", "old", new Observed(OU, Standing.QUALIFIED,
                Set.of(new Reason("fact-not-observed", "sam_account_name")), World.RUN, World.OLD_RUN, World.NOW, Age.FRESH)));
        Map<String, Nature> natures = new HashMap<>();
        register(w).entries().forEach(e -> natures.put(e.ref().nativeId(), e.nature()));
        assertThat(natures).isEqualTo(Map.of("1", Nature.NOT_KNOWN, "sa", Nature.NON_HUMAN, "pc", Nature.NON_HUMAN,
                "svc", Nature.SERVICE_INDICATED, "maybe", Nature.SERVICE_NOT_KNOWN, "old", Nature.SERVICE_INDICATED));
    }

    @Test
    void anAcceptedViolationIsStillOne() {
        World w = new World();
        w.nonHumans.add(robot("sa"));
        w.accept(World.findings(w.evaluate(), Rule.G02).getFirst(), "2027-01-01T00:00:00Z");
        Entry e = entry(register(w), serviceAccount("sa"));
        assertThat(e.outcome()).contains(Outcome.VIOLATION);
        assertThat(e.acceptedUntil()).contains(java.time.Instant.parse("2027-01-01T00:00:00Z"));
    }

    @Test
    void aDisabledRuleLeavesTheObjectsWithoutAnAnswerAndSaysWhichAreGone() {
        World w = new World();
        w.nonHumans.add(robot("there"));
        w.nonHumans.add(new NonHuman(serviceAccount("gone"), "a", "gone", true, observed("namespace:a", Standing.NOT_OBSERVED, Age.STALE)));
        w.owner(serviceAccount("gone"), "a", "gone", "E1");
        w.rule(Rule.G02, false, null);
        w.spoil("k8s", "k8s.service-account", true, "coverage-partial");
        OwnerRegister r = register(w);
        assertThat(r.entries()).hasSize(2).allSatisfy(e -> {
            assertThat(e.outcome()).isEmpty();
            assertThat(e.reasons()).isEqualTo(World.codes("rule-disabled"));
            assertThat(e.problem()).isEmpty();
        });
        assertThat(entry(r, serviceAccount("gone")).observed().standing()).isEqualTo(Standing.NOT_OBSERVED);
        assertThat(entry(r, serviceAccount("gone")).owner()).contains(World.E1);
        assertThat(source(r, "k8s").reading()).as("the rule is silent about it").isEqualTo(Reading.NOT_COMPLETE);
        assertThat(source(r, "k8s").problems()).isEqualTo(World.codes("coverage-partial"));
    }

    // --- The declarations -----------------------------------------------------------------------------------

    private static Unmatched why(OwnerRegister r, String name) {
        return r.withoutIdentity().stream().filter(d -> d.name().equals(name)).findFirst().orElseThrow().why();
    }

    @Test
    void whatIsDeclaredAndHasNoIdentitySaysWhy() {
        World w = new World();
        w.server("ghost");
        w.accounts.add(World.account("7", true, World.without(Link.NO_IDENTIFIER)));
        w.owner(user("7"), "", "LOGIN-7", "E1");
        w.owner(user("8"), "", "nobody", "E1");
        w.owner(serviceAccount("s"), "never-configured", "s", "E3");
        OwnerRegister r = register(w);
        assertThat(r.withoutIdentity()).extracting(Declared::name).containsExactly("login-7", "nobody", "s", "ghost");
        assertThat(why(r, "login-7")).isEqualTo(Unmatched.ACCOUNT_WITHOUT_SERVICE_INDICATION);
        assertThat(r.withoutIdentity().getFirst().standing()).contains(Standing.CURRENT);
        assertThat(why(r, "nobody")).isEqualTo(Unmatched.NOT_IN_THE_PERIMETER_READ);
        assertThat(why(r, "s")).isEqualTo(Unmatched.NOT_IN_THE_PERIMETER_READ);
        assertThat(why(r, "ghost")).isEqualTo(Unmatched.NOT_IN_THE_PERIMETER_READ);
        assertThat(r.withoutIdentity().getLast().owner()).as("nobody says whose role it is").isEmpty();
        assertThat(r.withoutIdentity().getFirst().owner()).contains(World.E1);

        w.spoil("ad", "ad.user", false, "coverage-stale");
        w.spoil("k8s", "k8s.service-account", true, "coverage-partial");
        r = register(w);
        assertThat(why(r, "nobody")).isEqualTo(Unmatched.SOURCE_NOT_COMPLETELY_READ);
        assertThat(why(r, "s")).isEqualTo(Unmatched.SOURCE_NOT_COMPLETELY_READ);
        assertThat(why(r, "ghost")).as("another source").isEqualTo(Unmatched.NOT_IN_THE_PERIMETER_READ);

        w.nonHumans.add(account("9", "", World.observed(OU, Standing.QUALIFIED, Age.FRESH, "fact-not-observed")));
        w.nonHumans.add(new NonHuman(serviceAccount("n"), "", "n", true, World.observed("namespace:a", Standing.QUALIFIED, Age.FRESH, "x")));
        w.loginRoles.add(new LoginRole(role("5"), "", true, World.observed("cluster", Standing.QUALIFIED, Age.FRESH, "x")));
        r = register(w);
        for (String name : List.of("nobody", "s", "ghost")) {
            assertThat(why(r, name)).as(name).isEqualTo(Unmatched.NAME_NOT_OBSERVED);
        }
        assertThat(why(r, "login-7")).isEqualTo(Unmatched.ACCOUNT_WITHOUT_SERVICE_INDICATION);
    }

    @Test
    void anAccountWithoutANameMayBeTheDeclaredOne() {
        World w = new World();
        w.accounts.add(new Facts.Account(user("7"), "", Optional.of(true), World.without(Link.NO_IDENTIFIER),
                World.observed(OU, Standing.QUALIFIED, Age.FRESH, "x")));
        w.owner(user("8"), "", "nobody", "E1");
        assertThat(why(register(w), "nobody")).isEqualTo(Unmatched.NAME_NOT_OBSERVED);
    }

    @Test
    void ofTwoAccountsWithOneNameTheOneThatIsThereCounts() {
        World w = new World();
        for (String id : List.of("1", "2", "3")) {
            Observed o = id.equals("2") ? current(OU) : observed(OU, Standing.NOT_OBSERVED, Age.STALE);
            w.accounts.add(new Facts.Account(user(id), "backup", Optional.of(true), World.without(Link.NO_IDENTIFIER), o));
        }
        w.owner(user("any"), "", "backup", "E1");
        assertThat(register(w).withoutIdentity()).singleElement().satisfies(d -> assertThat(d.standing()).contains(Standing.CURRENT));
    }

    @Test
    void theNameIsComparedAsTheRuleDoes() {
        World w = new World();
        w.server();
        w.nonHumans.add(account("1", "Svc-Backup", current(OU)));
        w.owner(user("1"), "", "sVC-bACKUP", "E1");
        w.loginRoles.add(role("2", "Report", true));
        w.owner(role("2"), "", "report", "E1");
        w.nonHumans.add(robot("same"));
        w.owner(serviceAccount("same"), "b", "same", "E1");
        OwnerRegister r = register(w);
        assertThat(entry(r, user("1")).owner()).contains(World.E1);
        assertThat(entry(r, role("2")).owner()).isEmpty();
        assertThat(entry(r, serviceAccount("same")).owner()).as("of another namespace").isEmpty();
        assertThat(r.withoutIdentity()).extracting(Declared::name).containsExactly("same", "report");
    }

    @Test
    void anObjectRecreatedWithTheSameNameIsAnotherOne() {
        World w = new World();
        w.nonHumans.add(new NonHuman(serviceAccount("uid-1"), "a", "api", true, observed("namespace:a", Standing.NOT_OBSERVED, Age.STALE)));
        w.nonHumans.add(new NonHuman(serviceAccount("uid-2"), "a", "api", true, current("namespace:a")));
        w.owner(serviceAccount("any"), "a", "api", "E1");
        OwnerRegister r = register(w).answeredBy("E1");
        assertThat(entry(r, serviceAccount("uid-1")).outcome()).contains(Outcome.ABSENT);
        assertThat(entry(r, serviceAccount("uid-2")).outcome()).contains(Outcome.COMPLIANT);
        assertThat(r.entries()).hasSize(2);
    }

    @Test
    void whatOnePersonAnswersFor() {
        World w = new World();
        w.server("ann");
        w.nonHumans.addAll(List.of(robot("one"), robot("two"), robot("three")));
        w.owner(serviceAccount("one"), "a", "one", "E1");
        w.owner(serviceAccount("two"), "a", "two", "E2");
        w.owner(serviceAccount("x"), "a", "lost", "E1");
        w.owner(serviceAccount("x"), "a", "lost-too", "E2");
        OwnerRegister whole = register(w);
        OwnerRegister r = whole.answeredBy("E1");
        assertThat(r.entries()).extracting(e -> e.ref().nativeId()).containsExactly("one");
        assertThat(r.withoutIdentity()).extracting(Declared::name).containsExactly("lost");
        assertThat(r.sources()).isEqualTo(whole.sources());
        assertThat(whole.answeredBy("E3").entries()).isEmpty();
        assertThat(r.entries()).allMatch(e -> e.person().isEmpty());
        assertThat(whole.answeredBy("e1").entries()).isEmpty();
    }

    @Test
    void theLoginRolesThatAreDeclaredToBeAPersons() {
        World w = new World();
        w.server("whose");
        w.personal("ann", "E1");
        w.personal("left", "E2");
        w.personal("lost", "E2");
        w.personal("never", "E8");
        w.loginRoles.addAll(List.of(role("1", "whose", true), role("2", "ann", true), role("3", "left", true), role("4", "report", true),
                role("5", "never", true)));
        w.owner(role("4"), "", "report", "E1");
        OwnerRegister whole = register(w);
        assertThat(whole.entries()).extracting(e -> e.name() + " " + e.owner().map(EntityRef::nativeId).orElse("-") + " "
                + e.person().map(EntityRef::nativeId).orElse("-") + " " + e.problem().map(Enum::name).orElse("-")).containsExactly("whose - - -",
                "ann - E1 -", "left - E2 PERSON_TERMINATED", "report E1 - -", "never - E8 UNKNOWN_PERSON");
        assertThat(whole.withoutIdentity()).singleElement().satisfies(d -> {
            assertThat(d.name()).isEqualTo("lost");
            assertThat(d.owner()).as("nobody answers for it").isEmpty();
            assertThat(d.person()).contains(World.employee("E2"));
        });
        assertThat(whole.answeredBy("E1").entries()).extracting(Entry::name).containsExactly("ann", "report");
        assertThat(whole.answeredBy("E1").withoutIdentity()).isEmpty();
        assertThat(whole.answeredBy("E2").withoutIdentity()).extracting(Declared::name).containsExactly("lost");
        assertThat(known(w, "E8")).as("the declarations name the person").isEqualTo(PersonKnown.YES);
        assertThat(known(w, "E9")).isEqualTo(PersonKnown.NO);
    }

    @Test
    void aPersonIsUnknownOnlyIfHrWasReadCompletely() {
        World w = new World();
        w.owner(serviceAccount("x"), "a", "x", "E8");
        w.people.add(new Person(World.employee("E7"), Employment.ACTIVE, observed("source", Standing.NOT_OBSERVED, Age.STALE)));
        for (String known : List.of("E1", "E2", "E7", "E8")) {
            assertThat(known(w, known)).as(known).isEqualTo(PersonKnown.YES);
        }
        assertThat(known(w, "E9")).isEqualTo(PersonKnown.NO);
        w.spoil("ad", "ad.user", true, "coverage-partial");
        assertThat(known(w, "E9")).as("another source").isEqualTo(PersonKnown.NO);
        w.spoil("hr", "hr.employee", false, "coverage-stale");
        assertThat(known(w, "E9")).isEqualTo(PersonKnown.NOT_ESTABLISHED);
        assertThat(known(w, "E1")).isEqualTo(PersonKnown.YES);
    }

    private static PersonKnown known(World w, String person) {
        return OwnerRegister.known(Declarations.decode(w.declarations), w.facts(), person);
    }

    // --- The sources ---------------------------------------------------------------------------------------

    @Test
    void everyCoverageThatIsNotCleanIsSaid() {
        for (String[] x : List.of(new String[] {"hr", "hr.employee"}, new String[] {"ad", "ad.user"}, new String[] {"ad", "ad.computer"},
                new String[] {"k8s", "k8s.service-account"}, new String[] {"pg", "pg.role"})) {
            for (boolean blocking : new boolean[] {true, false}) {
                World w = new World();
                w.server();
                assertThat(register(w).sources()).extracting(SourceReading::source).containsExactly("ad", "hr", "k8s", "pg");
                assertThat(register(w).sources()).allSatisfy(s -> assertThat(s.reading()).isEqualTo(Reading.COMPLETE));
                w.spoil(x[0], x[1], blocking, "not-clean");
                OwnerRegister r = register(w);
                assertThat(source(r, x[0]).reading()).as(x[1]).isEqualTo(Reading.NOT_COMPLETE);
                assertThat(source(r, x[0]).problems()).isEqualTo(World.codes("not-clean"));
                assertThat(r.sources()).filteredOn(s -> !s.source().equals(x[0])).allSatisfy(s -> assertThat(s.reading()).isEqualTo(Reading.COMPLETE));
            }
            World w = new World();
            w.server();
            w.coverage.removeIf(c -> c.type().equals(x[1]));
            assertThat(source(register(w), x[0]).reading()).as("not reported " + x[1])
                    .isEqualTo(x[0].equals("ad") ? Reading.NOT_COMPLETE : Reading.NEVER_READ);
            w = new World();
            w.server();
            w.coverage.replaceAll(c -> !c.source().equals(x[0]) ? c
                    : new Coverage(c.source(), c.partition(), c.type(), null, World.codes("never-observed"), Set.of()));
            assertThat(source(register(w), x[0]).reading()).as("no run " + x[1]).isEqualTo(Reading.NEVER_READ);
        }
        World w = new World();
        w.spoil("k8s", "k8s.role-binding", true, "not-clean");
        assertThat(source(register(w), "k8s").reading()).as("a type the rule does not need").isEqualTo(Reading.COMPLETE);
    }

    @Test
    void anEvaluationOfSomethingElseIsRefused() {
        World w = new World();
        w.nonHumans.add(robot("sa"));
        Evaluation e = w.evaluate();
        Facts facts = w.facts();
        World other = new World();
        other.owner(serviceAccount("sa"), "a", "sa", "E1");
        assertThatThrownBy(() -> OwnerRegister.of(Declarations.decode(other.declarations), facts, e)).isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> OwnerRegister.of(Declarations.decode(w.declarations), new World().facts(), e)).isInstanceOf(IllegalArgumentException.class);
        w.nonHumans.add(robot("more"));
        assertThatThrownBy(() -> OwnerRegister.of(Declarations.decode(w.declarations), w.facts(), e)).isInstanceOf(IllegalArgumentException.class);
        w.nonHumans.removeLast();

        Declarations same = Declarations.decode(w.declarations);
        assertThat(OwnerRegister.of(same, facts, e).entries()).hasSize(1);
        assertThatThrownBy(() -> OwnerRegister.of(same, facts, new Evaluation(e.evaluatedAt().plusSeconds(1), e.rulesVersion(), e.declarationsId(),
                e.declarationsVersion(), e.declarationsDigest(), e.projectionConfigurationDigest(), e.epochs(), e.findings(), e.assessments())))
                .as("of another instant").hasMessageContaining("not of these declarations and facts");
        Map<String, String> epochs = new HashMap<>(e.epochs());
        epochs.put("k8s", "2");
        assertThatThrownBy(() -> OwnerRegister.of(same, facts, new Evaluation(e.evaluatedAt(), e.rulesVersion(), e.declarationsId(),
                e.declarationsVersion(), e.declarationsDigest(), e.projectionConfigurationDigest(), epochs, e.findings(), e.assessments())))
                .as("of another state of a source").hasMessageContaining("not of these declarations and facts");

        w.rule(Rule.G02, false, null);
        Declarations disabled = Declarations.decode(w.declarations);
        assertThatThrownBy(() -> OwnerRegister.of(disabled, facts, new Evaluation(e.evaluatedAt(), e.rulesVersion(), e.declarationsId(),
                e.declarationsVersion(), disabled.digest(), e.projectionConfigurationDigest(), e.epochs(), e.findings(), e.assessments())))
                .as("an answer of a rule that is disabled").hasMessageContaining("nobody asked for");
    }

    // --- The same answers as the evaluation -----------------------------------------------------------------

    private static Observed seen(Random r, String partition) {
        return switch (r.nextInt(9)) {
            case 0 -> observed(partition, Standing.QUALIFIED, Age.FRESH, "cross-consistency-scope", "z");
            case 1 -> observed(partition, Standing.UNKNOWN, Age.STALE, "evidence-stale");
            case 2 -> observed(partition, Standing.OUT_OF_SCOPE, Age.UNDETERMINED);
            case 3 -> observed(partition, Standing.NOT_OBSERVED, Age.STALE);
            default -> current(partition);
        };
    }

    private static World generated(long seed) {
        Random r = new Random(seed);
        World w = new World();
        w.server("person-0", "person-1");
        w.people.clear();
        for (int i = 0; i < 5; i++) {
            if (r.nextInt(6) > 0) {
                w.people.add(new Person(World.employee("P" + i), Employment.values()[r.nextInt(4)], seen(r, "source")));
            }
        }
        for (int i = 0; i < 4; i++) {
            // Two identifiers may have one name.
            String n = "n" + r.nextInt(5);
            w.nonHumans.add(new NonHuman(serviceAccount("" + i), "a", n, true, seen(r, "namespace:a")));
            boolean service = r.nextBoolean();
            Observed o = seen(r, OU);
            w.accounts.add(new Facts.Account(user("" + i), "U" + n, Optional.of(true), World.without(Link.NO_IDENTIFIER), o));
            if (service) {
                w.nonHumans.add(account("" + i, "U" + n, o));
            }
            w.nonHumans.add(new NonHuman(computer("" + i), "", "C" + n, r.nextBoolean(), seen(r, OU)));
            w.loginRoles.add(new LoginRole(role("" + i), r.nextInt(4) == 0 ? "person-" + r.nextInt(3) : n, r.nextInt(4) > 0, seen(r, "cluster")));
        }
        for (int i = 0; i < 6; i++) {
            if (r.nextBoolean()) {
                w.owner(serviceAccount("any"), "a", "n" + i, "P" + r.nextInt(6));
            }
            if (r.nextBoolean()) {
                w.owner(user("any"), "", "un" + i, "P" + r.nextInt(6));
            }
            if (r.nextBoolean()) {
                w.owner(computer("any"), "", "CN" + i, "P" + r.nextInt(6));
            }
            if (r.nextBoolean()) {
                w.owner(role("any"), "", "n" + i, "P" + r.nextInt(6));
            }
        }
        for (Coverage c : List.copyOf(w.coverage)) {
            switch (r.nextInt(12)) {
                case 0 -> w.spoil(c.source(), c.type(), r.nextBoolean(), "coverage-partial");
                case 1 -> w.coverage.remove(c);
                case 2 -> w.coverage.replaceAll(x -> x != c ? x : new Coverage(c.source(), c.partition(), c.type(), null, World.codes("never"), Set.of()));
                default -> { }
            }
        }
        List<Finding> found = World.findings(w.evaluate(), Rule.G02);
        if (!found.isEmpty() && r.nextInt(3) == 0) {
            w.accept(found.get(r.nextInt(found.size())), r.nextBoolean() ? "2027-01-01T00:00:00Z" : "2026-01-01T00:00:00Z");
        }
        if (r.nextInt(8) == 0) {
            w.rule(Rule.G02, false, null);
        }
        return w.shuffled(seed);
    }

    @Test
    void theAnswersAreThoseOfTheEvaluationInEveryGeneratedEnterprise() {
        Map<Outcome, Integer> outcomes = new EnumMap<>(Outcome.class);
        Map<Reading, Integer> readings = new EnumMap<>(Reading.class);
        int accepted = 0;
        int disabled = 0;
        for (long seed = 0; seed < WORLDS; seed++) {
            World w = generated(seed);
            Evaluation e = w.evaluate();
            // As the command does: without the directory evaluator, which G02 does not need.
            w.memberships = null;
            OwnerRegister r = register(w);
            String what = "seed " + seed;
            Set<EntityRef> objects = new HashSet<>();
            w.nonHumans.forEach(n -> objects.add(n.ref()));
            w.loginRoles.forEach(n -> objects.add(n.ref()));
            assertThat(r.entries()).as(what).extracting(Entry::ref).containsExactlyInAnyOrderElementsOf(objects);
            Map<EntityRef, Assessment> answers = new HashMap<>();
            e.assessments().stream().filter(a -> a.rule() == Rule.G02).forEach(a -> answers.put(a.object(), a));
            Map<EntityRef, Finding> findings = new HashMap<>();
            World.findings(e, Rule.G02).forEach(f -> findings.put(f.object(), f));
            boolean enabled = !w.declarations.containsKey("rules");
            assertThat(answers.keySet()).as(what).isEqualTo(enabled ? objects : Set.of());
            for (Entry x : r.entries()) {
                Assessment a = answers.get(x.ref());
                Finding f = findings.get(x.ref());
                assertThat(x.outcome()).as(what).isEqualTo(Optional.ofNullable(a).map(Assessment::outcome));
                assertThat(x.reasons()).as(what).isEqualTo(enabled ? a.reasons() : World.codes("rule-disabled"));
                assertThat(x.problem().isPresent()).as(what).isEqualTo(f != null);
                if (f != null) {
                    NoValidOwner detail = (NoValidOwner) f.detail();
                    assertThat(x.problem()).as(what).contains(detail.problem());
                    assertThat(x.owner()).as(what).isEqualTo(detail.declaredOwner());
                    assertThat(x.acceptedUntil().isPresent()).as(what).isEqualTo(f.acceptance().isPresent());
                    accepted += f.acceptance().isPresent() ? 1 : 0;
                }
                x.outcome().ifPresent(o -> outcomes.merge(o, 1, Integer::sum));
            }
            disabled += enabled ? 0 : 1;
            Map<String, ControlNotEvaluable> controls = new HashMap<>();
            e.findings().stream().filter(f -> f.rule() == Rule.G05 && f.object().nativeId().equals("G02"))
                    .forEach(f -> controls.put(f.object().source(), (ControlNotEvaluable) f.detail()));
            for (SourceReading s : r.sources()) {
                readings.merge(s.reading(), 1, Integer::sum);
                if (enabled) {
                    ControlNotEvaluable c = controls.get(s.source());
                    assertThat(s.problems()).as(what).isEqualTo(c == null ? Set.of() : c.coverageProblems());
                    assertThat(s.notEvaluable()).as(what).isEqualTo(c == null ? Map.of() : c.objects());
                }
                assertThat(s.reading() == Reading.COMPLETE).as(what).isEqualTo(s.problems().isEmpty());
            }
            // Every declaration is found once: with the identities it is about, or without any.
            Set<List<String>> named = new HashSet<>();
            r.entries().stream().filter(x -> x.owner().isPresent()).forEach(x -> named.add(List.of(x.ref().type(), x.name().toLowerCase(java.util.Locale.ROOT))));
            long owned = r.withoutIdentity().stream().filter(d -> d.owner().isPresent()).count();
            assertThat(named.size() + owned).as(what).isEqualTo(w.list("nonHumanOwners").size());
            assertThat(OwnerRegister.of(Declarations.decode(w.declarations), w.shuffled(~seed).facts(), w.evaluate())).as(what).isEqualTo(r);
        }
        assertThat(outcomes.keySet()).containsExactlyInAnyOrder(Outcome.values());
        assertThat(outcomes.values()).allMatch(n -> n > 500);
        assertThat(readings.keySet()).containsExactlyInAnyOrder(Reading.values());
        assertThat(accepted).isGreaterThan(100);
        assertThat(disabled).isGreaterThan(100);
    }
}
