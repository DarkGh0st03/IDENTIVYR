package io.identivyr.governance;

import static io.identivyr.governance.World.codes;
import static io.identivyr.governance.World.employee;
import static io.identivyr.governance.World.observed;
import static org.assertj.core.api.Assertions.assertThat;

import io.identivyr.access.EntityRef;
import io.identivyr.governance.Assessment.Outcome;
import io.identivyr.governance.Facts.Account;
import io.identivyr.governance.Facts.Association;
import io.identivyr.governance.Facts.Employment;
import io.identivyr.governance.Facts.Group;
import io.identivyr.governance.Facts.Lead;
import io.identivyr.governance.Facts.Link;
import io.identivyr.governance.Facts.NonHuman;
import io.identivyr.governance.Facts.Person;
import io.identivyr.governance.Observed.Age;
import io.identivyr.governance.Observed.Standing;
import io.identivyr.observation.projection.Projection.Applicability;
import java.util.ArrayList;
import java.util.EnumMap;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Random;
import java.util.Set;
import java.util.TreeSet;
import org.junit.jupiter.api.Test;

/**
 * G06 and G07 on 5,000 generated companies with two directories and evidence of every quality, against answers computed here
 * from plain tables. Nothing below uses a class of the two rules.
 */
class GeneratedPeopleTest {

    private static final int COMPANIES = 5000;
    private static final int PEOPLE = 4;
    private static final int ACCOUNTS = 5;
    private static final int GROUPS = 3;
    private static final String[] DIRECTORIES = {"ad", "ad2"};
    /** How something was seen. */
    private static final int NOW = 0;
    private static final int GONE = 1;
    private static final int OLD = 2;
    /** A number of nobody. */
    private static final int NOBODY = 99;

    private static final class Company {
        final int[] person = new int[PEOPLE];
        final Employment[] job = new Employment[PEOPLE];
        boolean hrRead;
        final boolean[] usersRead = new boolean[2];
        final boolean[] groupsRead = new boolean[2];
        // Accounts, by directory.
        final int[][] account = new int[2][ACCOUNTS];
        final Boolean[][] enabled = new Boolean[2][ACCOUNTS];
        /** The numbers it states; null if nothing was concluded from them. */
        final List<List<Set<Integer>>> numbers = List.of(new ArrayList<>(), new ArrayList<>());
        final boolean[][] confirmed = new boolean[2][ACCOUNTS];
        /** 0 no service principal name, 1 has one, 2 not read. */
        final int[][] service = new int[2][ACCOUNTS];
        final Integer[][] owner = new Integer[2][ACCOUNTS];
        final boolean[][] allowed = new boolean[2][ACCOUNTS];
        final int[][] group = new int[2][GROUPS];
        /** 'm' member, 'n' not a member, '?' not known. */
        final char[][][] member = new char[2][ACCOUNTS][GROUPS];
        /** Each {directory, group, directory, group}. */
        final List<int[]> pairs = new ArrayList<>();

        Company(Random r) {
            int trouble = r.nextInt(4); // 0: everything was read, just now
            for (int p = 0; p < PEOPLE; p++) {
                person[p] = quality(r, trouble);
                job[p] = Employment.values()[r.nextInt(4)];
            }
            hrRead = !hit(r, trouble);
            for (int d = 0; d < 2; d++) {
                usersRead[d] = !hit(r, trouble);
                groupsRead[d] = !hit(r, trouble);
                for (int a = 0; a < ACCOUNTS; a++) {
                    account[d][a] = quality(r, trouble);
                    enabled[d][a] = hit(r, trouble) ? null : (Boolean) (r.nextInt(5) > 0);
                    Set<Integer> n = new TreeSet<>();
                    switch (r.nextInt(8)) {
                        case 0 -> { }
                        case 1 -> n.add(NOBODY);
                        case 2 -> n.addAll(List.of(r.nextInt(PEOPLE), r.nextInt(4) == 0 ? NOBODY : r.nextInt(PEOPLE)));
                        case 3 -> n = hit(r, trouble) ? null : n;
                        default -> n.add(r.nextInt(PEOPLE));
                    }
                    numbers.get(d).add(n);
                    boolean could = n != null && n.size() == 1 && !n.contains(NOBODY) && account[d][a] == NOW && person[n.iterator().next()] == NOW;
                    confirmed[d][a] = could && r.nextInt(4) > 0;
                    service[d][a] = r.nextInt(3) > 0 ? 0 : hit(r, trouble) ? 2 : 1;
                    owner[d][a] = r.nextInt(4) == 0 ? (Integer) r.nextInt(PEOPLE) : null;
                    allowed[d][a] = owner[d][a] == null && r.nextInt(8) == 0;
                    for (int g = 0; g < GROUPS; g++) {
                        member[d][a][g] = hit(r, trouble) ? '?' : r.nextInt(5) < 3 ? 'm' : 'n';
                    }
                }
                for (int g = 0; g < GROUPS; g++) {
                    group[d][g] = quality(r, trouble);
                }
            }
            Set<Set<Integer>> used = new java.util.HashSet<>();
            for (int i = 0; i < 3; i++) {
                int[] x = {r.nextInt(2), r.nextInt(GROUPS), r.nextInt(2), r.nextInt(GROUPS)};
                if (x[0] * 10 + x[1] != x[2] * 10 + x[3] && used.add(Set.of(x[0] * 10 + x[1], x[2] * 10 + x[3]))) {
                    pairs.add(x);
                }
            }
        }

        static boolean hit(Random r, int trouble) {
            return trouble > 0 && r.nextInt(12) < trouble;
        }

        static int quality(Random r, int trouble) {
            return r.nextInt(10) == 0 ? GONE : hit(r, trouble) ? OLD : NOW;
        }
    }

    // --- The answers of somebody with the tables --------------------------------------------------------------------

    private static char orphan(Company c, int d, int a) {
        if (c.account[d][a] != NOW) {
            return c.account[d][a] == GONE && c.usersRead[d] ? 'a' : '?';
        }
        if (c.enabled[d][a] == null) {
            return '?';
        }
        if (!c.enabled[d][a] || c.allowed[d][a]) {
            return 'c';
        }
        if (c.owner[d][a] != null) {
            int o = c.owner[d][a];
            return switch (c.service[d][a]) {
                case 1 -> 'c';
                case 2 -> '?';
                default -> c.person[o] != NOW || c.job[o] == Employment.UNRECOGNIZED ? '?' : c.job[o] == Employment.TERMINATED ? 'v' : 'c';
            };
        }
        Set<Integer> n = c.numbers.get(d).get(a);
        if (n == null || n.size() > 1) {
            return '?';
        }
        int number = n.isEmpty() ? NOBODY : n.iterator().next();
        if (number != NOBODY && c.person[number] != GONE) {
            return c.person[number] == NOW ? 'c' : '?';
        }
        boolean plausible = false;
        for (int x = 0; x < ACCOUNTS; x++) {
            Set<Integer> of = c.numbers.get(d).get(x);
            plausible |= c.account[d][x] == NOW && of != null && of.stream().anyMatch(p -> p != NOBODY && c.person[p] == NOW);
        }
        return c.hrRead && c.usersRead[d] && plausible ? 'v' : '?';
    }

    /** Whether a person is in a group: 'i' in, 'o' out, '?' not known. */
    private static char inside(Company c, int p, int d, int g) {
        if (c.group[d][g] == GONE && c.groupsRead[d]) {
            return c.usersRead[d] ? 'o' : '?';
        }
        if (c.group[d][g] != NOW) {
            return '?';
        }
        char answer = c.usersRead[d] ? 'o' : '?';
        for (int a = 0; a < ACCOUNTS; a++) {
            Set<Integer> n = c.numbers.get(d).get(a);
            // Without a person that HR knows it may be anybody's, unless somebody explained it.
            boolean anybodys = n == null || (n.isEmpty() || n.contains(NOBODY)) && c.owner[d][a] == null && !c.allowed[d][a];
            if (!anybodys && !n.contains(p)) {
                continue;
            }
            char m = c.member[d][a][g];
            if (c.account[d][a] == GONE && c.usersRead[d]) {
                // Named by the group although it is gone: 'm' and '?' are both written into the group.
                answer = m == 'n' ? answer : '?';
            } else if (c.account[d][a] != NOW) {
                answer = '?';
            } else if (Boolean.FALSE.equals(c.enabled[d][a]) || m == 'n') {
                continue;
            } else if (m == 'm' && c.confirmed[d][a] && Boolean.TRUE.equals(c.enabled[d][a])) {
                return 'i';
            } else {
                answer = '?';
            }
        }
        return answer;
    }

    private static char both(Company c, int p, int[] pair) {
        if (c.person[p] != NOW) {
            return c.person[p] == GONE && c.hrRead ? 'a' : '?';
        }
        char x = inside(c, p, pair[0], pair[1]);
        char y = inside(c, p, pair[2], pair[3]);
        return x == 'i' && y == 'i' ? 'v' : x == 'o' || y == 'o' ? 'c' : '?';
    }

    // --- The same company, as facts -----------------------------------------------------------------------------------

    private static EntityRef account(int d, int a) {
        return new EntityRef(DIRECTORIES[d], "ad.user", "u" + a);
    }

    private static EntityRef group(int d, int g) {
        return new EntityRef(DIRECTORIES[d], "ad.group", "g" + g);
    }

    private static Observed seen(String partition, int quality) {
        return switch (quality) {
            case NOW -> World.current(partition);
            case GONE -> observed(partition, Standing.NOT_OBSERVED, Age.UNDETERMINED);
            default -> observed(partition, Standing.UNKNOWN, Age.STALE, "evidence-stale");
        };
    }

    private static Association link(Company c, int d, int a) {
        Set<Integer> n = c.numbers.get(d).get(a);
        if (n == null) {
            return World.without(Link.UNSETTLED, "no-rule-enabled");
        }
        if (n.isEmpty()) {
            return World.without(Link.NO_IDENTIFIER, "no-identifier");
        }
        List<EntityRef> persons = n.stream().filter(p -> p != NOBODY).map(p -> employee("P" + p)).toList();
        return c.confirmed[d][a] ? World.definitive(persons.getFirst())
                : new Association(Link.UNSETTLED, Optional.empty(), codes("candidate-rule"), Lead.to(persons, n.contains(NOBODY)));
    }

    private static World world(Company c, boolean parts) {
        World w = new World();
        w.people.clear();
        w.list("directories").add("ad2");
        w.clean("ad2", "subtree:ou=x", "ad.user", "ad.computer", "ad.group", "ad.member-of", "ad.primary-group");
        if (!c.hrRead) {
            w.spoil("hr", "hr.employee", true, "coverage-partial");
        }
        for (int p = 0; p < PEOPLE; p++) {
            w.people.add(new Person(employee("P" + p), c.job[p], seen("source", c.person[p])));
        }
        if (parts) {
            w.peopleOf("ad", "ad2");
        }
        for (int d = 0; d < 2; d++) {
            String source = DIRECTORIES[d];
            if (!c.usersRead[d]) {
                w.spoil(source, "ad.user", d == 0, "coverage-partial");
            }
            if (!c.groupsRead[d]) {
                w.spoil(source, "ad.group", d == 1, "coverage-partial");
            }
            for (int a = 0; a < ACCOUNTS; a++) {
                Observed o = seen("subtree:ou=x", c.account[d][a]);
                w.accounts.add(new Account(account(d, a), "U" + a, Optional.ofNullable(c.enabled[d][a]), link(c, d, a), o));
                if (c.service[d][a] > 0) {
                    w.nonHumans.add(new NonHuman(account(d, a), "", "U" + a, true, c.service[d][a] == 2 && o.current()
                            ? World.as(o, Standing.QUALIFIED, "fact-not-observed") : o));
                }
                if (c.owner[d][a] != null) {
                    w.owner(account(d, a), "", "u" + a, "P" + c.owner[d][a]);
                }
                if (c.allowed[d][a] && parts) {
                    allow(w, d, "u" + a);
                }
                for (int g = 0; g < GROUPS; g++) {
                    if (c.member[d][a][g] != 'n') {
                        w.members.add(List.of(account(d, a), group(d, g)));
                    }
                }
            }
            for (int g = 0; g < GROUPS; g++) {
                w.groups.add(new Group(group(d, g), "G" + g, seen("subtree:ou=x", c.group[d][g])));
            }
        }
        w.privileged("G0", "u1");
        if (parts) {
            for (int i = 0; i < c.pairs.size(); i++) {
                int[] x = c.pairs.get(i);
                w.incompatible("pair" + i, DIRECTORIES[x[0]], "g" + x[1], DIRECTORIES[x[2]], "g" + x[3]);
            }
        }
        Memberships real = w.memberships;
        w.memberships = World.answering((p, g) -> switch (c.member[p.source().equals("ad") ? 0 : 1][p.nativeId().charAt(1) - '0'][g.nativeId().charAt(1) - '0']) {
            case 'm' -> World.membership(p, g, Applicability.CONTEMPORARY);
            case 'n' -> World.membership(p, g, null);
            default -> World.unknownMembership(p, g);
        }, g -> List.copyOf(real.members(g)));
        return w;
    }

    @SuppressWarnings("unchecked")
    private static void allow(World w, int d, String name) {
        ((List<Object>) ((Map<String, Object>) w.list("accountsWithoutPerson").get(d)).get("allowed")).add(World.map("name", name, "reason", "r", "approvedBy", "a"));
    }

    private static final Map<Character, Outcome> OUTCOMES = Map.of('v', Outcome.VIOLATION, 'c', Outcome.COMPLIANT, 'a', Outcome.ABSENT, '?', Outcome.NOT_EVALUABLE);

    @Test
    void everyAnswerIsThatOfTheTablesAndTheOtherRulesDoNotChange() {
        Map<Rule, Map<Outcome, Integer>> seen = new EnumMap<>(Rule.class);
        for (int seed = 0; seed < COMPANIES; seed++) {
            Company c = new Company(new Random(20261224L + seed));
            Map<FindingKey, Outcome> expected = new HashMap<>();
            for (int d = 0; d < 2; d++) {
                for (int a = 0; a < ACCOUNTS; a++) {
                    expected.put(FindingKey.of(Rule.G06, account(d, a), null), OUTCOMES.get(orphan(c, d, a)));
                }
            }
            for (int i = 0; i < c.pairs.size(); i++) {
                for (int p = 0; p < PEOPLE; p++) {
                    expected.put(FindingKey.of(Rule.G07, employee("P" + p), new EntityRef("hr", "governance.incompatible-groups", "pair" + i)),
                            OUTCOMES.get(both(c, p, c.pairs.get(i))));
                }
            }
            Evaluation e = world(c, true).shuffled(seed).evaluate();
            Map<FindingKey, Outcome> got = new HashMap<>();
            for (Assessment a : e.assessments()) {
                if (a.rule() == Rule.G06 || a.rule() == Rule.G07 && a.object().type().equals("hr.employee")) {
                    got.put(a.key(), a.outcome());
                    seen.computeIfAbsent(a.rule(), k -> new EnumMap<>(Outcome.class)).merge(a.outcome(), 1, Integer::sum);
                }
            }
            assertThat(got).as("seed " + seed).isEqualTo(expected);
            // Whatever is not known makes its control unhealthy.
            for (Assessment a : e.assessments()) {
                if ((a.rule() == Rule.G06 || a.rule() == Rule.G07) && a.outcome() == Outcome.NOT_EVALUABLE) {
                    assertThat(World.assessment(e, Rule.G05, GovernanceRules.control(a.rule(), a.object().source())).outcome()).isEqualTo(Outcome.VIOLATION);
                }
            }
            Evaluation before = world(c, false).evaluate();
            assertThat(e.assessments().stream().filter(a -> older(a.rule(), a.object())).toList()).as("seed " + seed).isEqualTo(before.assessments());
            assertThat(e.findings().stream().filter(f -> older(f.rule(), f.object())).map(f -> List.of(f.key(), f.condition(), f.severity(), f.evidence(), f.coverage())).toList())
                    .isEqualTo(before.findings().stream().map(f -> List.of(f.key(), f.condition(), f.severity(), f.evidence(), f.coverage())).toList());
        }
        // Each answer must happen often, or the comparison would show nothing.
        assertThat(seen.keySet()).containsExactlyInAnyOrder(Rule.G06, Rule.G07);
        assertThat(seen.values()).allSatisfy(m -> {
            assertThat(m.keySet()).containsExactlyInAnyOrder(Outcome.VIOLATION, Outcome.COMPLIANT, Outcome.ABSENT, Outcome.NOT_EVALUABLE);
            assertThat(m.values()).allMatch(n -> n > 500);
        });
    }

    private static boolean older(Rule rule, EntityRef object) {
        return rule.compareTo(Rule.G05) < 0 || rule == Rule.G05 && !Set.of("G06", "G07").contains(object.nativeId());
    }
}
