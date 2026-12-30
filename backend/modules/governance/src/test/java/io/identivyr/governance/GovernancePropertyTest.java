package io.identivyr.governance;

import static io.identivyr.governance.World.codes;
import static io.identivyr.governance.World.current;
import static io.identivyr.governance.World.employee;
import static io.identivyr.governance.World.group;
import static io.identivyr.governance.World.observed;
import static io.identivyr.governance.World.sa;
import static io.identivyr.governance.World.serviceAccount;
import static io.identivyr.governance.World.user;
import static io.identivyr.governance.World.without;
import static org.assertj.core.api.Assertions.assertThat;

import io.identivyr.governance.Assessment.Outcome;
import io.identivyr.governance.Comparison.Change;
import io.identivyr.governance.Facts.Account;
import io.identivyr.governance.Facts.Binding;
import io.identivyr.governance.Facts.Coverage;
import io.identivyr.governance.Facts.Employment;
import io.identivyr.governance.Facts.Group;
import io.identivyr.governance.Facts.Link;
import io.identivyr.governance.Facts.NonHuman;
import io.identivyr.governance.Facts.Person;
import io.identivyr.governance.Facts.RoleRef;
import io.identivyr.governance.Facts.Subject;
import io.identivyr.governance.Facts.SubjectLink;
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
import java.util.stream.IntStream;
import org.junit.jupiter.api.Test;

/**
 * Generated worlds with a known truth. The rules see the truth through a damaged observation: they may say that they
 * cannot tell, and never something else than the truth. The expected answers are computed here from the truth, not
 * by the rules.
 */
class GovernancePropertyTest {

    private static final int WORLDS = 3000;
    private static final int PEOPLE = 5;
    private static final int OBJECTS = 6;
    private static final RoleRef[] ROLES = {new RoleRef("Role", "view"), new RoleRef("ClusterRole", "view"), new RoleRef("Role", "edit")};

    /** What is really there. An index is an object; a null value is an object that does not exist. */
    private static final class Truth {
        final Employment[] people = new Employment[PEOPLE];
        final Boolean[] enabled = new Boolean[OBJECTS];
        final int[] holder = new int[OBJECTS];
        final boolean[] robot = new boolean[OBJECTS];
        final RoleRef[] role = new RoleRef[OBJECTS];
        final List<Set<Integer>> subjects = new ArrayList<>();
        final boolean[] member = new boolean[OBJECTS];

        Truth(Random r) {
            for (int i = 0; i < PEOPLE; i++) {
                people[i] = Employment.values()[r.nextInt(3)];
            }
            for (int i = 0; i < OBJECTS; i++) {
                enabled[i] = r.nextInt(5) == 0 ? null : (Boolean) (r.nextInt(3) > 0);
                holder[i] = r.nextInt(PEOPLE);
                robot[i] = r.nextInt(5) > 0;
                role[i] = r.nextInt(5) == 0 ? null : ROLES[r.nextInt(ROLES.length)];
                subjects.add(some(r));
                member[i] = r.nextBoolean();
            }
        }

        static Set<Integer> some(Random r) {
            Set<Integer> out = new TreeSet<>();
            for (int i = 0; i < 3; i++) {
                if (r.nextBoolean()) {
                    out.add(i);
                }
            }
            return out;
        }
    }

    /** What the enterprise wants. */
    private static final class Desired {
        final Integer[] owner = new Integer[OBJECTS];
        final RoleRef[] role = new RoleRef[OBJECTS];
        final List<Set<Integer>> subjects = new ArrayList<>();
        final Set<String> admitted = new TreeSet<>();

        Desired(Random r, Truth t) {
            for (int i = 0; i < OBJECTS; i++) {
                owner[i] = r.nextInt(4) == 0 ? null : (Integer) r.nextInt(PEOPLE);
                boolean as = t.role[i] != null && r.nextBoolean();
                role[i] = r.nextInt(5) == 0 ? null : as ? t.role[i] : ROLES[r.nextInt(ROLES.length)];
                subjects.add(r.nextBoolean() ? t.subjects.get(i) : Truth.some(r));
                if (r.nextInt(3) == 0) {
                    admitted.add("login-" + i);
                }
            }
        }

        void declare(World w) {
            for (int i = 0; i < OBJECTS; i++) {
                if (owner[i] != null) {
                    w.owner(serviceAccount("" + i), "a", "" + i, "P" + owner[i]);
                }
                if (role[i] != null) {
                    w.approve("" + i, role[i], subjects(subjects.get(i)));
                }
            }
            w.privileged("admins", admitted.toArray(String[]::new));
        }
    }

    private static Subject[] subjects(Set<Integer> which) {
        return which.stream().map(i -> sa("s" + i)).toArray(Subject[]::new);
    }

    /** The answer of somebody who sees everything. */
    private static Map<FindingKey, Outcome> answers(Truth t, Desired d) {
        Map<FindingKey, Outcome> out = new HashMap<>();
        for (int i = 0; i < OBJECTS; i++) {
            boolean gone = t.people[t.holder[i]] == Employment.TERMINATED;
            put(out, FindingKey.of(Rule.G01, user("" + i), null), t.enabled[i] != null, gone && Boolean.TRUE.equals(t.enabled[i]));
            boolean ownerless = d.owner[i] == null || t.people[d.owner[i]] == Employment.TERMINATED;
            put(out, FindingKey.of(Rule.G02, serviceAccount("" + i), null), t.robot[i], ownerless);
            boolean differs = d.role[i] == null || !d.role[i].equals(t.role[i]) || !d.subjects.get(i).equals(t.subjects.get(i));
            put(out, FindingKey.of(Rule.G03, World.binding("" + i), null), t.role[i] != null, differs);
            boolean intruder = t.member[i] && !d.admitted.contains("login-" + i);
            put(out, FindingKey.of(Rule.G04, user("" + i), group("g")), t.enabled[i] != null, intruder);
        }
        return out;
    }

    private static void put(Map<FindingKey, Outcome> out, FindingKey key, boolean exists, boolean wrong) {
        out.put(key, !exists ? Outcome.ABSENT : wrong ? Outcome.VIOLATION : Outcome.COMPLIANT);
    }

    /** One part in {@code damage} of the evidence is lost, old or partial; zero for none. Values that are not current may be wrong. */
    private static World observe(Truth t, Desired d, Random r, int damage) {
        World w = new World();
        w.people.clear();
        d.declare(w);
        for (int i = 0; i < PEOPLE; i++) {
            Observed o = seen(r, damage, "source", true);
            if (o != null) {
                w.people.add(new Person(employee("P" + i), o.current() ? t.people[i] : Employment.values()[r.nextInt(4)], o));
            }
        }
        for (int i = 0; i < OBJECTS; i++) {
            Observed o = seen(r, damage, "subtree:ou=x", t.enabled[i] != null);
            if (o != null) {
                Optional<Boolean> enabled = !o.current() ? Optional.of(r.nextBoolean()) : hit(r, damage) ? Optional.empty() : Optional.of(t.enabled[i]);
                Facts.Association link = !hit(r, damage) ? World.definitive(employee("P" + t.holder[i]))
                        : without(r.nextBoolean() ? Link.UNSETTLED : Link.NO_IDENTIFIER, "damaged");
                w.accounts.add(new Account(user("" + i), "Login-" + i, enabled, link, o));
            }
            o = seen(r, damage, "namespace:a", t.robot[i]);
            if (o != null) {
                w.nonHumans.add(new NonHuman(serviceAccount("" + i), "a", "" + i, true, o));
            }
            o = seen(r, damage, "namespace:a", t.role[i] != null);
            if (o != null) {
                Set<Integer> really = o.current() ? t.subjects.get(i) : Truth.some(r);
                List<SubjectLink> links = new ArrayList<>();
                for (int s = 0; s < 3; s++) {
                    if (!really.contains(s)) {
                        if (r.nextInt(4) == 0) {
                            // Left by an earlier run.
                            Observed old = observed("namespace:a", Standing.NOT_OBSERVED, Age.STALE);
                            links.add(new SubjectLink(sa("s" + s), 1, old, old));
                        }
                    } else if (!hit(r, damage)) {
                        boolean bad = hit(r, damage);
                        links.add(new SubjectLink(sa("s" + s), 1, observed("namespace:a", bad ? Standing.UNKNOWN : Standing.QUALIFIED, Age.FRESH,
                                bad ? "evidence-stale" : "cross-consistency-scope"), current("namespace:a")));
                    }
                }
                w.bindings.add(new Binding(World.binding("" + i), "a", "" + i, o.current() ? t.role[i] : ROLES[r.nextInt(3)], really.size(), links, o));
            }
        }
        Observed g = seen(r, damage, "subtree:ou=x", true);
        if (g != null) {
            w.groups.add(new Group(group("g"), "Admins", g));
        }
        for (Coverage c : List.copyOf(w.coverage)) {
            if (hit(r, damage)) {
                w.spoil(c.source(), c.type(), r.nextBoolean(), "coverage-partial");
            }
        }
        // What a damaged reading does not find is not absent; the coverage must say so, as the projection does.
        if (damage > 0) {
            for (Observed o : lost(w, t)) {
                w.coverage.replaceAll(c -> !c.partition().equals(o.partition()) ? c
                        : new Coverage(c.source(), c.partition(), c.type(), c.runId(), codes("coverage-partial"), codes()));
            }
        }
        boolean[] weak = new boolean[OBJECTS];
        for (int i = 0; i < OBJECTS; i++) {
            weak[i] = hit(r, damage);
        }
        w.memberships = World.answering((p, x) -> {
            int i = Integer.parseInt(p.nativeId());
            return weak[i] ? World.unknownMembership(p, x)
                    : World.membership(p, x, t.member[i] ? Applicability.CONTEMPORARY : null);
        }, x -> IntStream.range(0, OBJECTS).filter(i -> t.member[i] && t.enabled[i] != null).mapToObj(i -> user("" + i)).toList());
        return w.shuffled(r.nextLong());
    }

    private static boolean hit(Random r, int damage) {
        return damage > 0 && r.nextInt(damage) == 0;
    }

    private static Observed seen(Random r, int damage, String partition, boolean exists) {
        if (!hit(r, damage)) {
            return exists ? current(partition) : observed(partition, Standing.NOT_OBSERVED, Age.STALE);
        }
        return switch (r.nextInt(5)) {
            case 0 -> null;
            case 1 -> observed(partition, Standing.QUALIFIED, Age.FRESH, "cross-consistency-scope");
            case 2 -> observed(partition, Standing.UNKNOWN, Age.STALE, "evidence-stale");
            case 3 -> observed(partition, Standing.OUT_OF_SCOPE, Age.UNDETERMINED);
            default -> observed(partition, Standing.NOT_OBSERVED, Age.UNDETERMINED);
        };
    }

    /** The objects that exist and that the observation calls not observed. */
    private static List<Observed> lost(World w, Truth t) {
        List<Observed> out = new ArrayList<>();
        w.accounts.stream().filter(a -> t.enabled[Integer.parseInt(a.ref().nativeId())] != null).map(Account::observed).forEach(out::add);
        w.nonHumans.stream().filter(n -> t.robot[Integer.parseInt(n.ref().nativeId())]).map(NonHuman::observed).forEach(out::add);
        w.bindings.stream().filter(b -> t.role[Integer.parseInt(b.ref().nativeId())] != null).map(Binding::observed).forEach(out::add);
        w.groups.stream().map(Group::observed).forEach(out::add);
        return out.stream().filter(o -> o.standing() == Standing.NOT_OBSERVED).toList();
    }

    @Test
    void withFullEvidenceTheRulesGiveTheTruth() {
        Map<Outcome, Integer> seen = new EnumMap<>(Outcome.class);
        for (int seed = 0; seed < WORLDS; seed++) {
            Random r = new Random(seed);
            Truth t = new Truth(r);
            Desired d = new Desired(r, t);
            Evaluation e = observe(t, d, r, 0).evaluate();
            Map<FindingKey, Outcome> got = outcomes(e);
            assertThat(got).as("seed " + seed).isEqualTo(answers(t, d));
            assertThat(World.findings(e, Rule.G05)).as("seed " + seed).isEmpty();
            got.values().forEach(o -> seen.merge(o, 1, Integer::sum));
        }
        assertThat(seen.keySet()).containsExactlyInAnyOrder(Outcome.VIOLATION, Outcome.COMPLIANT, Outcome.ABSENT);
        assertThat(seen.values()).allMatch(n -> n > WORLDS);
    }

    /**
     * A document without the parts of G06 and G07 means what it meant before them: the digest of everything that 5,000
     * companies were told, computed with the build of FR-028 (e2ea5521), which had five rules.
     */
    @Test
    void withoutTheNewPartsNothingChanges() {
        Canonical all = new Canonical("test");
        for (int seed = 0; seed < 5000; seed++) {
            Random r = new Random(seed);
            Truth t = new Truth(r);
            Evaluation e = observe(t, new Desired(r, t), r, seed % 3 == 0 ? 0 : 2 + r.nextInt(12)).evaluate();
            all.value(e.rulesVersion()).value(e.declarationsDigest());
            for (Assessment a : e.assessments()) {
                all.value(a.key()).value(a.outcome()).value(a.reasons()).value(a.evidence()).value(a.coverage());
            }
            for (Finding f : e.findings()) {
                all.value(f.key()).value(f.severity()).value(f.condition()).value(f.evidence()).value(f.coverage()).value(f.qualifications())
                        .value(f.detail() instanceof Finding.MemberNotAdmitted m ? m.answer().contentDigest() : f.detail());
            }
        }
        assertThat(all.hex()).isEqualTo("09fe3c8b5963774b0752cab38d78cff72927042db8153c15c151cf4aefb5734a");
    }

    @Test
    void damagedEvidenceNeverGivesAFalseAnswer() {
        int undecided = 0;
        int decided = 0;
        for (int seed = 0; seed < WORLDS; seed++) {
            Random r = new Random(seed);
            Truth t = new Truth(r);
            Desired d = new Desired(r, t);
            Map<FindingKey, Outcome> truth = answers(t, d);
            Evaluation e = observe(t, d, r, 2 + r.nextInt(12)).evaluate();
            for (Map.Entry<FindingKey, Outcome> a : outcomes(e).entrySet()) {
                if (a.getValue() == Outcome.NOT_EVALUABLE) {
                    undecided++;
                } else if (truth.containsKey(a.getKey())) {
                    decided++;
                    assertThat(a.getValue()).as("seed " + seed + " " + a.getKey()).isEqualTo(truth.get(a.getKey()));
                } else {
                    throw new AssertionError("an answer about nothing: " + a);
                }
            }
        }
        // Both must happen, or the property would hold for nothing.
        assertThat(undecided).isGreaterThan(WORLDS);
        assertThat(decided).isGreaterThan(WORLDS);
    }

    @Test
    void whatIsNotDecidedIsAlwaysReported() {
        for (int seed = 0; seed < WORLDS; seed++) {
            Random r = new Random(seed);
            Truth t = new Truth(r);
            Evaluation e = observe(t, new Desired(r, t), r, 4).evaluate();
            Set<String> reported = new TreeSet<>();
            World.findings(e, Rule.G05).forEach(f -> reported.add(f.object().source() + f.object().nativeId()));
            for (Assessment a : e.assessments()) {
                if (a.rule() != Rule.G05 && a.outcome() == Outcome.NOT_EVALUABLE) {
                    assertThat(reported).as("seed " + seed).contains(a.object().source() + a.rule());
                    assertThat(a.reasons()).isNotEmpty();
                }
            }
        }
    }

    @Test
    void theOrderOfTheFactsDoesNotMatter() {
        for (int seed = 0; seed < WORLDS; seed++) {
            Random r = new Random(seed);
            Truth t = new Truth(r);
            World w = observe(t, new Desired(r, t), r, 5);
            Evaluation first = w.evaluate();
            assertThat(w.shuffled(~seed).evaluate()).as("seed " + seed).isEqualTo(first);
            assertThat(first.findings()).extracting(Finding::key).doesNotHaveDuplicates();
            assertThat(first.assessments()).extracting(Assessment::key).doesNotHaveDuplicates();
        }
    }

    @Test
    void aFindingNeverClosesAgainstTheTruth() {
        Map<Change, Integer> seen = new EnumMap<>(Change.class);
        for (int seed = 0; seed < WORLDS; seed++) {
            Random r = new Random(seed);
            Truth before = new Truth(r);
            Desired d = new Desired(r, before);
            Evaluation first = observe(before, d, r, 0).evaluate();
            List<Comparison.Open> open = first.findings().stream().map(Comparison.Open::of).toList();
            Truth after = r.nextInt(3) == 0 ? before : new Truth(r);
            Map<FindingKey, Outcome> truth = answers(after, d);
            for (Comparison.Transition c : Comparison.compare(World.NOW, open, observe(after, d, r, r.nextInt(6)).evaluate())) {
                seen.merge(c.change(), 1, Integer::sum);
                if (c.key().rule() == Rule.G05) {
                    continue;
                }
                Outcome now = truth.get(c.key());
                String what = "seed " + seed + " " + c;
                switch (c.change()) {
                    case CLOSED_COMPLIANT -> assertThat(now).as(what).isEqualTo(Outcome.COMPLIANT);
                    case CLOSED_ABSENT -> assertThat(now).as(what).isEqualTo(Outcome.ABSENT);
                    case NEW, CHANGED, UNCHANGED -> assertThat(now).as(what).isEqualTo(Outcome.VIOLATION);
                    case NOT_VERIFIABLE -> { }
                }
            }
        }
        assertThat(seen.keySet()).containsExactlyInAnyOrder(Change.values());
    }

    /**
     * What a document without {@code desiredClusters} means, over 5,000 generated enterprises: its digest, every assessment, and
     * every finding with its evidence. The value was computed by the rules as they were before that part existed (e2ea5521).
     */
    @Test
    void aDocumentWithoutDesiredClustersMeansWhatItAlwaysMeant() throws Exception {
        java.security.MessageDigest all = java.security.MessageDigest.getInstance("SHA-256");
        for (int seed = 0; seed < 5000; seed++) {
            Random r = new Random(seed);
            Truth t = new Truth(r);
            Evaluation e = observe(t, new Desired(r, t), r, seed % 4 == 0 ? 0 : 2 + r.nextInt(12)).evaluate();
            StringBuilder text = new StringBuilder(e.declarationsDigest()).append(e.rulesVersion());
            e.assessments().forEach(text::append);
            for (Finding f : e.findings()) {
                text.append(f.key()).append(f.severity()).append(f.object()).append(f.condition()).append(f.evidence()).append(f.coverage())
                        .append(f.qualifications()).append(f.acceptance())
                        .append(f.detail() instanceof Finding.MemberNotAdmitted m ? m.group() + m.answer().contentDigest() : f.detail());
            }
            all.update(text.toString().getBytes(java.nio.charset.StandardCharsets.UTF_8));
        }
        assertThat(java.util.HexFormat.of().formatHex(all.digest())).isEqualTo("aa1fc6d9a96cf0d04cdfb7282a462484c82e3a418e4c3677f9b711e7776d2722");
    }

    private static Map<FindingKey, Outcome> outcomes(Evaluation e) {
        Map<FindingKey, Outcome> out = new HashMap<>();
        e.assessments().stream().filter(a -> a.rule() != Rule.G05).forEach(a -> out.put(a.key(), a.outcome()));
        return out;
    }
}
