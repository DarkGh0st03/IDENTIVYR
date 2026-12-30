package io.identivyr.access.postgresql;

import static org.assertj.core.api.Assertions.assertThat;

import io.identivyr.access.EntityRef;
import io.identivyr.access.Work;
import io.identivyr.access.postgresql.PostgresqlStepChains.Answer;
import io.identivyr.access.postgresql.PostgresqlStepChains.Line;
import io.identivyr.observation.projection.Projection.Applicability;
import io.identivyr.observation.projection.Projection.EntryResult;
import io.identivyr.observation.projection.ProjectionEvidence.EntryKey;
import io.identivyr.observation.projection.ProjectionEvidence.Kind;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Random;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.stream.IntStream;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/**
 * The chains of statements against a search written from the rules of the server and not from {@link RoleStep}: it keeps the memberships
 * as they become, statement after statement, and looks for every role that the session can be, one statement at a time.
 */
class PostgresqlStepChainsPropertiesTest {

    private static final long SEED = PostgresqlPropertiesTest.SEED + 48;
    private static final List<String> ROLES = IntStream.range(20000, 20009).mapToObj(String::valueOf).toList();
    private static final Map<String, Integer> SEEN = new TreeMap<>();

    private record Member(String member, String role, String options) {
    }

    private record Cluster(List<Member> members, Set<String> superusers) {

        Set<String> closure(String from, char option) {
            Set<String> out = new HashSet<>(Set.of(from));
            Deque<String> todo = new ArrayDeque<>(out);
            while (!todo.isEmpty()) {
                String r = todo.poll();
                members.stream().filter(m -> m.member().equals(r) && m.options().indexOf(option) >= 0 && out.add(m.role())).forEach(m -> todo.add(m.role()));
            }
            return out;
        }

        PgWorld world() {
            PgWorld w = PgWorld.cluster();
            ROLES.forEach(r -> w.role(r).fact("pg.role " + r, "superuser", "" + superusers.contains(r)));
            members.forEach(m -> w.member(m.member(), m.role(), m.options()));
            return w;
        }
    }

    /** Upwards only, because the server refuses circles; deep enough that chains of several steps occur. */
    private static Cluster cluster(Random r) {
        List<Member> members = new ArrayList<>();
        for (int i = 0; i < ROLES.size(); i++) {
            for (int j = i + 1; j < Math.min(ROLES.size(), i + 4); j++) {
                if (r.nextInt(10) < 4) {
                    String options = (r.nextInt(10) < 3 ? "i" : "") + (r.nextInt(10) < 3 ? "s" : "") + (r.nextInt(10) < 4 ? "a" : "");
                    members.add(new Member(ROLES.get(i), ROLES.get(j), options));
                }
            }
        }
        Set<String> superusers = new HashSet<>();
        ROLES.subList(1, ROLES.size()).stream().filter(x -> r.nextInt(20) == 0).forEach(superusers::add);
        return new Cluster(members, superusers);
    }

    /**
     * Breadth first over the role of the moment. From there: every role with a way of SET; and every role that it, or one it inherits,
     * administers and that is no superuser.
     */
    private static Map<String, Integer> search(Cluster c, String start, boolean switchesOnly) {
        Map<String, Integer> out = new HashMap<>(Map.of(start, 0));
        Deque<String> todo = new ArrayDeque<>(List.of(start));
        while (!todo.isEmpty()) {
            String now = todo.poll();
            if (c.superusers().contains(now) || out.get(now) == PostgresqlStepChains.MAX_LENGTH) {
                continue;
            }
            Set<String> to = c.closure(now, 's');
            if (!switchesOnly) {
                Set<String> acts = c.closure(now, 'i');
                c.members().stream().filter(m -> acts.contains(m.member()) && m.options().contains("a") && !c.superusers().contains(m.role()))
                        .forEach(m -> to.add(m.role()));
            }
            to.stream().filter(x -> out.putIfAbsent(x, out.get(now) + 1) == null).sorted().forEach(todo::add);
        }
        out.remove(start);
        return out;
    }

    private static Answer ask(PostgresqlFacts facts, String role) {
        return new PostgresqlStepChains().of(new EntityRef(PgWorld.SOURCE, PostgresqlFacts.ROLE, role), facts, Work.unlimited());
    }

    private static Map<String, Integer> written(Answer a) {
        Map<String, Integer> out = new HashMap<>();
        a.lines().forEach(l -> assertThat(out.put(l.role(), l.length())).as("one line for each role").isNull());
        return out;
    }

    /** Runs the chain of each line, statement by statement, on memberships that change as the server would change them. */
    private static void runs(Cluster c, Answer a, String start) {
        for (int i = 0; i < a.lines().size(); i++) {
            List<Line> chain = new ArrayList<>();
            for (int at = i; at >= 0; at = a.lines().get(at).before()) {
                assertThat(a.lines().get(at).before()).isLessThan(at);
                chain.addFirst(a.lines().get(at));
            }
            assertThat(chain).hasSize(a.lines().get(i).length());
            List<Member> members = new ArrayList<>(c.members());
            String now = start;
            for (Line l : chain) {
                Cluster then = new Cluster(members, c.superusers());
                assertThat(l.by()).isEqualTo(now);
                assertThat(l.enabling().getFirst().from().nativeId()).isEqualTo(now);
                assertThat(l.enabling().getLast().to().nativeId()).isEqualTo(l.role());
                assertThat(l.open()).isNotEmpty();
                if (l.step().equals(PostgresqlStepChains.ADMIN_SELF_GRANT)) {
                    Set<String> acts = then.closure(now, 'i');
                    assertThat(members).anyMatch(m -> acts.contains(m.member()) && m.role().equals(l.role()) && m.options().contains("a"));
                    members = new ArrayList<>(members);
                    members.add(new Member(now, l.role(), "is"));
                }
                // The switch is allowed to the role of the session, not to the one of the moment.
                assertThat(new Cluster(members, c.superusers()).closure(start, 's')).contains(l.role());
                now = l.role();
            }
        }
    }

    private static void count(String what, long n) {
        SEEN.merge(what, (int) n, Integer::sum);
    }

    @Test
    @DisplayName("Where everything is observed, the lines are the roles that a search by statements reaches, and every chain runs")
    void completeObservation() {
        Random r = new Random(SEED);
        int wrong = 0;
        for (int i = 0; i < 1_500; i++) {
            Cluster c = cluster(r);
            PostgresqlFacts facts = c.world().facts();
            for (String start : ROLES.subList(0, 5)) {
                Answer a = ask(facts, start);
                if (c.superusers().contains(start)) {
                    assertThat(a.superuser()).isTrue();
                    assertThat(a.lines()).isEmpty();
                    assertThat(a.complete()).isFalse();
                    continue;
                }
                Map<String, Integer> expected = search(c, start, false);
                assertThat(written(a)).as("cluster %s, %s", i, start).isEqualTo(expected);
                assertThat(a.undecided()).isEmpty();
                assertThat(a.reachesSuperuser()).isEqualTo(expected.keySet().stream().anyMatch(c.superusers()::contains));
                boolean cut = expected.entrySet().stream().anyMatch(e -> e.getValue() == PostgresqlStepChains.MAX_LENGTH && !c.superusers().contains(e.getKey()));
                assertThat(a.complete()).as("%s", a.why()).isEqualTo(!a.reachesSuperuser() && !cut);
                runs(c, a, start);
                wrong += written(a).equals(search(c, start, true)) ? 0 : 1;
                count("subjects, everything observed", 1);
                expected.values().forEach(n -> count("roles at length " + n, 1));
                count("subjects that reach a superuser", a.reachesSuperuser() ? 1 : 0);
            }
        }
        count("differences without the grants to oneself", wrong);
        assertThat(wrong).isPositive();
        assertThat(SEEN.keySet()).contains("roles at length 3", "roles at length 4");
        assertThat(SEEN.get("subjects that reach a superuser")).isPositive();
    }

    @Test
    @DisplayName("Where something is not observed, no line is invented and every step in doubt is said")
    void incompleteObservation() {
        Random r = new Random(SEED + 1);
        int lost = 0;
        for (int i = 0; i < 1_000; i++) {
            Cluster truth = cluster(r);
            boolean partial = r.nextInt(3) == 0;
            Set<Member> hidden = new HashSet<>();
            Set<Member> doubtful = new HashSet<>();
            List<Member> seen = truth.members().stream().filter(m -> !partial || r.nextInt(4) > 0 || !hidden.add(m)).toList();
            PgWorld w = new Cluster(seen, truth.superusers()).world();
            if (partial) {
                w.cover(new EntryKey(PgWorld.CLUSTER, Kind.OBJECT, "pg.membership"), EntryResult.PARTIAL);
            }
            for (int m = 0; m < seen.size(); m++) {
                int x = r.nextInt(16);
                if (x == 0) {
                    w.state("pg.membership " + (901 + m), Applicability.UNKNOWN);
                } else if (x == 1) {
                    w.fact("pg.membership " + (901 + m), List.of("inherit_option", "set_option", "admin_option").get(r.nextInt(3)), null);
                } else if (x == 2) {
                    w.state("pg.membership " + (901 + m), Applicability.UNCERTAIN);
                }
                if (x < 2) {
                    doubtful.add(seen.get(m));
                }
            }
            for (String start : ROLES.subList(0, 5)) {
                if (truth.superusers().contains(start)) {
                    continue;
                }
                Answer a = ask(w.facts(), start);
                Map<String, Integer> really = search(truth, start, false);
                assertThat(written(a).keySet()).as("cluster %s, %s: a role that is not reached", i, start).isSubsetOf(really.keySet());
                runs(truth, a, start);
                // At least what follows from what is certain, and nowhere longer.
                Cluster certain = new Cluster(seen.stream().filter(m -> !doubtful.contains(m)).toList(), truth.superusers());
                search(certain, start, false).forEach((role, length) -> assertThat(written(a).get(role)).as("%s, %s", start, role).isLessThanOrEqualTo(length));
                boolean missing = !written(a).keySet().containsAll(really.keySet());
                assertThat(missing && a.complete()).as("cluster %s, %s: %s", i, start, a).isFalse();
                if (missing && !partial) {
                    Set<String> reached = new TreeSet<>(written(a).keySet());
                    reached.add(start);
                    // Whatever is missing begins with a step in doubt of somebody who is reached.
                    assertThat(a.undecided().stream().anyMatch(d -> d.role() == null || really.containsKey(d.role()) && !reached.contains(d.role()))
                            || a.why().stream().anyMatch(x -> x.code().equals("chain-max-length"))).as("cluster %s, %s: %s", i, start, a).isTrue();
                }
                assertThat(a.complete()).isEqualTo(a.why().isEmpty());
                lost += missing ? 1 : 0;
                count("subjects, something not observed", 1);
                count("steps in doubt", a.undecided().size());
            }
        }
        count("subjects that really reach more than is written", lost);
        assertThat(lost).as("nothing was ever hidden: the test checks nothing").isPositive();
    }

    @AfterAll
    static void report() throws IOException {
        StringBuilder out = new StringBuilder("# Chains of statements in PostgreSQL against a search by hand (FR-048)\n\nSeed: " + SEED + "\n\n| What | How many |\n| --- | --- |\n");
        SEEN.forEach((k, v) -> out.append("| ").append(k).append(" | ").append(v).append(" |\n"));
        Files.writeString(Path.of("target", "postgresql-step-chains.md"), out.toString());
    }
}
