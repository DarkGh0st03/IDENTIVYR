package io.identivyr.access.postgresql;

import io.identivyr.access.AccessResult.Outcome;
import io.identivyr.access.EntityRef;
import io.identivyr.access.Reason;
import io.identivyr.access.Work;
import io.identivyr.access.postgresql.PostgresqlDifferential.Observed;
import io.identivyr.access.postgresql.PostgresqlDifferential.Question;
import io.identivyr.access.postgresql.PostgresqlDifferential.Role;
import io.identivyr.access.postgresql.PostgresqlDifferential.Sample;
import io.identivyr.access.postgresql.PostgresqlDifferential.Server;
import io.identivyr.access.postgresql.PostgresqlReachPropertiesTest.Said;
import io.identivyr.access.postgresql.PostgresqlRequest.Target;
import io.identivyr.observation.projection.Projection.ObjectState;
import java.nio.file.Files;
import java.nio.file.Path;
import java.sql.Connection;
import java.sql.SQLException;
import java.sql.Savepoint;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Random;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;

import static io.identivyr.access.postgresql.PostgresqlDifferential.DISCOVERY;
import static io.identivyr.access.postgresql.PostgresqlDifferential.PREFIX;
import static io.identivyr.access.postgresql.PostgresqlDifferential.column;
import static io.identivyr.access.postgresql.PostgresqlDifferential.count;
import static io.identivyr.access.postgresql.PostgresqlDifferential.discover;
import static io.identivyr.access.postgresql.PostgresqlDifferential.one;
import static io.identivyr.access.postgresql.PostgresqlDifferential.run;
import static io.identivyr.access.postgresql.PostgresqlDifferential.wrong;

/**
 * Compares two lists with real servers (ADR-056): what a role reaches (FR-049), with {@code has_*_privilege} of every privilege on every
 * object; and which roles it could become step by step (FR-048), with the statements themselves, each made by the role that the ones before
 * it lead to. Every step is rolled back.
 *
 * <p>With the environment variable {@code IDV_PG_DROP_A_LINE} the last line of every list is taken away first, and the comparison has to fail.
 */
final class PostgresqlLists {

    private static final boolean DROP_A_LINE = System.getenv("IDV_PG_DROP_A_LINE") != null;
    private static final String DATABASE_OWNER = "6171";
    private static final int ROLES = 9;
    private static final int WALKS = 60;

    private PostgresqlLists() {
    }

    private interface One {
        void sample(Server server, long seed, String name) throws Exception;
    }

    static void reach(List<Server> servers, Path fixtures, long seed, int samples, Path report) throws Exception {
        PostgresqlDifferential.realRequests(fixtures);
        each(servers, seed, samples, report, PostgresqlLists::reach);
    }

    static void chains(List<Server> servers, long seed, int samples, Path report) throws Exception {
        for (Server s : servers) {
            byHand(s);
            PostgresqlDifferential.clean(s);
        }
        each(servers, seed, samples, report, PostgresqlLists::chains);
    }

    private static void each(List<Server> servers, long seed, int samples, Path report, One one) throws Exception {
        List<Future<?>> all = new ArrayList<>();
        try (ExecutorService each = Executors.newFixedThreadPool(servers.size())) {
            for (Server s : servers) {
                all.add(each.submit(() -> {
                    for (int i = 0; i < samples; i++) {
                        one.sample(s, seed * 1_000_003 + i * 31L + s.version(), seed + "/" + i + "/" + s.version());
                        PostgresqlDifferential.clean(s);
                        count("samples");
                    }
                    return null;
                }));
            }
        }
        for (Future<?> f : all) {
            f.get();
        }
        List<String> out = new ArrayList<>(List.of("seed\t" + seed, "servers\t" + servers.stream().map(s -> "" + s.version()).toList(), "samples\t" + samples + " on each server"));
        PostgresqlDifferential.COUNTS.forEach((k, v) -> out.add(k + "\t" + v));
        out.addAll(PostgresqlDifferential.WRONG.stream().map(w -> "WRONG\t" + w).toList());
        Files.write(report, out);
        out.forEach(System.out::println);
    }

    // --- What a role reaches ------------------------------------------------------------------------------------------

    private static void reach(Server server, long seed, String name) throws Exception {
        Sample sample = new Sample(server, seed);
        sample.create();
        Observed observed = discover(server, "pg", sample.databases, sample.schemas);
        PgWorld world = observed.world();
        List<Question> questions = sample.questions().stream().filter(q -> q.thing().target() != Target.ROLE && q.thing().column() < 3 && sample.exists(q)
                && !(q.thing().target() == Target.COLUMN && "sequence".equals(q.thing().kind()))).toList();
        Map<Question, Boolean> oracle = sample.oracle(questions);
        Map<String, ObjectState> states = new HashMap<>();
        world.objects.values().forEach(o -> states.put(o.type() + "/" + o.nativeId(), o));
        for (Role role : sample.roles) {
            PostgresqlReach.Answer whole = dropped(PostgresqlReachPropertiesTest.list(world, role.oid(), null));
            count("lists");
            count("lists of a role that is " + (Boolean.TRUE.equals(whole.superuser()) ? "a superuser" : "none"));
            if (whole.complete() && (sample.noConnect != null || Boolean.TRUE.equals(whole.superuser()))) {
                wrong(name + " complete, although a database could not be read or the role is a superuser: " + role);
            }
            count("lists that are " + (whole.complete() ? "complete" : "not complete: " + whole.why().stream().map(Reason::code).distinct().sorted().toList()));
            Map<String, PostgresqlReach.Answer> within = new TreeMap<>();
            int held = 0;
            for (Question q : questions) {
                if (!q.role().equals(role)) {
                    continue;
                }
                PostgresqlRequest request = q.thing().asking(q.privilege());
                ObjectState state = states.get((q.thing().target() == Target.COLUMN ? PostgresqlFacts.RELATION : q.query("pg").resource().ref().type()) + "/" + request.object());
                if (state == null) {
                    boolean covered = !q.thing().database().equals(sample.noConnect)
                            && (q.thing().target() == Target.SCHEMA || sample.schemas.contains(q.thing().database() + "." + q.thing().schema()));
                    count("about an object that discovery was not told to read, or could not");
                    if (covered) {
                        wrong(name + " an object was not read: " + q);
                    }
                    continue;
                }
                held += judge(name + " whole", q, PostgresqlReachPropertiesTest.said(whole, state, request), oracle.get(q), sample.noConnect != null);
                if (PostgresqlReach.isBoundary(state.partition())) {
                    PostgresqlReach.Answer part = within.computeIfAbsent(state.partition(), p -> dropped(PostgresqlReachPropertiesTest.list(world, role.oid(), p)));
                    judge(name + " within " + state.partition(), q, PostgresqlReachPropertiesTest.said(part, state, request), oracle.get(q), sample.noConnect != null);
                }
            }
            times("privileges held, by the server", held);
            // Nothing is listed that nobody asked about: every line is of an object of the sample, or of the schemas that are always there.
            whole.lines().stream().filter(l -> !states.containsKey(l.object().type() + "/" + l.object().nativeId())).forEach(l -> wrong(name + " a line of an unknown object: " + l));
        }
    }

    private static void times(String what, int n) {
        for (int i = 0; i < n; i++) {
            count(what);
        }
    }

    private static PostgresqlReach.Answer dropped(PostgresqlReach.Answer a) {
        return !DROP_A_LINE || a.lines().isEmpty() ? a : new PostgresqlReach.Answer(a.role(), a.observed(), a.superuser(), a.within(), a.complete(), a.why(),
                a.everywhere(), a.lines().subList(0, a.lines().size() - 1), a.partitions(), a.otherRoles());
    }

    /** Silence is a "no" only where the partition leaves nothing open. */
    private static int judge(String name, Question q, Said s, Boolean server, boolean unread) {
        count("decisions compared");
        if (server == null) {
            wrong(name + " the server does not know what was asked: " + q);
        } else if (s.outcome() == Outcome.UNKNOWN || s.open()) {
            count("not decided: " + s.reasons().stream().map(Reason::code).distinct().sorted().toList());
            if (!unread) {
                wrong(name + " unexplained doubt: " + q + " " + s.reasons());
            }
        } else {
            count("decided: " + q.thing().target() + (s.held() != null ? " on a line" : s.outcome() == Outcome.CONFIRMED ? " by what holds everywhere" : " by silence"));
            if (server != (s.outcome() == Outcome.CONFIRMED)) {
                wrong(name + " DISAGREEMENT: " + q + " list " + s + ", server " + server);
            }
        }
        return Boolean.TRUE.equals(server) ? 1 : 0;
    }

    // --- Chains of steps ----------------------------------------------------------------------------------------------

    /** One step: the statements of the role that takes it, and the role that it leads to. */
    private record Move(String by, String to, boolean grant) {
        List<String> statements(Map<String, String> names) {
            String set = "SET LOCAL ROLE " + names.get(to);
            return grant ? List.of("GRANT " + names.get(to) + " TO " + names.get(by) + " WITH INHERIT TRUE, SET TRUE", set) : List.of(set);
        }
    }

    private static void chains(Server server, long seed, String name) throws Exception {
        Random r = new Random(seed);
        try (Connection c = server.superuser("postgres")) {
            run(c, "CREATE ROLE " + DISCOVERY + " LOGIN NOINHERIT");
            for (int i = 0; i < ROLES; i++) {
                run(c, "CREATE ROLE " + PREFIX + "r" + i + (r.nextInt(3) == 0 ? " LOGIN" : "") + (r.nextInt(4) == 0 ? " NOINHERIT" : "") + (r.nextInt(14) == 0 ? " SUPERUSER" : ""));
            }
            double set = r.nextDouble();
            double dense = .1 + .25 * r.nextDouble();
            for (int i = 0; i < ROLES; i++) {
                for (int j = i + 1; j < ROLES; j++) {
                    if (r.nextDouble() < dense || j == i + 1 && r.nextDouble() < .5) {
                        run(c, "GRANT " + PREFIX + "r" + j + " TO " + PREFIX + "r" + i + " WITH INHERIT " + (r.nextInt(3) == 0) + ", SET " + (r.nextDouble() < set) + ", ADMIN "
                                + (r.nextInt(5) < 3));
                    }
                }
                if (r.nextInt(8) == 0) {
                    run(c, "GRANT pg_monitor TO " + PREFIX + "r" + i + " WITH INHERIT " + r.nextBoolean() + ", SET " + r.nextBoolean() + ", ADMIN " + r.nextBoolean());
                }
            }
            run(c, "CREATE DATABASE " + PREFIX + "a OWNER " + PREFIX + "r" + r.nextInt(ROLES));
        }
        compare(server, name, r);
    }

    /** Eight roles of which each administers the next and can become none, so that every step is a grant: one more than a chain may have. */
    private static void byHand(Server server) throws Exception {
        try (Connection c = server.superuser("postgres")) {
            run(c, "CREATE ROLE " + DISCOVERY + " LOGIN NOINHERIT");
            for (int i = 0; i < 8; i++) {
                run(c, "CREATE ROLE " + PREFIX + "r" + i);
            }
            for (int i = 0; i < 7; i++) {
                run(c, "GRANT " + PREFIX + "r" + (i + 1) + " TO " + PREFIX + "r" + i + " WITH INHERIT FALSE, SET FALSE, ADMIN TRUE");
            }
            run(c, "CREATE DATABASE " + PREFIX + "a");
        }
        Map<Integer, Integer> lengths = compare(server, "by hand/" + server.version(), new Random(1));
        if (lengths.getOrDefault(6, 0) != 2) { // From the first role and from the second.
            wrong("by hand/" + server.version() + " chains of six steps: " + lengths);
        }
    }

    private static Map<Integer, Integer> compare(Server server, String name, Random r) throws Exception {
        PostgresqlFacts facts = discover(server, "pg", List.of(PREFIX + "a"), List.of(PREFIX + "a.public")).world().facts();
        Map<Integer, Integer> lengths = new TreeMap<>();
        try (Connection c = server.superuser(PREFIX + "a")) {
            Map<String, String> names = new LinkedHashMap<>();
            column(c, "SELECT oid || ' ' || rolname FROM pg_roles ORDER BY oid").forEach(x -> names.put(x.split(" ")[0], x.split(" ")[1]));
            Set<String> superusers = new TreeSet<>(column(c, "SELECT oid FROM pg_roles WHERE rolsuper"));
            Set<String> login = new TreeSet<>(column(c, "SELECT oid FROM pg_roles WHERE rolcanlogin"));
            c.setAutoCommit(false);
            for (String start : names.keySet()) {
                PostgresqlStepChains.Answer a = new PostgresqlStepChains().of(new EntityRef("pg", PostgresqlFacts.ROLE, start), facts, Work.unlimited());
                List<PostgresqlStepChains.Line> lines = DROP_A_LINE && !a.lines().isEmpty() ? a.lines().subList(0, a.lines().size() - 1) : a.lines();
                count("roles asked about");
                String who = name + " " + names.get(start);
                if (!a.undecided().isEmpty() || a.superuser() == null || a.superuser() != superusers.contains(start) || a.canLogin() != login.contains(start)) {
                    wrong(who + " is not as the server says: " + a);
                }
                if (superusers.contains(start)) {
                    count("superusers, of which nothing is listed");
                    if (!lines.isEmpty() || a.complete()) {
                        wrong(who + " is a superuser, and has " + lines);
                    }
                    continue;
                }
                Map<String, Integer> found = explore(c, names, superusers, start);
                Map<String, Integer> listed = new TreeMap<>();
                lines.forEach(l -> listed.put(l.role(), l.length()));
                if (!listed.equals(found)) {
                    wrong(who + " DISAGREEMENT: list " + listed + ", server " + found);
                }
                boolean cut = found.entrySet().stream().anyMatch(e -> e.getValue() == PostgresqlStepChains.MAX_LENGTH && !superusers.contains(e.getKey()));
                boolean above = found.keySet().stream().anyMatch(superusers::contains);
                if (a.complete() == (cut || above) || a.reachesSuperuser() != above) {
                    wrong(who + " complete is " + a.complete() + ", where the last step " + (cut ? "leads on" : "was not needed") + " and a superuser is " + (above ? "" : "not ") + "reached");
                }
                count(above ? "roles that lead to a superuser" : "roles that lead to none");
                for (int i = 0; i < lines.size(); i++) {
                    made(c, names, who, start, lines, i);
                    lengths.merge(lines.get(i).length(), 1, Integer::sum);
                    count("chains of " + lines.get(i).length() + " steps made, from a role that " + (a.canLogin() ? "logs in" : "does not log in"));
                }
                walks(c, names, superusers, who, start, listed.keySet(), cut, r);
            }
            c.rollback();
            c.setAutoCommit(true);
        }
        return lengths;
    }

    private static boolean attempt(Connection c, String sql) throws SQLException {
        Savepoint before = c.setSavepoint();
        try {
            run(c, sql);
            return true;
        } catch (SQLException x) {
            if (!x.getSQLState().equals("42501") && !x.getSQLState().equals("0LP01") && !x.getMessage().contains("pg_database_owner\" cannot have explicit members")) {
                throw x;
            }
            c.rollback(before);
            return false;
        } finally {
            c.releaseSavepoint(before);
        }
    }

    /** Tries every step of every role that is reached, from the nearest on: how many steps the server lets it take to each. */
    private static Map<String, Integer> explore(Connection c, Map<String, String> names, Set<String> superusers, String start) throws SQLException {
        Map<String, List<Move>> chains = new LinkedHashMap<>();
        chains.put(start, List.of());
        ArrayDeque<String> next = new ArrayDeque<>(List.of(start));
        while (!next.isEmpty()) {
            String now = next.remove();
            List<Move> chain = chains.get(now);
            if (superusers.contains(now) || chain.size() == PostgresqlStepChains.MAX_LENGTH) {
                continue;
            }
            run(c, "SET LOCAL SESSION AUTHORIZATION " + names.get(start));
            for (Move m : chain) {
                for (String s : m.statements(names)) {
                    run(c, s);
                }
            }
            for (String to : names.keySet()) {
                if (chains.containsKey(to) || to.equals(DATABASE_OWNER)) { // Whoever switches to it has what the owner of the database has.
                    continue;
                }
                for (boolean grant : new boolean[] {false, true}) {
                    count("steps tried");
                    Move m = new Move(now, to, grant);
                    Savepoint before = c.setSavepoint();
                    boolean made = true;
                    for (String s : m.statements(names)) {
                        made = made && attempt(c, s);
                    }
                    c.rollback(before);
                    if (made) {
                        List<Move> longer = new ArrayList<>(chain);
                        longer.add(m);
                        chains.put(to, longer);
                        next.add(to);
                        break;
                    }
                }
            }
            c.rollback();
        }
        Map<String, Integer> out = new TreeMap<>();
        chains.forEach((k, v) -> out.put(k, v.size()));
        out.remove(start);
        return out;
    }

    /** The statements of the line itself, one after the other, each by the role that it names. */
    private static void made(Connection c, Map<String, String> names, String who, String start, List<PostgresqlStepChains.Line> lines, int at) throws SQLException {
        List<PostgresqlStepChains.Line> chain = new ArrayList<>();
        for (int i = at; i >= 0; i = lines.get(i).before()) {
            chain.addFirst(lines.get(i));
        }
        run(c, "SET LOCAL SESSION AUTHORIZATION " + names.get(start));
        for (PostgresqlStepChains.Line l : chain) {
            String by = one(c, "SELECT current_user::regrole::oid");
            boolean made = by.equals(l.by());
            // Not one grant more than needed: where the line says so, the switch alone is refused.
            boolean grant = l.step().equals(PostgresqlStepChains.ADMIN_SELF_GRANT);
            if (grant && attempt(c, "SET LOCAL ROLE " + names.get(l.role()))) {
                made = false;
            }
            for (String s : new Move(l.by(), l.role(), grant).statements(names)) {
                made = made && attempt(c, s);
            }
            count("steps of a line, made: " + l.step());
            if (!made || !Objects.equals(one(c, "SELECT current_user::regrole::oid"), l.role())) {
                wrong(who + " a step that the server does not let it take: " + l + " in " + chain);
                break;
            }
        }
        c.rollback();
    }

    /** Statements in any order, also grants that no switch follows and switches back: they lead nowhere that is not on the list. */
    private static void walks(Connection c, Map<String, String> names, Set<String> superusers, String who, String start, Set<String> listed, boolean cut, Random r)
            throws SQLException {
        List<String> all = names.keySet().stream().filter(x -> !x.equals(DATABASE_OWNER) && (names.get(x).startsWith(PREFIX + "r") || names.get(x).equals("pg_monitor"))).toList();
        if (cut || !names.get(start).startsWith(PREFIX + "r")) {
            return;
        }
        for (int w = 0; w < WALKS; w++) {
            run(c, "SET LOCAL SESSION AUTHORIZATION " + names.get(start));
            for (int i = 0; i < 12; i++) {
                String now = one(c, "SELECT current_user::regrole::oid");
                if (!now.equals(start) && !listed.contains(now)) {
                    wrong(who + " walks to " + names.get(now) + ", which is not on the list");
                }
                if (superusers.contains(now)) {
                    break;
                }
                String to = names.get(all.get(r.nextInt(all.size())));
                boolean made = attempt(c, switch (r.nextInt(5)) {
                    case 0, 1 -> "SET LOCAL ROLE " + to;
                    case 2, 3 -> "GRANT " + to + " TO " + names.get(now) + " WITH INHERIT TRUE, SET TRUE, ADMIN FALSE";
                    default -> "SET LOCAL ROLE NONE";
                });
                count("statements at random " + (made ? "made" : "refused"));
            }
            c.rollback();
        }
    }
}
