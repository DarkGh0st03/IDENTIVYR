package io.identivyr.access.postgresql;

import static io.identivyr.access.postgresql.PostgresqlDifferential.COUNTS;
import static io.identivyr.access.postgresql.PostgresqlDifferential.PREFIX;
import static io.identivyr.access.postgresql.PostgresqlDifferential.WRONG;
import static io.identivyr.access.postgresql.PostgresqlDifferential.clean;
import static io.identivyr.access.postgresql.PostgresqlDifferential.column;
import static io.identivyr.access.postgresql.PostgresqlDifferential.count;
import static io.identivyr.access.postgresql.PostgresqlDifferential.discover;
import static io.identivyr.access.postgresql.PostgresqlDifferential.one;
import static io.identivyr.access.postgresql.PostgresqlDifferential.prefixed;
import static io.identivyr.access.postgresql.PostgresqlDifferential.run;
import static io.identivyr.access.postgresql.PostgresqlDifferential.wrong;

import io.identivyr.access.AccessQuery;
import io.identivyr.access.AccessResult;
import io.identivyr.access.AccessResult.Outcome;
import io.identivyr.access.Reason;
import io.identivyr.access.postgresql.PostgresqlDifferential.Observed;
import io.identivyr.access.postgresql.PostgresqlDifferential.Role;
import io.identivyr.access.postgresql.PostgresqlDifferential.Sample;
import io.identivyr.access.postgresql.PostgresqlDifferential.Server;
import io.identivyr.access.postgresql.PostgresqlDifferential.Thing;
import io.identivyr.access.postgresql.PostgresqlRequest.Target;
import io.identivyr.access.postgresql.RowRequest.Command;
import io.identivyr.app.core.projection.PublishedPostgresql;
import java.nio.file.Files;
import java.nio.file.Path;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.stream.Stream;

/**
 * Compares the answers about rows (M2-7) with what happens when the role logs in and runs the statement, in a transaction that
 * is rolled back. The oracle knows nothing of layers: a login is refused, or a statement is, or it finds some number of rows.
 *
 * <p>FOR DISPOSABLE SERVERS ONLY, like {@link PostgresqlDifferential}, which checks what it is given: every role can log in
 * without a password, and {@link #logins} writes the server's {@code pg_hba.conf}.
 */
final class PostgresqlRows {

    /** What happened: {@code login} and {@code privilege} are refusals, {@code policy} one of an INSERT by row security, {@code other} any other error. */
    record Happened(String what, long rows) {

        boolean done() {
            return what.equals("done");
        }
    }

    private PostgresqlRows() {
    }

    static Happened refused(SQLException e, boolean atLogin) {
        String state = String.valueOf(e.getSQLState());
        String message = String.valueOf(e.getMessage());
        if (atLogin) {
            return new Happened(message.contains("permission denied for database") ? "connect" : Set.of("28000", "28P01", "53300", "55000").contains(state)
                    ? "login" : "other " + state + " " + message, 0);
        }
        return new Happened(!state.equals("42501") ? "other " + state : message.contains("row-level security") ? "policy" : "privilege", 0);
    }

    static String statement(Command command, String relation) {
        return switch (command) {
            case READ_ROWS -> "SELECT * FROM " + relation;
            case INSERT_ROWS -> "INSERT INTO " + relation + " (id, a) VALUES (7, 7)";
            case UPDATE_ROWS -> "UPDATE " + relation + " SET id = 7, a = 7";
            case DELETE_ROWS -> "DELETE FROM " + relation;
        };
    }

    static Happened attempt(Connection c, String statement) throws SQLException {
        c.setAutoCommit(false);
        try (Statement s = c.createStatement()) {
            if (!s.execute(statement)) {
                return new Happened("done", s.getUpdateCount());
            }
            long rows = 0;
            try (ResultSet r = s.getResultSet()) {
                while (r.next()) {
                    rows++;
                }
            }
            return new Happened("done", rows);
        } catch (SQLException e) {
            return refused(e, false);
        } finally {
            c.rollback();
            c.setAutoCommit(true);
        }
    }

    // --- The cases of the preparation ---------------------------------------------------------------------------------

    static void golden(List<Server> servers, Path here, Path fixtures) throws Exception {
        List<String> out = new ArrayList<>(List.of("# Written by privileges.sh rows-golden: the cases of golden-rows.tsv, run again by the role itself on PostgreSQL "
                + String.join(", ", servers.stream().map(s -> "" + s.version()).toList()) + ". Do not edit.", "# id\ttopic\trole\trelation\tanswer\twhat"));
        for (Server server : servers) {
            if (server.version() == 16) {
                continue; // The cluster of the cases needs pg_maintain.
            }
            String db = PREFIX + "golden";
            try (Connection c = server.superuser("postgres")) {
                run(c, prefixed(Files.readString(here.resolve("golden-cluster.sql"))));
                run(c, "CREATE DATABASE " + db + " OWNER " + PREFIX + "g_dbo");
            }
            try (Connection c = server.superuser(db)) {
                run(c, prefixed(Files.readString(here.resolve("golden-objects.sql"))));
                for (String line : Files.readAllLines(here.resolve("golden-rows.tsv"))) {
                    if (line.startsWith("#")) {
                        continue;
                    }
                    String[] f = line.split("\t");
                    long all = Long.parseLong(one(c, "SELECT count(*) FROM " + f[3]));
                    Happened h;
                    try (Connection x = server.open(db, PREFIX + f[2])) {
                        h = attempt(x, statement(Command.READ_ROWS, f[3]));
                    } catch (SQLException e) {
                        h = refused(e, true);
                    }
                    String answer = !h.done() ? h.what().equals("login") ? "no-login" : h.what().equals("privilege") ? "denied" : h.what()
                            : all == 0 ? "allowed" : h.rows() == all ? "rows" : h.rows() == 0 ? "zero" : "some";
                    if (!answer.equals(f[4])) {
                        wrong(f[0] + " on " + server.version() + ": the server says " + answer);
                    }
                    if (server.version() == 18) {
                        out.add(line);
                    }
                }
            }
            clean(server);
        }
        Files.write(fixtures.resolve("golden-rows.tsv"), out);
    }

    // --- Logins -------------------------------------------------------------------------------------------------------

    /** Every refusal that the observed attributes cause, by trust and with a password, against {@link LoginEvaluator}. */
    static void logins(List<Server> servers) throws Exception {
        for (Server server : servers) {
            String original;
            String file;
            List<String> databases = List.of(PREFIX + "open", PREFIX + "none", PREFIX + "shut");
            try (Connection c = server.superuser("postgres")) {
                run(c, "CREATE ROLE " + PostgresqlDifferential.DISCOVERY + " LOGIN NOINHERIT");
                for (String superuser : List.of("", " SUPERUSER")) {
                    for (String attribute : List.of("LOGIN", "NOLOGIN", "LOGIN CONNECTION LIMIT 0", "LOGIN CONNECTION LIMIT 1", "LOGIN VALID UNTIL '2000-01-01'",
                            "LOGIN VALID UNTIL '2100-01-01'", "LOGIN VALID UNTIL 'infinity'", "LOGIN VALID UNTIL '-infinity'")) {
                        run(c, "CREATE ROLE " + PREFIX + "l" + column(c, "SELECT 1 FROM pg_roles").size() + " " + attribute + superuser + " PASSWORD 'lab'");
                    }
                }
                databases.forEach(d -> {
                    try {
                        run(c, "CREATE DATABASE " + d);
                    } catch (SQLException e) {
                        throw new IllegalStateException(e);
                    }
                });
                run(c, "ALTER DATABASE " + databases.get(1) + " CONNECTION LIMIT 0");
                run(c, "ALTER DATABASE " + databases.get(2) + " ALLOW_CONNECTIONS false");
                file = one(c, "SHOW hba_file");
                original = one(c, "SELECT pg_read_file('" + file + "')");
            }
            PostgresqlFacts facts = discover(server, "pg", List.of(databases.getFirst()), List.of(databases.getFirst() + ".public")).world().facts();
            try {
                for (LoginAssumption way : LoginAssumption.values()) {
                    hba(server, file, "host all postgres all trust\nhost all all all " + (way == LoginAssumption.PASSWORD ? "scram-sha-256" : "trust"));
                    try (Connection c = server.superuser("postgres")) {
                        for (String line : column(c, "SELECT r.rolname || ' ' || r.oid || ' ' || d.datname || ' ' || d.oid FROM pg_roles r, pg_database d WHERE r.rolname LIKE '"
                                + PREFIX + "l%' AND d.datname LIKE '" + PREFIX + "%'")) {
                            String[] f = line.split(" ");
                            login(server, facts, way, f[0], f[1], f[2], f[3]);
                        }
                    }
                }
            } finally {
                hba(server, file, original);
            }
            clean(server);
        }
        COUNTS.forEach((k, v) -> System.out.println(k + "\t" + v));
    }

    private static void login(Server server, PostgresqlFacts facts, LoginAssumption way, String role, String oid, String database, String databaseOid) {
        String happened = "done";
        try (Connection x = DriverManager.getConnection("jdbc:postgresql://" + server.address() + "/" + database + "?sslmode=disable&user=" + role + "&password=lab")) {
            x.isValid(5);
        } catch (SQLException e) {
            happened = refused(e, true).what();
        }
        AccessQuery q = new RowRequest(Command.READ_ROWS, new PostgresqlRequest(Target.RELATION, "schema:" + database + ".public", databaseOid, databaseOid + ".20000", 0,
                "SELECT")).askedFor("pg", oid);
        LoginEvaluator e = new LoginEvaluator();
        AccessResult a = e.evaluate(q, facts, e.provenance(PgWorld.CONTEXT, "pg", way));
        count("logins " + way + ": " + a.outcome() + ", " + happened);
        if (a.outcome() != (happened.equals("done") ? Outcome.CONFIRMED : Outcome.DENIED) || !Set.of("done", "login").contains(happened)) {
            wrong("login of " + role + " to " + database + " " + way + ": " + a.outcome() + " " + a.reasons() + ", server " + happened);
        }
        if (e.evaluate(q, facts, e.provenance(PgWorld.CONTEXT, "pg", null)).outcome() == Outcome.CONFIRMED) {
            wrong("a login is CONFIRMED without an assumption");
        }
    }

    static void hba(Server server, String file, String text) throws Exception {
        try (Connection c = server.superuser("postgres")) {
            run(c, "COPY (SELECT unnest(string_to_array($idv$" + text.strip() + "$idv$, E'\\n'))) TO '" + file + "'");
            run(c, "SELECT pg_reload_conf()");
        }
        Thread.sleep(500);
    }

    // --- Samples ------------------------------------------------------------------------------------------------------

    static void samples(List<Server> servers, long seed, int samples, int published, Path report) throws Exception {
        PublishedPostgresql store = published > 0 ? new PublishedPostgresql() : null;
        List<Future<?>> all = new ArrayList<>();
        try (ExecutorService each = Executors.newFixedThreadPool(servers.size())) {
            for (Server s : servers) {
                all.add(each.submit(() -> {
                    for (int i = 0; i < samples; i++) {
                        new Rows(new Sample(s, seed * 1_000_003 + i * 31L + s.version()), seed + "/" + i + "/" + s.version(), new TreeSet<>()).compare(i < published ? store : null);
                        clean(s);
                    }
                    return null;
                }));
            }
        }
        for (Future<?> f : all) {
            f.get();
        }
        List<String> out = new ArrayList<>(List.of("seed\t" + seed, "servers\t" + servers.stream().map(s -> "" + s.version()).toList(), "samples\t" + samples + " on each server"));
        COUNTS.forEach((k, v) -> out.add(k + "\t" + v));
        out.addAll(PostgresqlDifferential.digests());
        out.addAll(WRONG.stream().map(w -> "WRONG\t" + w).toList());
        Files.write(report, out);
        out.forEach(System.out::println);
    }

    record Asked(Role role, Thing relation, Command command) {

        AccessQuery query(String source) {
            return new RowRequest(command, relation.asking(command.privilege)).askedFor(source, role.oid());
        }
    }

    /** A sample of M2-6 with logins, rows and row security, all from the same seed. */
    record Rows(Sample s, String name, Set<String> filtered) {

        void create() throws SQLException {
            s.create();
            try (Connection c = s.server.superuser("postgres")) {
                for (Role x : s.roles) {
                    if (x.name().startsWith(PREFIX + "r")) {
                        run(c, "ALTER ROLE " + x.name() + (s.chance(.9) ? " LOGIN" : " NOLOGIN") + (s.chance(.04) ? " CONNECTION LIMIT 0" : "")
                                + (s.chance(.1) ? " VALID UNTIL '2000-01-01'" : "") + (s.chance(.12) ? " BYPASSRLS" : ""));
                    }
                }
            }
            for (String d : s.databases) {
                try (Connection c = s.server.superuser(d)) {
                    run(c, "INSERT INTO base.base VALUES (1, 1), (2, 2)");
                    if (!d.equals(s.noConnect) && s.chance(.6)) {
                        run(c, "GRANT CONNECT ON DATABASE " + d + " TO PUBLIC");
                    }
                    for (Thing t : relations(d)) {
                        // Most schemas have to be open, or little is ever learned about what lies in them.
                        if (s.chance(.4)) {
                            run(c, "GRANT USAGE ON SCHEMA " + t.schema() + " TO PUBLIC");
                        }
                        if (Set.of("table", "partitioned-table").contains(t.kind())) {
                            rowSecurity(c, t);
                        }
                    }
                }
            }
        }

        List<Thing> relations(String database) {
            return s.things.stream().filter(t -> t.target() == Target.RELATION && t.database().equals(database)).toList();
        }

        private void rowSecurity(Connection c, Thing t) throws SQLException {
            if (!t.name().endsWith("_p")) {
                run(c, "INSERT INTO " + t.sql() + " VALUES (1, 1), (2, 2), (3, 3)");
            }
            if (s.chance(.5)) {
                run(c, "GRANT " + s.pick(List.of("SELECT", "INSERT", "UPDATE", "DELETE", "SELECT, INSERT, UPDATE, DELETE")) + " ON " + t.sql() + " TO " + s.pick(List.of("PUBLIC", s.role())));
            }
            if (s.chance(.7)) {
                run(c, "ALTER TABLE " + t.sql() + " ENABLE ROW LEVEL SECURITY");
            }
            if (s.chance(.4)) {
                run(c, "ALTER TABLE " + t.sql() + " FORCE ROW LEVEL SECURITY");
            }
            for (int i = s.r.nextInt(4); i > 0; i--) {
                String two = s.role() + ", " + s.role();
                String command = s.pick(List.of("ALL", "SELECT", "INSERT", "UPDATE", "DELETE"));
                String to = s.chance(.2) ? "PUBLIC" : s.chance(.3) ? two : s.role();
                if (to.equals(two) && two.split(", ")[0].equals(two.split(", ")[1])) {
                    count("policies that name a role twice");
                }
                String expression = "(" + s.pick(List.of("true", "true", "false", "id = 1")) + ")";
                run(c, "CREATE POLICY p" + i + " ON " + t.sql() + (s.chance(.25) ? " AS RESTRICTIVE" : "") + " FOR " + command + " TO " + to
                        + (!command.equals("INSERT") && s.chance(.8) ? " USING " + expression : "")
                        + (!Set.of("SELECT", "DELETE").contains(command) && s.chance(.6) ? " WITH CHECK " + expression : ""));
            }
        }

        void compare(PublishedPostgresql store) throws Exception {
            create();
            String source = "rows-" + name.replace('/', '-');
            Observed observed = discover(s.server, source, s.databases, s.schemas);
            count("samples");
            PgWorld world = observed.world();
            PostgresqlFacts facts = world.facts();
            List<Asked> all = new ArrayList<>();
            for (Role x : s.roles) {
                if (x.name().startsWith(PREFIX + "r")) {
                    s.databases.forEach(d -> relations(d).forEach(t -> Stream.of(Command.values()).forEach(k -> all.add(new Asked(x, t, k)))));
                }
            }
            Map<Asked, Happened> oracle = oracle(all);
            policies();
            Map<Asked, RowAccess> answers = new HashMap<>();
            for (Asked q : all) {
                RowAccess a = RowAccess.evaluate(q.query(PgWorld.SOURCE), facts, PgWorld.CONTEXT, LoginAssumption.WITHOUT_PASSWORD);
                answers.put(q, a);
                judge(q, a, oracle.get(q));
                if (RowAccess.evaluate(q.query(PgWorld.SOURCE), facts, PgWorld.CONTEXT, null).outcome() == Outcome.CONFIRMED) {
                    wrong(name + " CONFIRMED without an assumption: " + q);
                }
            }
            said(all, answers, oracle);
            switches(all, answers, oracle);
            PostgresqlFacts less = s.forgetful(world).facts();
            for (Asked q : all) {
                RowAccess a = RowAccess.evaluate(q.query(PgWorld.SOURCE), less, PgWorld.CONTEXT, LoginAssumption.WITHOUT_PASSWORD);
                count("degraded: " + a.outcome());
                if (contradicts(q, a, oracle.get(q))) {
                    wrong(name + " degraded: " + q + " " + a.layers() + ", server " + oracle.get(q));
                }
            }
            if (store != null) {
                published(store, source, observed, answers);
            }
        }

        /** What a repetition is compared by, as for the privileges: names and codes, never an identifier that a server gives. */
        private void said(List<Asked> all, Map<Asked, RowAccess> answers, Map<Asked, Happened> oracle) throws Exception {
            Set<String> asked = new TreeSet<>();
            Set<String> answered = new TreeSet<>();
            for (Asked q : all) {
                String what = String.join(" ", q.role().name(), q.relation().database(), q.relation().sql(), q.relation().kind(), q.command().name());
                Happened h = oracle.get(q);
                asked.add(what);
                answered.add(what + " " + answers.get(q).layers().layers().stream().map(l -> l.layer() + " " + l.outcome() + " "
                        + l.reasons().stream().map(Reason::code).distinct().sorted().toList()).toList() + " " + h.what() + " " + h.rows());
            }
            PostgresqlDifferential.say("questions", name + " " + PostgresqlDifferential.digest(asked));
            PostgresqlDifferential.say("answers", name + " " + PostgresqlDifferential.digest(answered));
        }

        private Map<Asked, Happened> oracle(List<Asked> all) throws SQLException {
            Map<Asked, Happened> out = new HashMap<>();
            Map<String, List<Asked>> sessions = new java.util.TreeMap<>();
            all.forEach(q -> sessions.computeIfAbsent(q.relation().database() + " " + q.role().name(), k -> new ArrayList<>()).add(q));
            for (Map.Entry<String, List<Asked>> e : sessions.entrySet()) {
                String[] f = e.getKey().split(" ");
                try (Connection x = s.server.open(f[0], f[1])) {
                    for (Asked q : e.getValue()) {
                        out.put(q, attempt(x, statement(q.command(), q.relation().sql())));
                    }
                } catch (SQLException refusal) {
                    e.getValue().forEach(q -> out.put(q, refused(refusal, true)));
                }
            }
            return out;
        }

        /** Where a policy decides, by the server's own catalog and memberships: every UNKNOWN for that reason has to be one of these. */
        void policies() throws SQLException {
            for (String d : s.databases) {
                try (Connection c = s.server.superuser(d)) {
                    filtered.addAll(column(c, "SELECT DISTINCT '" + d + " ' || t.oid || ' ' || r.oid || ' ' || k.command FROM pg_class t JOIN pg_policy p ON p.polrelid = t.oid, pg_roles r, "
                            + "(VALUES ('READ_ROWS', 'r'), ('INSERT_ROWS', 'a'), ('UPDATE_ROWS', 'w'), ('DELETE_ROWS', 'd')) k(command, letter) WHERE t.relrowsecurity "
                            + "AND NOT r.rolsuper AND NOT r.rolbypassrls AND (t.relforcerowsecurity OR NOT pg_has_role(r.oid, t.relowner, 'USAGE')) AND p.polpermissive "
                            + "AND p.polcmd IN ('*', k.letter) AND (p.polqual IS NOT NULL OR k.letter = 'a' AND p.polwithcheck IS NOT NULL) "
                            + "AND EXISTS (SELECT FROM unnest(p.polroles) x WHERE x = 0 OR pg_has_role(r.oid, x, 'USAGE'))"));
                }
            }
        }

        /** The rows that are there: those of a partition are found through its parent too. */
        static long all(Asked q) {
            return q.command() == Command.INSERT_ROWS ? 1 : 3;
        }

        /** Whether a decided answer, of the whole or of one layer, is not what happened. */
        private boolean contradicts(Asked q, RowAccess a, Happened h) {
            Outcome l1 = a.layers().l1().outcome();
            Outcome l2 = a.layers().l2().outcome();
            Outcome l3 = a.layers().l3().outcome();
            boolean nothing = h.what().equals("policy") || h.done() && h.rows() == 0;
            boolean everything = h.done() && h.rows() == all(q);
            boolean loggedIn = !h.what().equals("login");
            boolean allowed = h.done() || h.what().equals("policy");
            boolean refusedThere = h.what().equals("connect") || h.what().equals("privilege");
            return a.outcome() == Outcome.CONFIRMED && !everything || a.outcome() == Outcome.DENIED && h.done() && h.rows() > 0
                    || l3 != Outcome.UNKNOWN && l3 == Outcome.CONFIRMED != loggedIn
                    || loggedIn && l1 == Outcome.CONFIRMED && refusedThere || loggedIn && l1 == Outcome.DENIED && allowed
                    || allowed && l2 == Outcome.CONFIRMED && !everything || allowed && l2 == Outcome.DENIED && !nothing;
        }

        private void judge(Asked q, RowAccess a, Happened h) {
            count("questions");
            String kind = q.relation().kind();
            if (h.what().startsWith("other")) {
                // No error of its own kind may hide a disagreement: only what is known to fail for everybody.
                boolean known = kind.equals("foreign-table") || kind.equals("materialized-view") && q.command() != Command.READ_ROWS || kind.equals("sequence");
                count("not compared: " + kind + " " + q.command() + ", " + h.what());
                if (!known || a.outcome() == Outcome.CONFIRMED) {
                    wrong(name + " " + q + ": " + h.what() + " " + a.layers());
                }
                return;
            }
            count("happened: " + h.what() + (h.done() ? h.rows() == 0 ? ", no row" : h.rows() == all(q) ? ", every row" : ", some rows" : ""));
            count("decided: " + a.outcome());
            if (a.outcome() == Outcome.CONFIRMED && !(h.done() && h.rows() == all(q)) || a.outcome() == Outcome.DENIED && h.done() && h.rows() > 0) {
                count("false: " + a.outcome()); // the whole answer; a layer that is wrong under a right answer is counted only as WRONG
            }
            if (contradicts(q, a, h)) {
                wrong(name + " DISAGREEMENT " + q + ": " + a.layers().layers().stream().map(l -> l.layer() + " " + l.outcome() + " " + l.reasons()).toList() + ", server " + h);
            }
            if (a.outcome() != Outcome.UNKNOWN) {
                count("decided: " + q.command() + " " + a.outcome());
                a.causes().stream().map(Reason::code).distinct().forEach(x -> count("DENIED, a cause: " + x));
                return;
            }
            Set<String> codes = new TreeSet<>();
            a.layers().layers().forEach(l -> l.reasons().stream().filter(x -> l.outcome() == Outcome.UNKNOWN).forEach(x -> codes.add(x.code())));
            codes.forEach(x -> count("reason: " + x + " in " + kind));
            boolean covered = s.noConnect == null && s.schemas.contains(q.relation().database() + "." + q.relation().schema());
            String why = codes.contains("object-not-observed") && !covered ? "not covered by the discovery"
                    : s.noConnect != null && codes.stream().anyMatch(x -> x.startsWith("coverage-")) ? "a run that could not read everything proves no absence"
                    : codes.contains("role-settings-not-observed") ? "a session could begin as another role" // switches() asks the server
                    : codes.equals(Set.of("policy-not-evaluated")) && !h.what().equals("privilege") && filtered.contains(q.relation().database() + " " + q.relation().oid()
                            + " " + q.role().oid() + " " + q.command()) ? "a policy applies"
                    : codes.contains("no-such-request") && Set.of("materialized-view", "sequence").contains(kind) ? "no statement does this"
                    : codes.contains("view-definition-not-observed") && kind.equals("view") ? "a view"
                    : codes.contains("materialized-view-state-not-observed") && kind.equals("materialized-view") ? "a materialized view"
                    : codes.contains("foreign-data-not-observed") && kind.equals("foreign-table") ? "a foreign table"
                    : codes.contains("columns-not-observed") ? "granted on columns, which are not all known" : null;
            if (why == null) {
                wrong(name + " unexplained UNKNOWN " + q + ": " + codes + ", server " + h);
            }
            count("UNKNOWN: " + why);
        }

        /**
         * No role is refused for certain if a session of it could begin as one that is not: {@code ALTER ROLE ... SET role} takes effect for every role
         * that SET ROLE reaches, and a session that opens has passed the login and CONNECT already.
         */
        private void switches(List<Asked> all, Map<Asked, RowAccess> answers, Map<Asked, Happened> oracle) throws SQLException {
            Map<String, List<Asked>> sessions = new java.util.TreeMap<>();
            all.stream().filter(q -> !Set.of("login", "connect").contains(oracle.get(q).what()) && (answers.get(q).outcome() == Outcome.DENIED || undecided(answers.get(q))))
                    .forEach(q -> sessions.computeIfAbsent(q.relation().database() + " " + q.role().name(), k -> new ArrayList<>()).add(q));
            for (Map.Entry<String, List<Asked>> e : sessions.entrySet()) {
                String[] f = e.getKey().split(" ");
                try (Connection x = s.server.open(f[0], f[1])) {
                    List<String> others = column(x, "SELECT rolname FROM pg_roles WHERE rolname <> current_user AND pg_has_role(current_user, oid, 'SET')");
                    Set<Asked> found = new java.util.HashSet<>();
                    for (String to : others) {
                        run(x, "SET ROLE \"" + to + "\"");
                        for (Asked q : e.getValue()) {
                            Happened h = attempt(x, statement(q.command(), q.relation().sql()));
                            if (h.done() && h.rows() > 0) {
                                found.add(q);
                            }
                        }
                        run(x, "RESET ROLE");
                    }
                    for (Asked q : e.getValue()) {
                        boolean said = undecided(answers.get(q));
                        count("refused, and another role by SET ROLE: " + (found.contains(q) ? "finds rows" : "finds none") + (said ? ", UNKNOWN" : ", DENIED"));
                        if (found.contains(q) && !said || said && others.isEmpty()) {
                            wrong(name + " a session that begins as another role: " + q + " " + answers.get(q).layers() + ", roles " + others);
                        }
                    }
                }
            }
        }

        private static boolean undecided(RowAccess a) {
            return a.layers().layers().stream().flatMap(l -> l.reasons().stream()).anyMatch(r -> r.code().equals("role-settings-not-observed"));
        }

        private void published(PublishedPostgresql store, String source, Observed observed, Map<Asked, RowAccess> answers) {
            PublishedPostgresql.Facts p = store.publish(source, observed.objects(), observed.relationships(), observed.result());
            PostgresqlFacts facts = new PostgresqlFacts(p.state(), p.objects(), p.relationships(), p.coverage());
            count("samples through the store, the projection and the loader");
            answers.forEach((q, direct) -> {
                RowAccess a = RowAccess.evaluate(q.query(source), facts, p.context(), LoginAssumption.WITHOUT_PASSWORD);
                count("compared with the answer from the projection");
                for (int i = 0; i < 3; i++) {
                    if (a.layers().layers().get(i).outcome() != direct.layers().layers().get(i).outcome()) {
                        wrong(name + " the projection changes the answer: " + q + " " + direct.layers() + ", then " + a.layers());
                    }
                }
            });
        }
    }
}
