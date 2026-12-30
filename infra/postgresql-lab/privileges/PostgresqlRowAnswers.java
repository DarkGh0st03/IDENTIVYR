package io.identivyr.access.postgresql;

import static io.identivyr.access.postgresql.PostgresqlDifferential.DISCOVERY;
import static io.identivyr.access.postgresql.PostgresqlDifferential.PREFIX;
import static io.identivyr.access.postgresql.PostgresqlDifferential.clean;
import static io.identivyr.access.postgresql.PostgresqlDifferential.column;
import static io.identivyr.access.postgresql.PostgresqlDifferential.discover;
import static io.identivyr.access.postgresql.PostgresqlDifferential.one;
import static io.identivyr.access.postgresql.PostgresqlDifferential.run;

import io.identivyr.access.postgresql.PostgresqlDifferential.Observed;
import io.identivyr.access.postgresql.PostgresqlDifferential.Role;
import io.identivyr.access.postgresql.PostgresqlDifferential.Sample;
import io.identivyr.access.postgresql.PostgresqlDifferential.Server;
import io.identivyr.access.postgresql.PostgresqlDifferential.Thing;
import io.identivyr.access.postgresql.PostgresqlRows.Asked;
import io.identivyr.access.postgresql.PostgresqlRows.Happened;
import io.identivyr.access.postgresql.PostgresqlRows.Rows;
import io.identivyr.access.postgresql.RowRequest.Command;
import java.nio.file.Files;
import java.nio.file.Path;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.SQLException;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.stream.Stream;
import tools.jackson.databind.json.JsonMapper;

/**
 * FR-046, first half: what real servers let every role do with the rows of every relation, written down before the access API is asked anything.
 * {@code RowAnswersOverHttp} asks it afterwards, in another process, about what the real connector observed here.
 *
 * <p>Every role logs in twice as itself, without a password and with one, and runs every statement in a transaction that is rolled back. What would
 * explain a refusal is read from the catalog of the server, with no use of the evaluators.
 *
 * <p>FOR DISPOSABLE SERVERS ONLY, like {@link PostgresqlDifferential}, which checks what it is given; {@code pg_hba.conf} is written and put back.
 */
final class PostgresqlRowAnswers {

    private static final JsonMapper JSON = new JsonMapper();
    /** More samples of each server, in which most roles start as another one, where SET ROLE lets them or not. */
    private static final int STARTING = 6;

    private PostgresqlRowAnswers() {
    }

    /** One line of JSON for each sample. The last ones of each server have settings of roles, which the answers declare as not observed. */
    static void record(List<Server> servers, long seed, int samples, Path file) throws Exception {
        Map<String, String> lines = new TreeMap<>();
        List<Future<?>> all = new ArrayList<>();
        try (ExecutorService each = Executors.newFixedThreadPool(servers.size())) {
            for (Server s : servers) {
                all.add(each.submit(() -> {
                    String hba;
                    String original;
                    try (Connection c = s.superuser("postgres")) {
                        hba = one(c, "SHOW hba_file");
                        original = one(c, "SELECT pg_read_file('" + hba + "')");
                    }
                    try {
                        for (int i = 0; i <= samples + STARTING; i++) {
                            boolean settings = i >= samples;
                            String name = "rows-" + seed + "-" + (!settings ? "%03d".formatted(i) : i == samples ? "settings" : "starting-" + (i - samples)) + "-" + s.version();
                            String line = JSON.writeValueAsString(sample(new Sample(s, seed * 1_000_003 + i * 31L + s.version()), name, settings, i > samples, hba));
                            synchronized (lines) {
                                lines.put(name, line);
                            }
                            clean(s);
                        }
                    } finally {
                        PostgresqlRows.hba(s, hba, original);
                    }
                    return null;
                }));
            }
        }
        for (Future<?> f : all) {
            f.get();
        }
        Files.write(file, lines.values());
        System.out.println(lines.size() + " samples in " + file);
    }

    private static Map<String, Object> sample(Sample s, String name, boolean settings, boolean starting, String hba) throws Exception {
        Rows rows = new Rows(s, name, new TreeSet<>());
        rows.create();
        if (starting) {
            starting(s, rows); // before the databases that let nobody in
        }
        more(s, rows);
        if (settings && !starting) {
            settings(s);
        }
        Set<String> entered = new HashSet<>();
        for (String d : s.databases) {
            try (Connection c = s.server.open(d, DISCOVERY)) {
                entered.add(d);
            } catch (SQLException e) {
                // What lies in this database cannot be observed.
            }
        }
        Instant now = Instant.now();
        Observed observed = discover(s.server, name, s.databases, s.schemas, now);
        List<Asked> all = new ArrayList<>();
        for (Role x : s.roles) {
            if (x.name().startsWith(PREFIX + "r")) {
                s.databases.forEach(d -> rows.relations(d).forEach(t -> Stream.of(Command.values()).forEach(k -> all.add(new Asked(x, t, k)))));
            }
        }
        Map<Asked, Map<String, Object>> questions = new LinkedHashMap<>();
        all.forEach(q -> questions.put(q, new LinkedHashMap<>()));
        for (String way : List.of("admitted-without-password", "admitted-with-password")) {
            PostgresqlRows.hba(s.server, hba, "host all postgres," + DISCOVERY + " all trust\nhost all all all " + (way.endsWith("without-password") ? "trust" : "scram-sha-256"));
            happened(s.server, all).forEach((q, h) -> questions.get(q).put(way, h.done() ? "rows " + h.rows() : h.what()));
        }
        PostgresqlRows.hba(s.server, hba, "host all all all trust");
        for (String d : s.databases) {
            takesConnections(s.server, d, true); // only to look inside: what is asked about was tried above
            try (Connection c = s.server.superuser(d)) {
                catalog(c, d, questions);
            }
        }
        List<Map<String, Object>> asked = new ArrayList<>();
        questions.forEach((q, facts) -> {
            Map<String, Object> one = new LinkedHashMap<>();
            Thing t = q.relation();
            one.put("role", q.role().oid());
            one.put("command", q.command().name());
            one.put("relation", t.partition() + "/" + t.databaseOid() + "." + t.oid());
            one.put("database", t.databaseOid());
            one.put("what", String.join(" ", q.role().name(), t.database(), t.sql(), t.kind()));
            one.put("kind", t.kind());
            one.put("all", Rows.all(q));
            one.put("covered", entered.contains(t.database()) && s.schemas.contains(t.database() + "." + t.schema()));
            one.putAll(facts);
            asked.add(one);
        });
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("source", name);
        out.put("identity", observed.result().sourceIdentity().orElseThrow());
        out.put("settings", settings);
        out.put("everythingRead", entered.containsAll(s.databases));
        out.put("coverage", observed.result().coverage().stream().map(c -> List.of(c.partition().value(), c.type() instanceof io.identivyr.observation.ObjectType ? "OBJECT" : "RELATIONSHIP",
                c.type().value(), c.status().name(), c.consistency().name())).toList());
        out.put("objects", observed.objects().stream().map(o -> List.of(o.partition().value(), o.object().type().value(), o.object().nativeId().value(),
                new TreeMap<>(o.facts().values()), o.uncertainties().stream().map(Enum::name).toList())).toList());
        out.put("relationships", observed.relationships().stream().map(r -> List.of(r.partition().value(), r.type().value(), r.from().type().value(), r.from().nativeId().value(),
                r.to().type().value(), r.to().nativeId().value(), r.uncertainties().stream().map(Enum::name).toList())).toList());
        out.put("questions", asked);
        return out;
    }

    /** What the samples of M2-7 have seldom or never: passwords, databases that let nobody in, and privileges on every column but not on the relation. */
    private static void more(Sample s, Rows rows) throws SQLException {
        try (Connection c = s.server.superuser("postgres")) {
            for (String r : column(c, "SELECT rolname FROM pg_roles WHERE rolname LIKE '" + PREFIX + "r%' ORDER BY rolname")) {
                run(c, "ALTER ROLE " + r + " PASSWORD 'lab'" + (s.chance(.1) ? " VALID UNTIL '2100-01-01'" : ""));
            }
        }
        for (String d : s.databases) {
            try (Connection c = s.server.superuser(d)) {
                for (Thing t : rows.relations(d)) {
                    if (t.kind().endsWith("table") && s.chance(.2)) {
                        run(c, "GRANT " + s.pick(List.of("SELECT", "INSERT", "UPDATE")) + " (id, a) ON " + t.sql() + " TO " + s.pick(List.of("PUBLIC", PREFIX + "r" + s.r.nextInt(8))));
                    }
                }
            }
        }
        // One at most: a discovery that can enter no database has no result at all.
        if (s.noConnect == null && s.chance(.15)) {
            s.noConnect = s.pick(s.databases);
            if (s.chance(.5)) {
                takesConnections(s.server, s.noConnect, false);
            } else {
                try (Connection c = s.server.superuser("postgres")) {
                    run(c, "ALTER DATABASE " + s.noConnect + " CONNECTION LIMIT 0");
                }
            }
        }
    }

    private static void takesConnections(Server server, String database, boolean yes) throws SQLException {
        try (Connection c = server.superuser("postgres")) {
            run(c, "ALTER DATABASE " + database + " ALLOW_CONNECTIONS " + yes);
        }
    }

    /** One role starts as another one, and one may only read. */
    private static void settings(Sample s) throws SQLException {
        try (Connection c = s.server.superuser("postgres")) {
            run(c, "ALTER ROLE " + PREFIX + "r0 SUPERUSER LOGIN CONNECTION LIMIT -1 VALID UNTIL 'infinity'");
            run(c, "ALTER ROLE " + PREFIX + "r0 SET default_transaction_read_only = on");
            run(c, "ALTER ROLE " + PREFIX + "r1 NOSUPERUSER LOGIN CONNECTION LIMIT -1 VALID UNTIL 'infinity'");
            run(c, "GRANT pg_read_all_data TO " + PREFIX + "r1 WITH INHERIT false, SET true");
            run(c, "ALTER ROLE " + PREFIX + "r1 SET role = 'pg_read_all_data'");
        }
    }

    /** Chains of memberships, some without SET, privileges on every column, and a setting of the role for most: the server ignores it where SET is not allowed. */
    private static void starting(Sample s, Rows rows) throws SQLException {
        try (Connection c = s.server.superuser("postgres")) {
            List<String> roles = column(c, "SELECT rolname FROM pg_roles WHERE rolname LIKE '" + PREFIX + "r%' ORDER BY rolname");
            for (String r : roles) {
                if (s.chance(.8)) {
                    run(c, "ALTER ROLE " + r + " NOSUPERUSER LOGIN CONNECTION LIMIT -1 VALID UNTIL 'infinity'");
                }
            }
            inherited(s, rows, c, roles);
            for (int i = 0; i < roles.size(); i++) {
                String role = s.pick(roles);
                String member = s.pick(roles);
                if (one(c, "SELECT NOT pg_has_role('" + role + "', '" + member + "', 'MEMBER')").equals("t")) {
                    run(c, "GRANT " + role + " TO " + member + " WITH INHERIT " + s.chance(.3) + ", SET " + s.chance(.7));
                }
            }
            for (String d : s.databases) {
                try (Connection x = s.server.superuser(d)) {
                    for (Thing t : rows.relations(d)) {
                        if (t.kind().endsWith("table") && s.chance(.6)) {
                            run(x, "GRANT " + s.pick(List.of("SELECT", "INSERT", "UPDATE")) + " (id, a) ON " + t.sql() + " TO " + s.pick(roles));
                        }
                    }
                }
            }
            for (String r : roles) {
                String other = s.pick(roles);
                for (String x : roles) { // rather one that works
                    if (!x.equals(r) && s.chance(.5) && one(c, "SELECT pg_has_role('" + r + "', '" + x + "', 'SET')").equals("t")) {
                        other = x;
                    }
                }
                if (!other.equals(r) && s.chance(.8)) {
                    run(c, "ALTER ROLE " + r + " SET role = '" + other + "'");
                }
            }
        }
    }

    /** A role may switch to a second one, which inherits privileges on columns from a third one, to which the first may not switch. Random memberships seldom do this. */
    private static void inherited(Sample s, Rows rows, Connection c, List<String> roles) throws SQLException {
        for (int i = 0; i < 100; i++) {
            String first = s.pick(roles);
            String second = s.pick(roles);
            String third = s.pick(roles);
            if (new HashSet<>(List.of(first, second, third)).size() == 3 && one(c, ("SELECT NOT (pg_has_role('%2$s', '%1$s', 'MEMBER') OR pg_has_role('%3$s', '%2$s', 'MEMBER') OR pg_has_role('%3$s', '%1$s', 'MEMBER')"
                    + " OR pg_has_role('%1$s', '%3$s', 'MEMBER') OR pg_has_role('%2$s', '%3$s', 'MEMBER'))").formatted(first, second, third)).equals("t")) {
                run(c, "GRANT " + second + " TO " + first + " WITH INHERIT false, SET true");
                run(c, "GRANT " + third + " TO " + second + " WITH INHERIT true, SET false");
                for (String d : s.databases) {
                    try (Connection x = s.server.superuser(d)) {
                        for (Thing t : rows.relations(d)) {
                            if (t.kind().endsWith("table")) {
                                run(x, "GRANT USAGE ON SCHEMA " + t.schema() + " TO " + first + ", " + third);
                                run(x, "GRANT SELECT (id, a), INSERT (id, a), UPDATE (id, a) ON " + t.sql() + " TO " + third);
                            }
                        }
                    }
                }
                return;
            }
        }
    }

    private static Map<Asked, Happened> happened(Server server, List<Asked> all) throws SQLException {
        Map<Asked, Happened> out = new LinkedHashMap<>();
        Map<String, List<Asked>> sessions = new TreeMap<>();
        all.forEach(q -> sessions.computeIfAbsent(q.relation().database() + " " + q.role().name(), k -> new ArrayList<>()).add(q));
        for (Map.Entry<String, List<Asked>> e : sessions.entrySet()) {
            String[] f = e.getKey().split(" ");
            Connection opened;
            try {
                opened = DriverManager.getConnection("jdbc:postgresql://" + server.address() + "/" + f[0] + "?sslmode=disable&user=" + f[1]
                        + "&password=lab&options=-c%20lock_timeout=5s");
            } catch (SQLException refusal) {
                e.getValue().forEach(q -> out.put(q, PostgresqlRows.refused(refusal, true)));
                continue;
            }
            try (Connection x = opened) {
                for (Asked q : e.getValue()) {
                    out.put(q, PostgresqlRows.attempt(x, PostgresqlRows.statement(q.command(), q.relation().sql())));
                }
            }
        }
        return out;
    }

    /** What the server itself says of the privileges, of row security and of the login, and whether a role to switch to finds rows. */
    private static void catalog(Connection c, String database, Map<Asked, Map<String, Object>> questions) throws SQLException {
        Map<String, String> of = new LinkedHashMap<>();
        for (String line : column(c, """
                SELECT concat_ws(' ', r.oid, t.oid, k.command, has_database_privilege(r.oid, d.oid, 'CONNECT'), has_schema_privilege(r.oid, t.relnamespace, 'USAGE'),
                  has_table_privilege(r.oid, t.oid, k.privilege), t.relkind <> 'S' AND k.privilege <> 'DELETE' AND has_any_column_privilege(r.oid, t.oid, replace(k.privilege, 'DELETE', 'SELECT')),
                  t.relrowsecurity AND NOT r.rolsuper AND NOT r.rolbypassrls AND (t.relforcerowsecurity OR NOT pg_has_role(r.oid, t.relowner, 'USAGE')),
                  EXISTS (SELECT FROM pg_policy p WHERE p.polrelid = t.oid AND p.polpermissive AND p.polcmd IN ('*', k.letter)
                    AND (p.polqual IS NOT NULL OR k.letter = 'a' AND p.polwithcheck IS NOT NULL)
                    AND EXISTS (SELECT FROM unnest(p.polroles) x WHERE x = 0 OR pg_has_role(r.oid, x, 'USAGE'))),
                  concat_ws(',', '-', CASE WHEN NOT r.rolcanlogin THEN 'role-cannot-log-in' END, CASE WHEN r.rolconnlimit = 0 AND NOT r.rolsuper THEN 'role-connection-limit-is-zero' END,
                    CASE WHEN d.datconnlimit = 0 AND NOT r.rolsuper THEN 'database-connection-limit-is-zero' END),
                  coalesce(r.rolvaliduntil < now(), false),
                  EXISTS (%1$s AND has_schema_privilege(x.oid, t.relnamespace, 'USAGE')),
                  EXISTS (%1$s AND has_table_privilege(x.oid, t.oid, k.privilege)),
                  EXISTS (%1$s AND t.relkind <> 'S' AND k.privilege <> 'DELETE' AND has_any_column_privilege(x.oid, t.oid, replace(k.privilege, 'DELETE', 'SELECT'))),
                  EXISTS (%1$s AND (x.rolsuper OR x.rolbypassrls OR NOT t.relrowsecurity OR NOT t.relforcerowsecurity AND pg_has_role(x.oid, t.relowner, 'USAGE')
                    OR EXISTS (SELECT FROM pg_policy p WHERE p.polrelid = t.oid AND p.polpermissive AND p.polcmd IN ('*', k.letter)
                      AND (p.polqual IS NOT NULL OR k.letter = 'a' AND p.polwithcheck IS NOT NULL)
                      AND EXISTS (SELECT FROM unnest(p.polroles) y WHERE y = 0 OR pg_has_role(x.oid, y, 'USAGE'))))))
                FROM pg_roles r, pg_class t, pg_database d,
                  (VALUES ('READ_ROWS', 'r', 'SELECT'), ('INSERT_ROWS', 'a', 'INSERT'), ('UPDATE_ROWS', 'w', 'UPDATE'), ('DELETE_ROWS', 'd', 'DELETE')) k(command, letter, privilege)
                WHERE d.datname = current_database() AND r.oid >= 16384 AND t.oid >= 16384 AND t.relkind IN ('r', 'p', 'v', 'm', 'f', 'S')""".formatted("SELECT FROM pg_roles x WHERE x.oid <> r.oid AND pg_has_role(r.oid, x.oid, 'SET')"))) {
            String[] f = line.split(" ", 4);
            of.put(f[0] + " " + f[1] + " " + f[2], f[3]);
        }
        String schemas = one(c, "SELECT string_agg(nspname || '=' || oid, ' ') FROM pg_namespace WHERE nspname IN ('s', 't', 'public')");
        for (Map.Entry<Asked, Map<String, Object>> e : questions.entrySet()) {
            Asked q = e.getKey();
            if (!q.relation().database().equals(database)) {
                continue;
            }
            String[] f = of.get(q.role().oid() + " " + q.relation().oid() + " " + q.command()).split(" ");
            Map<String, Object> facts = e.getValue();
            facts.put("CONNECT", f[0].equals("t"));
            facts.put("USAGE", f[1].equals("t"));
            facts.put("privilege", f[2].equals("t"));
            facts.put("onColumns", !f[2].equals("t") && f[3].equals("t"));
            facts.put("rowSecurity", f[4].equals("t"));
            facts.put("policy", f[5].equals("t"));
            facts.put("noLogin", Stream.of(f[6].split(",")).skip(1).toList());
            facts.put("expired", f[7].equals("t"));
            // What a role has as which a session of this one could begin, each by itself: not always the same role.
            facts.put("switchUSAGE", f[8].equals("t"));
            facts.put("switchPrivilege", f[9].equals("t"));
            facts.put("switchColumns", f[10].equals("t"));
            facts.put("switchRows", f[11].equals("t"));
            for (String s : schemas.split(" ")) {
                if (s.startsWith(q.relation().schema() + "=")) {
                    facts.put("schema", "database:" + database + "/" + q.relation().databaseOid() + "." + s.substring(s.indexOf('=') + 1));
                }
            }
            // Once a session is open the other roles are tried, one by one, by the role itself.
            facts.put("switchFindsRows", !Set.of("login", "connect").contains(facts.get("admitted-without-password")) && switchFindsRows(c, q));
        }
    }

    private static boolean switchFindsRows(Connection c, Asked q) throws SQLException {
        try {
            for (String to : column(c, "SELECT rolname FROM pg_roles WHERE oid <> " + q.role().oid() + " AND pg_has_role(" + q.role().oid() + "::oid, oid, 'SET')")) {
                run(c, "SET SESSION AUTHORIZATION \"" + q.role().name() + "\"; SET ROLE \"" + to + "\"");
                Happened h = PostgresqlRows.attempt(c, PostgresqlRows.statement(q.command(), q.relation().sql()));
                if (h.done() && h.rows() > 0) {
                    return true;
                }
            }
            return false;
        } finally {
            run(c, "RESET SESSION AUTHORIZATION");
        }
    }
}
