package io.identivyr.access.postgresql;

import io.identivyr.access.AccessQuery;
import io.identivyr.access.AccessResult;
import io.identivyr.access.AccessResult.Outcome;
import io.identivyr.access.Reason;
import io.identivyr.access.postgresql.PostgresqlRequest.Target;
import io.identivyr.app.core.projection.PublishedPostgresql;
import io.identivyr.app.readplane.connector.postgresql.PostgresqlConnector;
import io.identivyr.connector.spi.ConnectorConfiguration;
import io.identivyr.connector.spi.DiscoveryRequest;
import io.identivyr.connector.spi.DiscoveryResult;
import io.identivyr.connector.spi.ObservationSink;
import io.identivyr.observation.ConnectorInstanceId;
import io.identivyr.observation.CoverageStatus;
import io.identivyr.observation.ObjectObservation;
import io.identivyr.observation.RelationshipObservation;
import io.identivyr.observation.RunId;
import io.identivyr.observation.SourceSystemKey;
import io.identivyr.observation.projection.Projection.Applicability;
import io.identivyr.observation.projection.ProjectionEvidence.EntryKey;
import io.identivyr.observation.projection.ProjectionEvidence.Kind;
import java.nio.charset.StandardCharsets;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collection;
import java.util.HashMap;
import java.util.HashSet;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Random;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.stream.Stream;

/**
 * Compares the evaluator of M2-6 with real PostgreSQL servers (ADR-049 §8). Run by {@code privileges.sh}, never by a build.
 *
 * <p>Every sample is a cluster configuration made from a seed. The real connector discovers it as an unprivileged role, and
 * the evaluator answers from what the connector delivered: directly, and for some samples after the real observation
 * store, projection and source loader. The server answers the same questions with {@code has_*_privilege}, asked in the
 * database of the object, and for some of them by the statement itself, run as the role.
 *
 * <p>FOR DISPOSABLE SERVERS ONLY: it is a superuser there, and drops the databases and roles it finds by its prefix. It
 * refuses a server that is not on the loopback interface, or that holds any database of somebody else.
 */
public final class PostgresqlDifferential {

    static final String PREFIX = "idv_diff_";
    static final String DISCOVERY = PREFIX + "discovery";
    static final Instant NOW = PublishedPostgresql.NOW;
    private static final List<String> KINDS = List.of("table", "partitioned-table", "view", "materialized-view", "foreign-table", "sequence");
    private static final List<String> TABLE_PRIVILEGES = List.of("SELECT", "INSERT", "UPDATE", "DELETE", "TRUNCATE", "REFERENCES", "TRIGGER",
            "MAINTAIN");
    private static final List<String> COLUMN_PRIVILEGES = List.of("SELECT", "INSERT", "UPDATE", "REFERENCES");
    /** A column that no table here has. */
    private static final int MISSING = 9;

    /** One server: its major version and where it listens. */
    record Server(int version, String address) {

        Connection open(String database, String user) throws SQLException {
            return DriverManager.getConnection("jdbc:postgresql://" + address + "/" + database + "?sslmode=disable&user=" + user
                    + "&options=-c%20lock_timeout=5s");
        }

        Connection superuser(String database) throws SQLException {
            return open(database, "postgres");
        }
    }

    /** What the connector delivered. */
    record Observed(List<ObjectObservation> objects, List<RelationshipObservation> relationships, DiscoveryResult result) {

        PgWorld world() {
            return PgWorld.of(objects, relationships, result.coverage());
        }

        /** What was observed, without the ids of the observations. */
        Set<String> content() {
            Set<String> out = new TreeSet<>();
            objects.forEach(o -> out.add(o.partition().value() + " " + o.object() + " " + new TreeMap<>(o.facts().values())));
            relationships.forEach(r -> out.add(r.partition().value() + " " + r.type() + " " + r.from() + " " + r.to()));
            return out;
        }
    }

    record Role(String name, String oid) {
    }

    /** A schema, relation or column of one database, as the server names it and as the connector does. */
    record Thing(Target target, String database, String databaseOid, String schema, String name, String kind, String oid, int column) {

        String partition() {
            return switch (target) {
                case ROLE, DATABASE -> "cluster";
                case SCHEMA -> "database:" + database;
                default -> "schema:" + database + "." + schema;
            };
        }

        PostgresqlRequest asking(String privilege) {
            return new PostgresqlRequest(target, partition(), target == Target.ROLE ? null : databaseOid,
                    target == Target.ROLE || target == Target.DATABASE ? oid : databaseOid + "." + oid, column, privilege);
        }

        String sql() {
            return schema + "." + name;
        }
    }

    record Question(Role role, Thing thing, String privilege) {

        AccessQuery query(String source) {
            return thing.asking(privilege).askedFor(source, role.oid());
        }
    }

    static final Map<String, Long> COUNTS = new TreeMap<>();
    static final List<String> WRONG = new ArrayList<>();
    /** Which requests exist, from {@link #requests}: the version, the kind and the privilege, with {@code (column)} after it for a column. */
    private static final Set<String> REAL = new HashSet<>();

    static synchronized void count(String what) {
        COUNTS.merge(what, 1L, Long::sum);
    }

    /** One line for each question and for each answer, with names and never ids: the same seed has to give the same ones again (M2-13, gate 5). */
    private static final Map<String, Set<String>> SAID = Map.of("questions", new TreeSet<>(), "answers", new TreeSet<>());

    static synchronized void say(String what, String line) {
        SAID.get(what).add(line);
    }

    static List<String> digests() throws Exception {
        List<String> out = new ArrayList<>();
        for (String what : new TreeSet<>(SAID.keySet())) {
            out.add("digest of the " + what + "\t" + digest(SAID.get(what)));
        }
        return out;
    }

    static String digest(Collection<String> lines) throws Exception {
        MessageDigest d = MessageDigest.getInstance("SHA-256");
        for (String line : lines) {
            d.update((line + "\n").getBytes(StandardCharsets.UTF_8));
        }
        return HexFormat.of().formatHex(d.digest());
    }

    static synchronized void wrong(String what) {
        count("WRONG");
        if (WRONG.size() < 40) {
            WRONG.add(what);
        }
    }

    public static void main(String[] args) throws Exception {
        List<Server> servers = Stream.of(System.getenv("IDV_PG_SERVERS").split(",")).map(s -> s.split("=")).map(s ->
                new Server(Integer.parseInt(s[0]), s[1])).toList();
        for (Server s : servers) {
            refuseWhatIsNotOurs(s);
        }
        Path here = Path.of(args[1]);
        switch (args[0]) {
            case "requests" -> requests(servers, here, Path.of(args[2]));
            case "golden" -> golden(servers.getFirst(), here, Path.of(args[2]));
            case "rows-golden" -> PostgresqlRows.golden(servers, here, Path.of(args[2]));
            case "logins" -> PostgresqlRows.logins(servers);
            case "rows" -> PostgresqlRows.samples(servers, Long.parseLong(args[2]), Integer.parseInt(args[3]), Integer.parseInt(args[4]), Path.of(args[5]));
            case "steps" -> PostgresqlSteps.samples(servers, Path.of(args[1]), Long.parseLong(args[2]), Integer.parseInt(args[3]), Integer.parseInt(args[4]),
                    Path.of(args[5]));
            case "row-answers" -> PostgresqlRowAnswers.record(servers, Long.parseLong(args[2]), Integer.parseInt(args[3]), Path.of(args[4]));
            case "steps-by-hand" -> PostgresqlSteps.byHand(servers);
            case "reach" -> PostgresqlLists.reach(servers, Path.of(args[1]), Long.parseLong(args[2]), Integer.parseInt(args[3]), Path.of(args[4]));
            case "chains" -> PostgresqlLists.chains(servers, Long.parseLong(args[2]), Integer.parseInt(args[3]), Path.of(args[4]));
            case "samples" -> samples(servers, Path.of(args[1]), Long.parseLong(args[2]), Integer.parseInt(args[3]), Integer.parseInt(args[4]), Path.of(args[5]));
            default -> throw new IllegalArgumentException(args[0]);
        }
        for (Server s : servers) {
            clean(s);
        }
        if (!WRONG.isEmpty()) {
            WRONG.forEach(w -> System.err.println("WRONG " + w));
            System.exit(1);
        }
    }

    // --- Servers ------------------------------------------------------------------------------------------------------

    static void refuseWhatIsNotOurs(Server s) throws SQLException {
        if (!s.address().matches("127\\.0\\.0\\.1:[0-9]+")) {
            throw new IllegalArgumentException("only a server on the loopback interface: " + s.address());
        }
        try (Connection c = s.superuser("postgres")) {
            if (c.getMetaData().getDatabaseMajorVersion() != s.version()) {
                throw new IllegalStateException(s.address() + " is not PostgreSQL " + s.version());
            }
            List<String> others = column(c, "SELECT datname FROM pg_database WHERE datname NOT IN ('postgres', 'template0', 'template1') "
                    + "AND datname NOT LIKE '" + PREFIX.replace("_", "\\_") + "%'");
            if (!others.isEmpty()) {
                throw new IllegalStateException(s.address() + " holds databases of somebody else: " + others);
            }
        }
        clean(s);
    }

    static void clean(Server s) throws SQLException {
        try (Connection c = s.superuser("postgres")) {
            for (String d : column(c, "SELECT datname FROM pg_database WHERE datname LIKE '" + PREFIX.replace("_", "\\_") + "%'")) {
                run(c, "DROP DATABASE " + d + " WITH (FORCE)");
            }
            List<String> roles = column(c, "SELECT rolname FROM pg_roles WHERE rolname LIKE '" + PREFIX.replace("_", "\\_") + "%'");
            if (!roles.isEmpty()) {
                run(c, "DROP OWNED BY " + String.join(", ", roles));
                run(c, "DROP ROLE " + String.join(", ", roles));
            }
        }
    }

    static void run(Connection c, String sql) throws SQLException {
        try (Statement s = c.createStatement()) {
            s.execute(sql);
        } catch (SQLException e) {
            throw new SQLException(e.getMessage() + " in: " + sql, e.getSQLState(), e);
        }
    }

    static List<String> column(Connection c, String sql) throws SQLException {
        List<String> out = new ArrayList<>();
        try (Statement s = c.createStatement(); ResultSet r = s.executeQuery(sql)) {
            while (r.next()) {
                out.add(r.getString(1));
            }
        }
        return out;
    }

    static Observed discover(Server server, String source, List<String> databases, List<String> schemas) throws Exception {
        return discover(server, source, databases, schemas, NOW);
    }

    static Observed discover(Server server, String source, List<String> databases, List<String> schemas, Instant now) throws Exception {
        List<ObjectObservation> objects = new ArrayList<>();
        List<RelationshipObservation> relationships = new ArrayList<>();
        PostgresqlConnector connector = new PostgresqlConnector(new ConnectorConfiguration(new ConnectorInstanceId("pg-diff"),
                new SourceSystemKey(source), Map.of("databases", String.join(",", databases), "schemas", String.join(",", schemas))),
                Clock.fixed(now, ZoneOffset.UTC), database -> server.open(database, DISCOVERY));
        DiscoveryResult result = connector.discoverFull(new DiscoveryRequest(RunId.random(), now.plusSeconds(600)), new ObservationSink() {
            @Override
            public void object(ObjectObservation o) {
                objects.add(o);
            }

            @Override
            public void relationship(RelationshipObservation r) {
                relationships.add(r);
            }
        });
        return new Observed(objects, relationships, result);
    }

    // --- Which requests exist -----------------------------------------------------------------------------------------

    /** Tries a statement for every privilege on every kind of relation, without the grant and with it. */
    private static void requests(List<Server> servers, Path here, Path fixtures) throws Exception {
        List<String> out = new ArrayList<>(List.of("# Written by privileges.sh requests: what a statement of an ordinary role needs. Do not edit.",
                "# version\tkind\tprivilege\twithout the grant\twith it\ta request\tstatement"));
        for (Server s : servers) {
            String db = PREFIX + "requests";
            try (Connection c = s.superuser("postgres")) {
                run(c, "CREATE ROLE " + PREFIX + "x LOGIN");
                run(c, "CREATE DATABASE " + db);
            }
            try (Connection c = s.superuser(db); Connection x = s.open(db, PREFIX + "x")) {
                run(c, Files.readString(here.resolve("requests.sql")).replace("$DATABASE", db).replace("$ROLE", PREFIX + "x"));
                for (String kind : KINDS) {
                    for (String p : Stream.concat(TABLE_PRIVILEGES.stream(), Stream.of("USAGE")).toList()) {
                        if (p.equals("MAINTAIN") && s.version() == 16) {
                            continue;
                        }
                        out.add(attempt(s, c, x, kind, p, ""));
                        if (COLUMN_PRIVILEGES.contains(p)) {
                            out.add(attempt(s, c, x, kind, p, kind.equals("sequence") ? "last_value" : p.equals("INSERT") ? "id, a" : p.equals("REFERENCES") ? "id" : "a"));
                        }
                    }
                }
            }
            clean(s);
        }
        Files.write(fixtures.resolve("requests.tsv"), out);
    }

    private static String attempt(Server s, Connection c, Connection x, String kind, String privilege, String columns) throws SQLException {
        String object = "s." + kind.replace("-", "_");
        String grant = privilege + (columns.isEmpty() ? "" : " (" + columns + ")") + " ON " + (kind.equals("sequence") && columns.isEmpty() ? "SEQUENCE " : "")
                + object;
        String best = null;
        for (String statement : statements(kind, privilege, object, columns)) {
            String without = attempt(x, statement);
            String granted;
            try {
                run(c, "GRANT " + grant + " TO " + PREFIX + "x");
                granted = attempt(x, statement);
                run(c, "REVOKE " + grant + " FROM " + PREFIX + "x");
            } catch (SQLException e) {
                granted = "no such grant";
            }
            boolean real = without.equals("42501") && granted.equals("ok");
            String line = String.join("\t", "" + s.version(), kind, privilege + (columns.isEmpty() ? "" : "(column)"), without, granted,
                    "" + real, statement);
            if (best == null || real) {
                best = line;
            }
            if (real) {
                break;
            }
        }
        return best;
    }

    /** {@code ok}, or the SQLSTATE; 42501 is the refusal for want of a privilege. */
    private static String attempt(Connection c, String statement) throws SQLException {
        c.setAutoCommit(false);
        try (Statement s = c.createStatement()) {
            s.execute(statement);
            // ANALYZE leaves out what it may not touch, and only warns.
            return s.getWarnings() != null && s.getWarnings().getMessage().startsWith("permission denied") ? "42501" : "ok";
        } catch (SQLException e) {
            return e.getSQLState();
        } finally {
            c.rollback();
            c.setAutoCommit(true);
        }
    }

    /** Statements that would need the privilege if any did: the most ordinary one first. */
    private static List<String> statements(String kind, String privilege, String object, String columns) {
        boolean sequence = kind.equals("sequence");
        String lock = "LOCK TABLE " + object + " IN ACCESS EXCLUSIVE MODE";
        return switch (privilege) {
            case "SELECT" -> List.of(sequence ? "SELECT last_value FROM " + object : "SELECT a FROM " + object);
            case "INSERT" -> List.of(sequence ? "INSERT INTO " + object + " VALUES (1)" : "INSERT INTO " + object + " (id, a) VALUES (9, 9)");
            case "UPDATE" -> List.of(sequence && columns.isEmpty() ? "SELECT setval('" + object + "', 4)"
                    : sequence ? "UPDATE " + object + " SET last_value = 2" : "UPDATE " + object + " SET a = 2");
            case "DELETE" -> List.of("DELETE FROM " + object);
            case "TRUNCATE" -> List.of("TRUNCATE " + object, lock);
            case "REFERENCES" -> List.of("CREATE TABLE mine.c (x int REFERENCES " + object + " (id))");
            case "TRIGGER" -> List.of("CREATE TRIGGER t BEFORE INSERT ON " + object + " FOR EACH ROW EXECUTE FUNCTION s.t()",
                    "CREATE TRIGGER t INSTEAD OF INSERT ON " + object + " FOR EACH ROW EXECUTE FUNCTION s.t()",
                    // One for each row of a partitioned table is made on its partitions too, and needs the privilege there.
                    "CREATE TRIGGER t AFTER INSERT ON " + object + " FOR EACH STATEMENT EXECUTE FUNCTION s.t()");
            case "MAINTAIN" -> List.of("REFRESH MATERIALIZED VIEW " + object, "REINDEX TABLE " + object, "ANALYZE " + object, lock);
            case "USAGE" -> List.of(sequence ? "SELECT nextval('" + object + "')" : "SELECT nextval('" + object + "')");
            default -> throw new IllegalArgumentException(privilege);
        };
    }

    // --- The golden cases of the preparation --------------------------------------------------------------------------

    /** Discovers the cluster of the golden cases, asks the server the questions again, and writes both for the tests. */
    private static void golden(Server server, Path here, Path out) throws Exception {
        String db = PREFIX + "golden";
        try (Connection c = server.superuser("postgres")) {
            run(c, prefixed(Files.readString(here.resolve("golden-cluster.sql"))));
            run(c, "CREATE ROLE " + DISCOVERY + " LOGIN NOINHERIT");
            for (String[] d : new String[][] {{"golden", "g_dbo"}, {"closed", "g_owner"}, {"own_revoked", "u_owner"}}) {
                run(c, "CREATE DATABASE " + PREFIX + d[0] + " OWNER " + PREFIX + d[1]);
            }
            run(c, prefixed("REVOKE ALL ON DATABASE closed FROM PUBLIC; GRANT CONNECT ON DATABASE closed TO g_read; "
                    + "REVOKE ALL ON DATABASE own_revoked FROM PUBLIC, u_owner;"));
        }
        List<String> cases = new ArrayList<>(List.of("# Written by privileges.sh golden from golden-questions.tsv and the answers of PostgreSQL " + server.version()
                + ". Do not edit.", "# id\ttopic\trole\ttarget\tpartition\tdatabase\tobject\tcolumn\tprivilege\tanswer\twhat"));
        try (Connection c = server.superuser(db)) {
            run(c, prefixed(Files.readString(here.resolve("golden-objects.sql"))));
            for (String line : Files.readAllLines(here.resolve("golden-questions.tsv"))) {
                String[] f = line.split("\t");
                String name = f[4].replaceAll("^(golden|closed|own_revoked|g_.*)$", PREFIX + "$1");
                Thing t = named(c, f[3], name, db);
                Question q = new Question(new Role(f[2], one(c, "SELECT '" + PREFIX + f[2] + "'::regrole::oid")), t, f[5]);
                Boolean answer = ask(c, List.of(q)).getFirst();
                if (!answer.toString().equals(f[6])) {
                    wrong(f[0] + ": the server says " + answer);
                }
                PostgresqlRequest r = t.asking(f[5]);
                cases.add(String.join("\t", f[0], f[1], q.role().oid(), r.target().name(), r.partition(), String.valueOf(r.database()), r.object(),
                        "" + r.column(), r.privilege(), f[6], f[7]));
            }
        }
        Observed o = discover(server, "pg", List.of(db), List.of(db + ".s", db + ".h", db + ".public"));
        List<String> rows = new ArrayList<>(List.of("# Written by privileges.sh golden: what the real connector observed of the cluster of the golden cases. Do not edit."));
        o.objects().stream().map(x -> String.join("\t", "object", x.partition().value(), x.object().type().value(), x.object().nativeId().value(),
                String.join("\t", new TreeMap<>(x.facts().values()).entrySet().stream().map(e -> e.getKey() + "=" + e.getValue()).toList()))).sorted().forEach(rows::add);
        o.relationships().stream().map(x -> String.join("\t", "relationship", x.partition().value(), x.type().value(), x.from().type().value(),
                x.from().nativeId().value(), x.to().type().value(), x.to().nativeId().value())).sorted().forEach(rows::add);
        o.result().coverage().stream().map(x -> String.join("\t", "coverage", x.partition().value(), x.type().value(), x.status().name(),
                x.type() instanceof io.identivyr.observation.ObjectType ? "OBJECT" : "RELATIONSHIP")).sorted().forEach(rows::add);
        Files.createDirectories(out);
        Files.write(out.resolve("golden-cases.tsv"), cases);
        Files.write(out.resolve("golden-observations.tsv"), rows);
    }

    /** The roles and databases of a script with the prefix that keeps them apart from anything else. */
    static String prefixed(String sql) {
        return sql.replaceAll("\\b([gu]_[a-z0-9_]+)\\b", PREFIX + "$1").replaceAll("DATABASE (golden|closed|own_revoked)", "DATABASE " + PREFIX + "$1");
    }

    static Thing named(Connection c, String kind, String name, String db) throws SQLException {
        String dbOid = one(c, "SELECT oid FROM pg_database WHERE datname = '" + db + "'");
        return switch (kind) {
            case "role" -> new Thing(Target.ROLE, null, null, null, name, null, one(c, "SELECT '" + name + "'::regrole::oid"), 0);
            case "database" -> {
                String oid = one(c, "SELECT oid FROM pg_database WHERE datname = '" + name + "'");
                yield new Thing(Target.DATABASE, name, oid, null, name, null, oid, 0);
            }
            case "schema" -> new Thing(Target.SCHEMA, db, dbOid, name, name, null, one(c, "SELECT '" + name + "'::regnamespace::oid"), 0);
            default -> {
                String[] n = name.split("\\.");
                String oid = one(c, "SELECT '" + n[0] + "." + n[1] + "'::regclass::oid");
                int column = kind.equals("column") ? Integer.parseInt(one(c, "SELECT attnum FROM pg_attribute WHERE attrelid = " + oid
                        + " AND attname = '" + n[2] + "'")) : 0;
                yield new Thing(column > 0 ? Target.COLUMN : Target.RELATION, db, dbOid, n[0], n[1], kind, oid, column);
            }
        };
    }

    static String one(Connection c, String sql) throws SQLException {
        return column(c, sql).getFirst();
    }

    // --- The server's own answers -------------------------------------------------------------------------------------

    /** Asked in the database of the object: there, and only there, its owner is {@code pg_database_owner}. */
    private static List<Boolean> ask(Connection c, List<Question> questions) throws SQLException {
        Boolean[] out = new Boolean[questions.size()];
        Map<String, List<Integer>> by = new LinkedHashMap<>();
        for (int i = 0; i < out.length; i++) {
            Question q = questions.get(i);
            boolean sequence = "sequence".equals(q.thing().kind()) && Set.of("USAGE", "SELECT", "UPDATE").contains(q.privilege());
            by.computeIfAbsent(switch (q.thing().target()) {
                case ROLE -> "pg_has_role(r, o, p)";
                case DATABASE -> "has_database_privilege(r, o, p)";
                case SCHEMA -> "has_schema_privilege(r, o, p)";
                case RELATION -> sequence ? "has_sequence_privilege(r, o, p)" : "has_table_privilege(r, o, p)";
                case COLUMN -> "has_column_privilege(r, o, n, p)";
            }, k -> new ArrayList<>()).add(i);
        }
        for (Map.Entry<String, List<Integer>> e : by.entrySet()) {
            List<Question> qs = e.getValue().stream().map(questions::get).toList();
            try (PreparedStatement s = c.prepareStatement("SELECT " + e.getKey() + " FROM unnest(?::oid[], ?::oid[], ?::int2[], ?::text[]) "
                    + "WITH ORDINALITY AS q (r, o, n, p, i) ORDER BY i")) {
                s.setArray(1, c.createArrayOf("text", qs.stream().map(q -> q.role().oid()).toArray()));
                s.setArray(2, c.createArrayOf("text", qs.stream().map(q -> q.thing().oid()).toArray()));
                s.setArray(3, c.createArrayOf("text", qs.stream().map(q -> "" + q.thing().column()).toArray()));
                s.setArray(4, c.createArrayOf("text", qs.stream().map(Question::privilege).toArray()));
                try (ResultSet r = s.executeQuery()) {
                    for (int i : e.getValue()) {
                        r.next();
                        boolean yes = r.getBoolean(1);
                        out[i] = r.wasNull() ? null : yes;
                    }
                }
            }
        }
        return Arrays.asList(out);
    }

    // --- Samples ------------------------------------------------------------------------------------------------------

    static void realRequests(Path fixtures) throws IOException {
        for (String line : Files.readAllLines(fixtures.resolve("requests.tsv"))) {
            String[] f = line.split("\t");
            if (!line.startsWith("#") && f[5].equals("true")) {
                REAL.add(f[0] + " " + f[1] + " " + f[2]);
            }
        }
    }

    private static void samples(List<Server> servers, Path fixtures, long seed, int samples, int published, Path report) throws Exception {
        realRequests(fixtures);
        long start = System.nanoTime();
        PublishedPostgresql store = published > 0 ? new PublishedPostgresql() : null;
        List<Future<?>> all = new ArrayList<>();
        try (ExecutorService each = Executors.newFixedThreadPool(servers.size())) {
            for (Server s : servers) {
                all.add(each.submit(() -> {
                    for (int i = 0; i < samples; i++) {
                        new Sample(s, seed * 1_000_003 + i * 31L + s.version()).compare(i < published ? store : null, seed + "/" + i + "/" + s.version());
                        clean(s);
                    }
                    return null;
                }));
            }
        }
        for (Future<?> f : all) {
            f.get();
        }
        System.out.println((System.nanoTime() - start) / 1_000_000_000 + " s");
        List<String> out = new ArrayList<>(List.of("seed\t" + seed, "servers\t" + servers.stream().map(s -> "" + s.version()).toList(), "samples\t" + samples + " on each server"));
        COUNTS.forEach((k, v) -> out.add(k + "\t" + v));
        out.addAll(digests());
        out.addAll(WRONG.stream().map(w -> "WRONG\t" + w).toList());
        Files.write(report, out);
        out.forEach(System.out::println);
    }

    /** One configuration of roles, memberships, databases, schemas and relations, made from a seed. */
    static final class Sample {

        final Server server;
        final Random r;
        final List<Role> roles = new ArrayList<>();
        final List<Thing> things = new ArrayList<>();
        final List<String> databases = List.of(PREFIX + "a", PREFIX + "b");
        final List<String> schemas = new ArrayList<>();
        String noConnect;

        Sample(Server server, long seed) {
            this.server = server;
            this.r = new Random(seed);
        }

        boolean chance(double p) {
            return r.nextDouble() < p;
        }

        <T> T pick(List<T> from) {
            return from.get(r.nextInt(from.size()));
        }

        String role() {
            return chance(.06) ? "pg_database_owner" : chance(.1) ? pick(List.of("pg_read_all_data", "pg_write_all_data", "pg_monitor", "pg_read_all_stats")) : PREFIX + "r" + r.nextInt(8);
        }

        private String grantee() {
            return chance(.15) ? "PUBLIC" : role();
        }

        void create() throws SQLException {
            try (Connection c = server.superuser("postgres")) {
                run(c, "CREATE ROLE " + DISCOVERY + " LOGIN NOINHERIT");
                for (int i = 0; i < 8; i++) {
                    run(c, "CREATE ROLE " + PREFIX + "r" + i + (chance(.3) ? " NOINHERIT" : "") + (chance(.07) ? " SUPERUSER" : "")
                            + (chance(.1) ? " CREATEROLE" : ""));
                }
                memberships(c);
                for (String d : databases) {
                    run(c, "CREATE DATABASE " + d + " OWNER " + PREFIX + "r" + r.nextInt(8));
                    if (chance(.15)) {
                        run(c, "ALTER DATABASE " + d + " OWNER TO " + pick(List.of("pg_database_owner", "pg_read_all_data", "pg_monitor")));
                        count("databases owned by a predefined role");
                    }
                    if (chance(.4)) {
                        run(c, "REVOKE " + pick(List.of("ALL", "CONNECT", "TEMPORARY")) + " ON DATABASE " + d + " FROM PUBLIC");
                    }
                    if (chance(.3)) {
                        run(c, "REVOKE ALL ON DATABASE " + d + " FROM " + owner(c, "SELECT datdba FROM pg_database WHERE datname = '" + d + "'"));
                    }
                    for (int i = r.nextInt(4); i > 0; i--) {
                        String to = chance(.12) ? "pg_database_owner" : grantee();
                        // The connector refuses to run as a role that may create objects, and PUBLIC would let it.
                        run(c, "GRANT " + pick(to.equals("PUBLIC") ? List.of("CONNECT", "TEMPORARY") : List.of("CONNECT", "TEMPORARY", "CREATE", "ALL"))
                                + " ON DATABASE " + d + " TO " + to);
                        if (to.equals("pg_database_owner")) {
                            count("privileges of a database for pg_database_owner");
                        }
                    }
                    if (noConnect == null && chance(.12)) {
                        noConnect = d;
                        run(c, "REVOKE CONNECT ON DATABASE " + d + " FROM PUBLIC");
                    } else if (!has(c, d)) {
                        run(c, "GRANT CONNECT ON DATABASE " + d + " TO " + DISCOVERY);
                    }
                    String oid = one(c, "SELECT oid FROM pg_database WHERE datname = '" + d + "'");
                    things.add(new Thing(Target.DATABASE, d, oid, null, d, null, oid, 0));
                }
            }
            for (Thing d : List.copyOf(things)) {
                try (Connection c = server.superuser(d.database())) {
                    objects(c, d);
                }
            }
            try (Connection c = server.superuser("postgres")) {
                for (String line : column(c, "SELECT rolname || ' ' || oid FROM pg_roles WHERE rolname LIKE '" + PREFIX.replace("_", "\\_")
                        + "%' OR rolname IN ('postgres', 'pg_read_all_data', 'pg_write_all_data', 'pg_maintain', 'pg_database_owner', 'pg_monitor', 'pg_read_all_stats', "
                        + "'pg_read_all_settings') ORDER BY oid")) {
                    roles.add(new Role(line.split(" ")[0], line.split(" ")[1]));
                }
            }
            roles.stream().filter(x -> !x.name().equals("pg_database_owner")).forEach(x -> things.add(new Thing(Target.ROLE, null, null, null, x.name(), null, x.oid(), 0)));
        }

        private boolean has(Connection c, String database) throws SQLException {
            return one(c, "SELECT has_database_privilege('" + DISCOVERY + "', '" + database + "', 'CONNECT')").equals("t");
        }

        private static String owner(Connection c, String sql) throws SQLException {
            return one(c, "SELECT (" + sql + ")::regrole");
        }

        private void memberships(Connection c) throws SQLException {
            for (int i = 0; i < 8; i++) {
                for (int j = i + 1; j < 8; j++) {
                    if (chance(.22)) {
                        // The order of the roles is not that of their OIDs: an edge may go either way, but never in a circle.
                        run(c, "GRANT " + PREFIX + "r" + j + " TO " + PREFIX + "r" + i + options());
                    }
                }
                for (String p : List.of("pg_read_all_data", "pg_write_all_data", "pg_maintain", "pg_monitor")) {
                    if (chance(.06) && (server.version() > 16 || !p.equals("pg_maintain"))) {
                        run(c, "GRANT " + p + " TO " + PREFIX + "r" + i + options());
                    }
                }
            }
            for (String p : List.of("pg_read_all_data", "pg_monitor", "pg_read_all_stats")) {
                if (chance(.4)) {
                    try {
                        run(c, "GRANT " + PREFIX + "r" + (5 + r.nextInt(3)) + " TO " + p + options());
                        count("predefined roles made members");
                    } catch (SQLException e) {
                        count("a membership in a circle that the server refused");
                    }
                }
            }
            // The same membership once more, from another grantor.
            for (String again : column(c, "SELECT format('SET ROLE %s; GRANT %s TO %s', a.member::regrole, a.roleid::regrole, m.member::regrole) FROM pg_auth_members a "
                    + "JOIN pg_auth_members m ON m.roleid = a.roleid AND m.member <> a.member JOIN pg_roles x ON x.oid = a.member WHERE a.admin_option "
                    + "AND a.roleid >= 16384 ORDER BY 1 LIMIT 3")) {
                try {
                    run(c, again + options());
                } catch (SQLException e) {
                    count("a second grant of a membership that the server refused");
                }
                run(c, "RESET ROLE");
            }
        }

        private String options() {
            return " WITH INHERIT " + chance(.65) + ", SET " + chance(.65) + ", ADMIN " + chance(.25);
        }

        private void objects(Connection c, Thing d) throws SQLException {
            run(c, "CREATE FOREIGN DATA WRAPPER w; CREATE SERVER w FOREIGN DATA WRAPPER w");
            run(c, "CREATE SCHEMA base; CREATE TABLE base.base (id int, a int); GRANT USAGE ON SCHEMA base TO PUBLIC; GRANT ALL ON base.base TO PUBLIC");
            for (String s : List.of("s", "t")) {
                run(c, "CREATE SCHEMA " + s + " AUTHORIZATION " + role());
                acl(c, "SCHEMA " + s, List.of("USAGE", "CREATE"), null);
            }
            for (String s : List.of("s", "t", "public")) {
                String oid = one(c, "SELECT '" + s + "'::regnamespace::oid");
                things.add(new Thing(Target.SCHEMA, d.database(), d.oid(), s, s, null, oid, 0));
                if (!s.equals("t") || chance(.7)) {
                    schemas.add(d.database() + "." + s);
                }
                for (int i = 0; i < 3; i++) {
                    relation(c, d, s, "o" + i, pick(KINDS));
                }
            }
        }

        private void relation(Connection c, Thing d, String schema, String name, String kind) throws SQLException {
            String o = schema + "." + name;
            run(c, switch (kind) {
                case "table" -> "CREATE TABLE " + o + " (id int, a int)";
                case "partitioned-table" -> "CREATE TABLE " + o + " (id int, a int) PARTITION BY LIST (id); CREATE TABLE " + o + "_p PARTITION OF " + o + " DEFAULT";
                case "view" -> "CREATE VIEW " + o + " AS SELECT id, a FROM base.base";
                case "materialized-view" -> "CREATE MATERIALIZED VIEW " + o + " AS SELECT 1 AS id, 2 AS a";
                case "foreign-table" -> "CREATE FOREIGN TABLE " + o + " (id int, a int) SERVER w";
                default -> "CREATE SEQUENCE " + o;
            });
            boolean sequence = kind.equals("sequence");
            String owner = role();
            run(c, "ALTER " + switch (kind) {
                case "view" -> "VIEW ";
                case "materialized-view" -> "MATERIALIZED VIEW ";
                case "foreign-table" -> "FOREIGN TABLE ";
                case "sequence" -> "SEQUENCE ";
                default -> "TABLE ";
            } + o + " OWNER TO " + owner);
            List<String> privileges = sequence ? List.of("USAGE", "SELECT", "UPDATE")
                    : TABLE_PRIVILEGES.stream().filter(p -> server.version() > 16 || !p.equals("MAINTAIN")).toList();
            acl(c, (sequence ? "SEQUENCE " : "TABLE ") + o, privileges, sequence ? null : o);
            if (kind.endsWith("table") && !kind.equals("foreign-table") && chance(.5)) {
                run(c, "ALTER TABLE " + o + " ADD z int; GRANT ALL (z) ON " + o + " TO PUBLIC; ALTER TABLE " + o + " DROP COLUMN z");
                count("columns dropped with their privileges");
            }
            add(c, d, schema, name, kind);
            if (kind.equals("partitioned-table")) {
                add(c, d, schema, name + "_p", "table");
            }
        }

        private void add(Connection c, Thing d, String schema, String name, String kind) throws SQLException {
            String oid = one(c, "SELECT '" + schema + "." + name + "'::regclass::oid");
            for (int column : new int[] {0, 1, 2, MISSING}) {
                things.add(new Thing(column == 0 ? Target.RELATION : Target.COLUMN, d.database(), d.oid(), schema, name, kind, oid, column));
            }
        }

        private void acl(Connection c, String object, List<String> privileges, String columnsOf) throws SQLException {
            if (chance(.3)) {
                return;
            }
            String name = object.substring(object.indexOf(' ') + 1);
            String owner = object.startsWith("SCHEMA") ? owner(c, "SELECT nspowner FROM pg_namespace WHERE nspname = '" + name + "'")
                    : owner(c, "SELECT relowner FROM pg_class WHERE oid = '" + name + "'::regclass");
            if (chance(.35)) {
                run(c, "REVOKE " + (chance(.5) ? "ALL" : pick(privileges)) + " ON " + object + " FROM " + owner);
            }
            for (int i = r.nextInt(5); i > 0; i--) {
                String to = grantee();
                String privilege = chance(.1) ? "ALL" : pick(privileges);
                if (to.equals("PUBLIC") && object.startsWith("SCHEMA")) {
                    privilege = "USAGE";
                }
                boolean column = columnsOf != null && COLUMN_PRIVILEGES.contains(privilege) && chance(.4);
                String option = !to.equals("PUBLIC") && chance(.2) ? " WITH GRANT OPTION" : "";
                run(c, "GRANT " + privilege + (column ? pick(List.of(" (id)", " (a)", " (id, a)")) : "") + " ON " + object + " TO " + to + option);
                if (!option.isEmpty() && !to.startsWith("pg_")) {
                    regrant(c, privilege, object, to);
                }
            }
        }

        /** The same privilege, granted on by one who got it with GRANT OPTION: another entry, of another grantor. */
        private void regrant(Connection c, String privilege, String object, String by) throws SQLException {
            run(c, "SET ROLE " + by);
            try {
                run(c, "GRANT " + privilege + " ON " + object + " TO " + PREFIX + "r" + r.nextInt(8));
            } catch (SQLException e) {
                count("a grant by another grantor that the server refused");
            }
            run(c, "RESET ROLE");
        }

        List<Question> questions() {
            List<Question> out = new ArrayList<>();
            for (Role role : roles) {
                for (Thing t : things) {
                    List<String> privileges = switch (t.target()) {
                        case ROLE -> List.of("MEMBER", "USAGE", "SET");
                        case DATABASE -> List.of("CREATE", "CONNECT", "TEMPORARY");
                        case SCHEMA -> List.of("CREATE", "USAGE");
                        case RELATION -> Stream.concat(TABLE_PRIVILEGES.stream(), Stream.of("USAGE")).toList();
                        case COLUMN -> COLUMN_PRIVILEGES;
                    };
                    privileges.forEach(p -> out.add(new Question(role, t, p)));
                }
            }
            return out;
        }

        /** Whether a statement can need it, by {@code requests.tsv} and not by the evaluator. */
        boolean exists(Question q) {
            return switch (q.thing().target()) {
                case RELATION -> REAL.contains(server.version() + " " + q.thing().kind() + " " + q.privilege());
                case COLUMN -> REAL.contains(server.version() + " " + q.thing().kind() + " " + q.privilege() + "(column)");
                default -> true;
            };
        }

        Map<Question, Boolean> oracle(List<Question> questions) throws SQLException {
            Map<Question, Boolean> out = new HashMap<>();
            Map<String, List<Question>> by = new TreeMap<>();
            questions.stream().filter(this::exists).forEach(q -> by.computeIfAbsent(q.thing().target() == Target.ROLE ? "postgres" : q.thing().database(),
                    k -> new ArrayList<>()).add(q));
            for (Map.Entry<String, List<Question>> e : by.entrySet()) {
                try (Connection c = server.superuser(e.getKey())) {
                    List<Boolean> answers = ask(c, e.getValue());
                    for (int i = 0; i < answers.size(); i++) {
                        out.put(e.getValue().get(i), answers.get(i));
                    }
                }
            }
            return out;
        }

        void compare(PublishedPostgresql store, String name) throws Exception {
            create();
            String source = "pg-" + name.replace('/', '-');
            Observed observed = discover(server, source, databases, schemas);
            List<Question> questions = questions();
            Map<Question, Boolean> oracle = oracle(questions);
            if (!discover(server, source, databases, schemas).content().equals(observed.content())) {
                throw new IllegalStateException("the cluster changed under sample " + name);
            }
            count("samples");
            PgWorld world = observed.world();
            Set<EntryKey> open = new HashSet<>();
            observed.result().coverage().stream().filter(c -> c.status() != CoverageStatus.COMPLETE).forEach(c -> open.add(new EntryKey(c.partition().value(),
                    c.type() instanceof io.identivyr.observation.ObjectType ? Kind.OBJECT : Kind.RELATIONSHIP, c.type().value())));
            count(noConnect == null ? "samples with every database read" : "samples with a database that discovery cannot enter");
            PostgresqlFacts facts = world.facts();
            Map<Question, AccessResult> answers = new HashMap<>();
            for (Question q : questions) {
                AccessResult a = PgWorld.ask(facts, q.query(PgWorld.SOURCE));
                answers.put(q, a);
                boolean covered = q.thing().target() == Target.ROLE || q.thing().target() == Target.DATABASE || !q.thing().database().equals(noConnect)
                        && (q.thing().target() == Target.SCHEMA || schemas.contains(q.thing().database() + "." + q.thing().schema()));
                judge(name, q, a, oracle.get(q), covered);
            }
            said(name, questions, answers, oracle);
            limits(name, questions, answers, oracle);
            degraded(name, world, questions, oracle);
            attempts(name, questions, answers);
            if (store != null) {
                published(store, name, source, observed, questions, answers);
            }
        }

        /** What a repetition is compared by: one digest for the questions of the sample, one for its answers. */
        private void said(String name, List<Question> questions, Map<Question, AccessResult> answers, Map<Question, Boolean> oracle) throws Exception {
            Set<String> asked = new TreeSet<>();
            Set<String> answered = new TreeSet<>();
            for (Question q : questions) {
                Thing t = q.thing();
                String what = String.join(" ", q.role().name(), t.target().name(), String.valueOf(t.database()), t.sql(), String.valueOf(t.kind()), "" + t.column(), q.privilege());
                AccessResult a = answers.get(q);
                asked.add(what);
                answered.add(what + " " + a.outcome() + " " + a.currency() + " " + a.reasons().stream().map(Reason::code).distinct().sorted().toList() + " " + oracle.get(q));
            }
            say("questions", name + " " + digest(asked));
            say("answers", name + " " + digest(answered));
        }

        private void judge(String name, Question q, AccessResult a, Boolean oracle, boolean covered) {
            count("questions");
            Set<String> codes = new TreeSet<>();
            a.reasons().forEach(x -> codes.add(x.code()));
            if (!exists(q)) {
                count("not a request");
                boolean rightly = covered ? codes.equals(Set.of("no-such-request")) || q.thing().target() == Target.COLUMN
                        && "sequence".equals(q.thing().kind()) && codes.equals(Set.of("columns-not-observed")) : a.outcome() == Outcome.UNKNOWN;
                if (!rightly) {
                    wrong(name + " answers what is no request: " + q + " " + a.outcome() + " " + a.reasons());
                }
                return;
            }
            if (a.outcome() == Outcome.UNKNOWN) {
                codes.forEach(x -> count("reason: " + x + " in " + q.thing().partition()));
                boolean sequenceColumn = q.thing().target() == Target.COLUMN && "sequence".equals(q.thing().kind());
                if (sequenceColumn && codes.equals(Set.of("columns-not-observed"))) {
                    count("UNKNOWN: a column of a sequence, which the connector does not read");
                } else if (!covered && codes.contains("object-not-observed")) {
                    count("UNKNOWN: not covered by the discovery");
                } else if (noConnect != null && codes.stream().allMatch(x -> x.startsWith("coverage-")) && !Boolean.TRUE.equals(oracle)) {
                    count("UNKNOWN: a run that could not read everything proves no absence");
                } else {
                    wrong(name + " unexplained UNKNOWN: " + q + " " + a.reasons());
                }
                return;
            }
            if (!covered) {
                wrong(name + " decided without coverage: " + q);
            }
            if (q.thing().column() == MISSING) {
                // The server says NULL. The evaluator cannot know that the column does not exist, and says so in a CONFIRMED.
                count("decided about a column that does not exist");
                if (oracle != null || a.outcome() == Outcome.CONFIRMED && !witnessed(a).contains("column-not-observed")) {
                    wrong(name + " missing column: " + q + " " + oracle);
                }
                return;
            }
            boolean yes = a.outcome() == Outcome.CONFIRMED;
            count("decided");
            count("decided: " + a.outcome());
            count("decided on " + server.version());
            count("decided: " + q.thing().target() + " " + a.outcome());
            if (oracle == null || yes != oracle) {
                count("false: " + a.outcome());
                wrong(name + " DISAGREEMENT: " + q + " evaluator " + a.outcome() + " " + a.reasons() + ", server " + oracle);
            }
        }

        private static Set<String> witnessed(AccessResult a) {
            Set<String> out = new TreeSet<>();
            ((AccessResult.Confirmed) a).witness().steps().forEach(s -> out.addAll(s.findings()));
            return out;
        }

        /** The reasons a DENIED carries say what they mean: compared with what the server says about the other roles. */
        private void limits(String name, List<Question> questions, Map<Question, AccessResult> answers, Map<Question, Boolean> oracle) throws SQLException {
            if (noConnect != null) {
                return;
            }
            Map<String, Set<String>> switches = new HashMap<>();
            Map<String, Set<String>> changes = new HashMap<>();
            Map<String, String> owner = new HashMap<>();
            for (Thing d : things.stream().filter(t -> t.target() == Target.DATABASE).toList()) {
                try (Connection c = server.superuser(d.database())) {
                    column(c, "SELECT a.oid || ' ' || b.oid FROM pg_roles a, pg_roles b WHERE a.oid <> b.oid AND pg_has_role(a.oid, b.oid, 'SET')").forEach(x ->
                            switches.computeIfAbsent(d.database() + " " + x.split(" ")[0], k -> new TreeSet<>()).add(x.split(" ")[1]));
                    // Roles that any option of a membership leads to, step by step.
                    column(c, "WITH RECURSIVE e(m, r) AS (SELECT member, roleid FROM pg_auth_members WHERE inherit_option OR set_option OR admin_option UNION "
                            + "SELECT datdba, 6171 FROM pg_database WHERE datname = current_database()), x(a, b) AS (SELECT m, r FROM e UNION SELECT x.a, e.r FROM x "
                            + "JOIN e ON e.m = x.b) SELECT a || ' ' || b FROM x WHERE a <> b").forEach(x ->
                            changes.computeIfAbsent(d.database() + " " + x.split(" ")[0], k -> new TreeSet<>()).add(x.split(" ")[1]));
                    column(c, "SELECT 'RELATION' || oid || ' ' || relowner FROM pg_class UNION ALL SELECT 'SCHEMA' || oid || ' ' || nspowner FROM pg_namespace "
                            + "UNION ALL SELECT 'DATABASE' || oid || ' ' || datdba FROM pg_database").forEach(x -> owner.put(d.database() + x.split(" ")[0], x.split(" ")[1]));
                }
            }
            Map<String, Set<String>> holders = new HashMap<>();
            oracle.forEach((q, yes) -> {
                if (Boolean.TRUE.equals(yes)) {
                    holders.computeIfAbsent(q.thing() + q.privilege(), k -> new TreeSet<>()).add(q.role().oid());
                }
            });
            for (Question q : questions) {
                AccessResult a = answers.get(q);
                if (a.outcome() != Outcome.DENIED || q.thing().column() == MISSING) {
                    continue;
                }
                boolean role = q.thing().target() == Target.ROLE;
                Set<String> through = others(switches, q);
                through.retainAll(holders.getOrDefault(q.thing() + q.privilege(), Set.of()));
                Set<String> change = others(changes, q);
                String own = role ? null : owner.get(q.thing().database() + (q.thing().target() == Target.COLUMN ? Target.RELATION : q.thing().target()) + q.thing().oid());
                boolean owns = own != null && (own.equals(q.role().oid()) || change.contains(own));
                change.retainAll(holders.getOrDefault(q.thing() + q.privilege(), Set.of()));
                boolean session = q.thing().target() == Target.DATABASE && q.privilege().equals("CONNECT");
                compareLimit(name, q, a, "role-change-available", (session || through.isEmpty()) && !change.isEmpty());
                compareLimit(name, q, a, "owner-can-grant", owns);
                compareLimit(name, q, a, "indirect-paths-not-modelled", true);
                if (role) {
                    count("DENIED about a role whose limits were compared");
                }
                boolean said = a.reasons().stream().map(Reason::code).anyMatch("identity-switch-available"::equals);
                count("DENIED whose identity switch was compared");
                if (said) {
                    count("DENIED with an identity switch");
                }
                if (said == through.isEmpty()) {
                    wrong(name + " identity switch: " + q + " " + a.reasons() + ", server " + through);
                }
            }
        }

        private void compareLimit(String name, Question q, AccessResult a, String limit, boolean server) {
            boolean said = a.reasons().stream().map(Reason::code).anyMatch(limit::equals);
            if (said) {
                count("DENIED with " + limit);
            }
            if (said != server) {
                wrong(name + " " + limit + ": " + q + " " + a.reasons() + ", server " + server);
            }
        }

        /** The roles that this one leads to: where the object is, or for a question about a role in every database and so without its owner. */
        private Set<String> others(Map<String, Set<String>> reached, Question q) {
            if (q.thing().target() != Target.ROLE) {
                return new TreeSet<>(reached.getOrDefault(q.thing().database() + " " + q.role().oid(), Set.of()));
            }
            Set<String> out = null;
            for (String d : databases) {
                Set<String> here = new TreeSet<>(reached.getOrDefault(d + " " + q.role().oid(), Set.of()));
                if (out == null) {
                    out = here;
                } else {
                    out.retainAll(here);
                }
            }
            if (!q.role().name().equals("postgres")) {
                out.remove("6171");
            }
            return out;
        }

        /** The same world with less known about it, at random. */
        PgWorld forgetful(PgWorld world) {
            PgWorld less = world.copy();
            for (String key : Stream.concat(world.objects.keySet().stream(), world.relationships.keySet().stream()).toList()) {
                if (chance(.04)) {
                    less.state(key, Applicability.UNKNOWN);
                } else if (chance(.04)) {
                    less.state(key, Applicability.UNCERTAIN);
                }
            }
            for (EntryKey k : List.copyOf(less.coverage.keySet())) {
                if (chance(.05)) {
                    // Half of it is lost, and the run says that it does not know which half.
                    less.objects.entrySet().removeIf(e -> e.getValue().partition().equals(k.partition()) && e.getValue().type().equals(k.type()) && chance(.5));
                    less.relationships.entrySet().removeIf(e -> e.getValue().partition().equals(k.partition()) && e.getValue().type().equals(k.type()) && chance(.5));
                    less.cover(k, io.identivyr.observation.projection.Projection.EntryResult.PARTIAL);
                }
            }
            return less;
        }

        /** What is still decided when knowledge is taken away must still be what the server says. */
        private void degraded(String name, PgWorld world, List<Question> questions, Map<Question, Boolean> oracle) {
            PgWorld less = forgetful(world);
            PostgresqlFacts facts = less.facts();
            for (Question q : questions) {
                AccessResult a = PgWorld.ask(facts, q.query(PgWorld.SOURCE));
                Boolean server = oracle.get(q);
                count("degraded: questions");
                count("degraded: " + a.outcome());
                if (a.outcome() != Outcome.UNKNOWN && q.thing().column() != MISSING && (server == null || server != (a.outcome() == Outcome.CONFIRMED))) {
                    wrong(name + " degraded: " + q + " " + a.outcome() + " " + a.reasons() + ", server " + server);
                }
            }
        }

        /** Runs the statement as the role, with everything else that it needs given to PUBLIC, and takes it back. */
        private void attempts(String name, List<Question> questions, Map<Question, AccessResult> answers) throws SQLException {
            for (Thing d : things.stream().filter(t -> t.target() == Target.DATABASE).toList()) {
                List<Question> some = new ArrayList<>(questions.stream().filter(q -> q.thing().target() == Target.RELATION && d.database().equals(q.thing().database())
                        && exists(q) && answers.get(q).outcome() != Outcome.UNKNOWN
                        && !q.role().name().equals("postgres") && !q.role().name().startsWith("pg_")).toList());
                java.util.Collections.shuffle(some, r);
                try (Connection c = server.superuser(d.database())) {
                    run(c, "CREATE SCHEMA idv_mine; GRANT ALL ON SCHEMA idv_mine TO PUBLIC; CREATE FUNCTION idv_mine.t() RETURNS trigger LANGUAGE plpgsql AS "
                            + "'BEGIN RETURN NULL; END'; GRANT USAGE ON SCHEMA s, t, public TO PUBLIC");
                    for (Question q : some.subList(0, Math.min(150, some.size()))) {
                        attempt(name, c, q, answers.get(q));
                    }
                }
            }
        }

        private void attempt(String name, Connection c, Question q, AccessResult a) throws SQLException {
            Set<String> codes = new TreeSet<>();
            a.reasons().forEach(x -> codes.add(x.code()));
            if (codes.contains("granted-on-columns") || codes.contains("columns-not-observed")) {
                count("attempts left out: a grant on columns can be enough for the statement");
                return;
            }
            String o = q.thing().sql();
            String kind = q.thing().kind();
            if (kind.equals("foreign-table")) {
                count("attempts left out: a foreign table without a server behind it");
                return;
            }
            if (kind.equals("materialized-view") && q.privilege().equals("MAINTAIN") || kind.equals("partitioned-table") && Set.of("TRIGGER", "TRUNCATE", "REFERENCES")
                    .contains(q.privilege())) {
                count("attempts left out: the statement needs more than this privilege");
                return;
            }
            String statement = statements(kind, q.privilege(), o, "").getFirst().replace("mine.c", "idv_mine.c").replace("s.t()", "idv_mine.t()");
            if (kind.equals("view") && q.privilege().equals("TRIGGER")) {
                statement = statement.replace("BEFORE", "INSTEAD OF");
            } else if (kind.equals("view") && Set.of("TRUNCATE", "MAINTAIN").contains(q.privilege()) || q.privilege().equals("MAINTAIN") || kind.equals("sequence") && q.privilege().equals("USAGE")) {
                // LOCK takes any of the privileges that write, and nextval UPDATE instead of USAGE: only a DENIED of all of them is a refusal.
                count("attempts left out: the statement accepts other privileges");
                return;
            }
            c.setAutoCommit(false);
            String result = "ok";
            try (Statement s = c.createStatement()) {
                if (q.privilege().equals("REFERENCES")) {
                    s.execute("ALTER TABLE " + o + " ADD UNIQUE (id)");
                }
                s.execute("SET LOCAL ROLE " + q.role().name());
                s.execute(statement);
            } catch (SQLException e) {
                result = e.getSQLState();
            } finally {
                c.rollback();
                c.setAutoCommit(true);
            }
            boolean allowed = !result.equals("42501");
            count("attempts: " + a.outcome() + (result.equals("ok") ? ", and the statement worked" : allowed ? ", and the statement failed later (" + result + ")" : ", and the server refused"));
            if (allowed != (a.outcome() == Outcome.CONFIRMED)) {
                wrong(name + " attempt: " + q + " " + a.outcome() + " " + a.reasons() + ", " + statement + ": " + result);
            }
        }

        /** The same answers after the observation store, the projection and the loader. */
        private void published(PublishedPostgresql store, String name, String source, Observed observed, List<Question> questions,
                Map<Question, AccessResult> answers) {
            PublishedPostgresql.Facts p = store.publish(source, observed.objects(), observed.relationships(), observed.result());
            PostgresqlFacts facts = new PostgresqlFacts(p.state(), p.objects(), p.relationships(), p.coverage());
            count("samples through the store, the projection and the loader");
            for (Question q : questions) {
                AccessResult a = new PostgresqlEvaluator().evaluate(q.query(source), facts, PostgresqlEvaluator.provenance(p.context(), source));
                count("compared with the answer from the projection");
                AccessResult direct = answers.get(q);
                if (a.outcome() != direct.outcome() || !reasons(a, source).equals(reasons(direct, PgWorld.SOURCE)) || !a.currency().equals(direct.currency())) {
                    wrong(name + " the projection changes the answer: " + q + " " + direct.outcome() + " " + direct.currency() + " " + direct.reasons()
                            + ", then " + a.outcome() + " " + a.currency() + " " + a.reasons());
                }
            }
        }

        /** Without the reasons that only say how each entry was not covered: the store knows more about that than a coverage status. */
        private static Set<String> reasons(AccessResult a, String source) {
            Set<String> out = new TreeSet<>();
            a.reasons().stream().filter(x -> a.outcome() != Outcome.UNKNOWN || x.code().endsWith("-not-observed") || x.code().equals("no-such-request"))
                    .filter(x -> !x.code().equals("run-outcome-partial"))
                    .forEach(x -> out.add(x.code() + " " + x.detail().replace(source + "/", "")));
            return out;
        }
    }
}
