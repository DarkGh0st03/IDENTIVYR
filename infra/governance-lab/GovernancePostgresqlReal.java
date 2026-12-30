package io.identivyr.access.postgresql;

import io.identivyr.access.postgresql.PostgresqlDifferential.Observed;
import io.identivyr.access.postgresql.PostgresqlDifferential.Server;
import io.identivyr.app.core.projection.PublishedGovernance;
import io.identivyr.governance.Assessment;
import io.identivyr.governance.Assessment.Outcome;
import io.identivyr.governance.Comparison;
import io.identivyr.governance.Comparison.Change;
import io.identivyr.governance.Comparison.Open;
import io.identivyr.governance.Evaluation;
import io.identivyr.governance.Finding;
import io.identivyr.governance.Rule;
import java.nio.file.Files;
import java.nio.file.Path;
import java.sql.Connection;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Random;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.stream.Collectors;
import java.util.stream.Stream;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

/**
 * G08 against a real PostgreSQL server (ADR-051 point 19). The query that writes the declarations
 * (tools/governance/postgresql-approvals.sql) runs as the discovery login; the real connector discovers the server as the same
 * login; the real store, projection and rules answer. Then the server is changed, one kind of change at a time and after that at
 * random, and every answer is compared with one computed here from {@code pg_auth_members} and {@code aclexplode}, read by the
 * superuser. The approvals stay those of before the changes. Disposable server on the loopback interface only.
 *
 * <p>args: the query, the number of random rounds, the seed
 */
public final class GovernancePostgresqlReal {

    private static final String P = PostgresqlDifferential.PREFIX;
    private static final String LOGIN = PostgresqlDifferential.DISCOVERY;
    private static final List<String> DATABASES = List.of(P + "shop", P + "stock");
    /** The connector reads plain names only. Those of the tables and the roles are not plain: see {@link #setup}. */
    private static final List<String> SCHEMAS = List.of("sales", "old_stock");
    private static final List<String> ROLES = Stream.of("owner", "readers", "writers", "ann", "bob", "Cara \"x\" to public", "public_role").map(r -> P + r).toList();

    private static final JsonMapper JSON = JsonMapper.builder().build();

    /** A privilege as {@code SELECT}, or {@code SELECT*} if it can be granted on. */
    record Row(String id, Set<String> gives) {
    }

    /** The catalogs, by names. The keys are written as the product writes the object of an approval. */
    static final class Catalog {
        final Map<String, List<Row>> rows = new TreeMap<>();
        /** Rows that no approval is needed for, because the grantee owns the object. */
        final Set<String> owned = new TreeSet<>();
        /** What is there without a row, by the same key. */
        final Map<String, Set<String>> builtIn = new HashMap<>();

        Set<String> all(String key) {
            Set<String> out = new TreeSet<>(builtIn.getOrDefault(key, Set.of()));
            rows.getOrDefault(key, List.of()).forEach(r -> out.addAll(r.gives()));
            return closed(out);
        }
    }

    private static Set<String> closed(Set<String> gives) {
        Set<String> out = new TreeSet<>(gives);
        gives.stream().filter(g -> g.endsWith("*")).forEach(g -> out.add(g.substring(0, g.length() - 1)));
        return out;
    }

    static String quoted(String name) {
        return '"' + name.replace("\"", "\"\"") + '"';
    }

    static Catalog read(Server server) throws SQLException {
        Catalog out = new Catalog();
        try (Connection c = server.superuser("postgres")) {
            each(c, "SELECT a.oid, r.rolname, m.rolname, a.admin_option, a.inherit_option, a.set_option FROM pg_auth_members a "
                    + "JOIN pg_authid r ON r.oid = a.roleid JOIN pg_authid m ON m.oid = a.member", r -> {
                        Set<String> gives = new TreeSet<>();
                        for (int i = 4; i <= 6; i++) {
                            if (r.getBoolean(i)) {
                                gives.add(List.of("admin", "inherit", "set").get(i - 4));
                            }
                        }
                        out.rows.computeIfAbsent(quoted(r.getString(2)) + " to " + quoted(r.getString(3)), k -> new ArrayList<>()).add(new Row(r.getString(1), gives));
                    });
            acl(c, out, "database", "SELECT d.oid::text AS id, quote_name(d.datname) AS name, d.datdba AS owner, d.datacl AS acl FROM pg_database d", null);
        }
        for (String database : DATABASES) {
            try (Connection c = server.superuser(database)) {
                String oid = one(c, "SELECT oid FROM pg_database WHERE datname = current_database()");
                String at = "quote_name(current_database()) || '.' || ";
                acl(c, out, "schema", "SELECT '" + oid + ".' || n.oid AS id, " + at + "quote_name(n.nspname) AS name, n.nspowner AS owner, n.nspacl AS acl "
                        + "FROM pg_namespace n WHERE n.nspname !~ '^pg_(toast_)?temp'", null);
                acl(c, out, "relation", "SELECT '" + oid + ".' || c.oid AS id, " + at + "quote_name(n.nspname) || '.' || quote_name(c.relname) AS name, "
                        + "c.relowner AS owner, c.relacl AS acl FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace "
                        + "WHERE c.relkind IN ('r','v','m','S','p','f') AND n.nspname = ANY (?)", SCHEMAS);
            }
        }
        return out;
    }

    private static void acl(Connection c, Catalog out, String kind, String objects, List<String> schemas) throws SQLException {
        String from = objects.replace("quote_name(", "pg_temp.quote_name(");
        PostgresqlDifferential.run(c, "CREATE OR REPLACE FUNCTION pg_temp.quote_name(n name) RETURNS text LANGUAGE sql AS $$ SELECT '\"' || replace(n::text, '\"', '\"\"') || '\"' $$");
        try (var s = c.prepareStatement("SELECT o.id, o.name, o.owner, a.grantor, a.grantee, r.rolname, a.privilege_type, a.is_grantable FROM (" + from
                + ") o CROSS JOIN LATERAL aclexplode(o.acl) a LEFT JOIN pg_authid r ON r.oid = a.grantee")) {
            if (schemas != null) {
                s.setArray(1, c.createArrayOf("text", schemas.toArray()));
            }
            Map<String, Set<String>> gives = new TreeMap<>();
            Map<String, String> keys = new HashMap<>();
            try (ResultSet r = s.executeQuery()) {
                while (r.next()) {
                    boolean everybody = r.getLong(5) == 0;
                    String id = kind + ":" + r.getString(1) + "/" + (everybody ? "public" : r.getString(5)) + "/" + r.getString(4);
                    String privilege = r.getString(7);
                    keys.put(id, kind + " " + r.getString(2) + " to " + (everybody ? "public" : quoted(r.getString(6))));
                    if (!everybody && r.getLong(5) == r.getLong(3)) {
                        out.owned.add(id);
                    }
                    gives.computeIfAbsent(id, k -> new TreeSet<>());
                    if (kind.equals("database") && everybody && r.getLong(3) == r.getLong(4) && List.of("CONNECT", "TEMPORARY").contains(privilege)) {
                        out.builtIn.computeIfAbsent(keys.get(id), k -> new TreeSet<>()).add(privilege);
                    } else {
                        gives.get(id).add(r.getBoolean(8) ? privilege + "*" : privilege);
                    }
                }
            }
            gives.forEach((id, g) -> out.rows.computeIfAbsent(keys.get(id), k -> new ArrayList<>()).add(new Row(id, g)));
        }
        try (var s = c.prepareStatement("SELECT o.name, r.rolname FROM (" + from + ") o JOIN pg_authid r ON r.oid = o.owner WHERE o.acl IS NULL")) {
            if (schemas != null) {
                s.setArray(1, c.createArrayOf("text", schemas.toArray()));
            }
            try (ResultSet r = s.executeQuery()) {
                while (r.next()) {
                    if (kind.equals("database")) {
                        out.builtIn.put(kind + " " + r.getString(1) + " to public", Set.of("CONNECT", "TEMPORARY"));
                    }
                    out.builtIn.put(kind + " " + r.getString(1) + " to " + quoted(r.getString(2)), Set.of("ALL"));
                }
            }
        }
    }

    /** What is wrong now, by the approvals of before: rows by their identifier, approvals by their name. */
    static Set<String> expected(Map<String, Set<String>> approved, Catalog now) {
        Set<String> out = new TreeSet<>();
        now.rows.forEach((key, rows) -> rows.forEach(r -> {
            if (!now.owned.contains(r.id()) && !closed(approved.getOrDefault(key, Set.of())).containsAll(r.gives()) || membership(key) && !approved.containsKey(key)) {
                out.add(r.id());
            }
        }));
        approved.forEach((key, gives) -> {
            Set<String> there = now.all(key);
            if (!there.contains("ALL") && (!there.containsAll(gives) || membership(key) && !now.rows.containsKey(key))) {
                out.add(key);
            }
        });
        return out;
    }

    private static boolean membership(String key) {
        return key.startsWith("\"");
    }

    /** The declarations as the same names, read from the JSON that the query wrote. */
    static Map<String, Set<String>> approvals(JsonNode entry) {
        Map<String, Set<String>> out = new TreeMap<>();
        for (JsonNode m : entry.get("memberships")) {
            Set<String> gives = Stream.of("admin", "inherit", "set").filter(o -> m.get(o).asBoolean()).collect(Collectors.toCollection(TreeSet::new));
            out.put(quoted(m.get("role").asString()) + " to " + quoted(m.get("member").asString()), gives);
        }
        for (JsonNode g : entry.get("grants")) {
            JsonNode on = g.get("on");
            String name = Stream.of("database", "schema", "name").filter(on::has).map(f -> quoted(on.get(f).asString())).collect(Collectors.joining("."));
            String grantee = g.get("grantee").has("public") ? "public" : quoted(g.at("/grantee/role").asString());
            Set<String> gives = new TreeSet<>();
            g.get("privileges").forEach(p -> gives.add(p.asString()));
            g.get("grantable").forEach(p -> gives.add(p.asString() + "*"));
            out.put(on.get("kind").asString() + " " + name + " to " + grantee, gives);
        }
        return out;
    }

    /** The query in every discovered database, joined as its own text says. */
    static JsonNode generate(Server server, String source, Path query) throws Exception {
        String sql = Files.readString(query).replace(":'source'", "'" + source + "'");
        Set<JsonNode> memberships = new LinkedHashSet<>();
        Set<JsonNode> grants = new LinkedHashSet<>();
        for (String database : DATABASES) {
            try (Connection c = server.open(database, LOGIN)) {
                JsonNode one = JSON.readTree(one(c, sql));
                one.get("memberships").forEach(memberships::add);
                one.get("grants").forEach(grants::add);
            }
        }
        return JSON.valueToTree(Map.of("source", source, "memberships", memberships, "grants", grants));
    }

    private final Server server;
    private final PublishedGovernance core = new PublishedGovernance("pg");
    private int compared;
    private int findings;
    private int differences;
    private final Map<String, Integer> kinds = new TreeMap<>();

    private GovernancePostgresqlReal(Server server) {
        this.server = server;
    }

    private Evaluation evaluate(JsonNode entry) throws Exception {
        Observed o = PostgresqlDifferential.discover(server, core.source(), DATABASES,
                DATABASES.stream().flatMap(d -> SCHEMAS.stream().map(x -> d + "." + x)).toList(), core.now());
        if (!o.result().problems().isEmpty()) {
            throw new IllegalStateException("the discovery is not whole: " + o.result().problems());
        }
        core.publish("postgresql", o.objects(), o.relationships(), o.result());
        return core.server(JSON.convertValue(entry, Object.class));
    }

    /** @param named what one finding must be, besides the comparison; empty for nothing, null to print differences only */
    private void compare(String what, JsonNode entry, Map<String, Set<String>> approved, String named) throws Exception {
        Evaluation e = evaluate(entry);
        Set<String> expected = expected(approved, read(server));
        Set<String> shown = e.findings().stream().filter(f -> f.rule() == Rule.G08).map(f -> f.object().nativeId()).collect(Collectors.toCollection(TreeSet::new));
        e.findings().stream().filter(f -> f.rule() == Rule.G08).forEach(f -> kinds.merge(f.detail().getClass().getSimpleName(), 1, Integer::sum));
        List<String> undecided = e.assessments().stream().filter(a -> a.rule() == Rule.G08 && a.outcome() == Outcome.NOT_EVALUABLE)
                .map(a -> a.object().nativeId() + " " + a.reasons()).toList();
        long judged = e.assessments().stream().filter(a -> a.rule() == Rule.G08).map(Assessment::object).distinct().count();
        compared++;
        findings += shown.size();
        Set<String> extra = new TreeSet<>(shown);
        extra.removeAll(expected);
        Set<String> missed = new TreeSet<>(expected);
        missed.removeAll(shown);
        boolean named0 = named == null || named.isEmpty() || shown.stream().anyMatch(s -> s.matches(named));
        boolean right = extra.isEmpty() && missed.isEmpty() && undecided.isEmpty() && named0;
        if (named != null || !right) {
            System.out.printf("%-86s %3d judged, findings %2d, server %2d  %s%n", what, judged, shown.size(), expected.size(), right ? "MATCH" : "MISMATCH");
        }
        if (!right) {
            differences++;
            System.out.println("    only in the product: " + extra + "\n    only in the server: " + missed + "\n    not decided: " + undecided + (named0 ? "" : "\n    no finding like " + named));
        }
    }

    private void sql(String database, String... statements) throws SQLException {
        try (Connection c = server.superuser(database)) {
            for (String s : statements) {
                PostgresqlDifferential.run(c, s);
            }
        }
    }

    private static String role(String name) {
        return quoted(P + name);
    }

    private void setup() throws SQLException {
        sql("postgres", "CREATE ROLE " + LOGIN + " LOGIN NOINHERIT");
        for (String r : ROLES) {
            sql("postgres", "CREATE ROLE " + quoted(r));
        }
        sql("postgres", "CREATE DATABASE " + DATABASES.get(0) + " OWNER " + role("owner"), "CREATE DATABASE " + DATABASES.get(1),
                "REVOKE ALL ON DATABASE " + DATABASES.get(1) + " FROM PUBLIC", "GRANT CONNECT ON DATABASE " + DATABASES.get(0) + " TO " + LOGIN, "GRANT CONNECT ON DATABASE " + DATABASES.get(1) + " TO " + LOGIN + ", " + role("readers"),
                "GRANT " + role("readers") + " TO " + role("ann"), "GRANT " + role("writers") + " TO " + role("bob") + " WITH ADMIN TRUE, INHERIT FALSE",
                "GRANT " + role("readers") + " TO " + role("writers") + " WITH SET FALSE", "GRANT pg_read_all_data TO " + role("Cara \"x\" to public"));
        for (String d : DATABASES) {
            for (String s : SCHEMAS) {
                String in = quoted(s) + ".";
                sql(d, "CREATE SCHEMA " + quoted(s) + " AUTHORIZATION " + role("owner"), "GRANT USAGE ON SCHEMA " + quoted(s) + " TO " + role("readers") + ", " + role("Cara \"x\" to public"),
                        "SET ROLE " + role("owner"), "CREATE TABLE " + in + "orders (id int, price int)",
                        "CREATE TABLE " + in + "\"Order \"\"Lines\"\"\" (id int)", "CREATE VIEW " + in + "cheap AS SELECT id FROM " + in + "orders",
                        "CREATE SEQUENCE " + in + "numbers", "CREATE TABLE " + in + "parts (id int) PARTITION BY RANGE (id)",
                        "CREATE MATERIALIZED VIEW " + in + "summary AS SELECT 1 AS n", "RESET ROLE",
                        "GRANT SELECT ON " + in + "orders, " + in + "cheap, " + in + "\"Order \"\"Lines\"\"\" TO " + role("readers"),
                        "GRANT SELECT, INSERT, UPDATE ON " + in + "orders TO " + role("writers") + " WITH GRANT OPTION",
                        "GRANT USAGE ON SEQUENCE " + in + "numbers TO " + role("writers"), "GRANT SELECT ON " + in + "parts TO PUBLIC",
                        "GRANT SELECT (price) ON " + in + "orders TO " + role("ann"),
                        "ALTER DEFAULT PRIVILEGES FOR ROLE " + role("owner") + " IN SCHEMA " + quoted(s) + " GRANT SELECT ON TABLES TO " + role("bob"));
            }
        }
        // The same privilege by a second grantor: another row, and the same approval.
        sql(DATABASES.get(0), "SET ROLE " + role("writers"), "GRANT SELECT ON sales.orders TO " + role("ann"), "RESET ROLE", "GRANT SELECT ON sales.orders TO " + role("ann"));
    }

    /** One change of each kind, on a server where nothing else is wrong; each is undone before the next. */
    private void everyKind(JsonNode entry, Map<String, Set<String>> approved) throws Exception {
        String d = DATABASES.get(0);
        String odd = quoted(SCHEMAS.get(1));
        String owner = role("owner");
        String ann = role("ann");
        String bob = role("bob");
        String readers = role("readers");
        String[][] changes = {
            {"a privilege on a table", d, "GRANT DELETE ON sales.orders TO " + bob, "REVOKE DELETE ON sales.orders FROM " + bob, "relation:.*"},
            {"one privilege more than approved", d, "GRANT UPDATE ON sales.orders TO " + readers, "REVOKE UPDATE ON sales.orders FROM " + readers, "relation:.*"},
            {"the right to grant it on", d, "GRANT SELECT ON sales.orders TO " + readers + " WITH GRANT OPTION", "REVOKE GRANT OPTION FOR SELECT ON sales.orders FROM " + readers, "relation:.*"},
            {"a privilege for everybody", d, "GRANT INSERT ON sales.cheap TO PUBLIC", "REVOKE INSERT ON sales.cheap FROM PUBLIC", "relation:.*/public/.*"},
            {"a role whose name begins like PUBLIC", d, "GRANT SELECT ON sales.summary TO " + role("public_role"), "REVOKE SELECT ON sales.summary FROM " + role("public_role"), "relation:.*"},
            {"the sequence", d, "GRANT UPDATE ON SEQUENCE sales.numbers TO " + bob, "REVOKE ALL ON SEQUENCE sales.numbers FROM " + bob, "relation:.*"},
            {"odd names", d, "GRANT SELECT ON " + odd + ".\"Order \"\"Lines\"\"\" TO " + role("Cara \"x\" to public"), "REVOKE ALL ON " + odd + ".\"Order \"\"Lines\"\"\" FROM " + role("Cara \"x\" to public"), "relation:.*"},
            {"CREATE on a schema", d, "GRANT CREATE ON SCHEMA sales TO " + bob, "REVOKE CREATE ON SCHEMA sales FROM " + bob, "schema:.*"},
            {"CREATE on a database", d, "GRANT CREATE ON DATABASE " + d + " TO " + bob, "REVOKE CREATE ON DATABASE " + d + " FROM " + bob, "database:.*"},
            // Not CREATE for everybody: the connector refuses to read as a login that could create something.
            {"CONNECT for everybody, given by another than the owner", d, "GRANT CONNECT ON DATABASE " + d + " TO " + ann + " WITH GRANT OPTION; SET ROLE " + ann + "; GRANT CONNECT ON DATABASE " + d + " TO PUBLIC; RESET ROLE",
                "REVOKE CONNECT ON DATABASE " + d + " FROM " + ann + " CASCADE", "database:.*/public/.*"},
            {"a membership", d, "GRANT " + role("owner") + " TO " + bob, "REVOKE " + role("owner") + " FROM " + bob, "[0-9]+"},
            {"ADMIN on a membership", d, "GRANT " + readers + " TO " + ann + " WITH ADMIN TRUE", "REVOKE ADMIN OPTION FOR " + readers + " FROM " + ann, "[0-9]+"},
            {"INHERIT on a membership", d, "GRANT " + role("writers") + " TO " + bob + " WITH INHERIT TRUE", "GRANT " + role("writers") + " TO " + bob + " WITH INHERIT FALSE", "[0-9]+"},
            {"SET on a membership", d, "GRANT " + readers + " TO " + role("writers") + " WITH SET TRUE", "GRANT " + readers + " TO " + role("writers") + " WITH SET FALSE", "[0-9]+"},
            {"a predefined role", d, "GRANT pg_write_all_data TO " + ann, "REVOKE pg_write_all_data FROM " + ann, "[0-9]+"},
            {"an approved membership taken away", d, "REVOKE " + readers + " FROM " + ann, "GRANT " + readers + " TO " + ann, "\"idv_diff_readers\" to .*"},
            {"an approved option taken away", d, "REVOKE INHERIT OPTION FOR " + readers + " FROM " + ann, "GRANT " + readers + " TO " + ann + " WITH INHERIT TRUE", "\"idv_diff_readers\" to .*"},
            {"an approved privilege taken away", d, "REVOKE SELECT ON sales.cheap FROM " + readers, "GRANT SELECT ON sales.cheap TO " + readers, "relation .*"},
            {"a part of an approved privilege taken away", d, "REVOKE GRANT OPTION FOR UPDATE ON sales.orders FROM " + role("writers"), "GRANT UPDATE ON sales.orders TO " + role("writers") + " WITH GRANT OPTION", "relation .*"},
            {"an approved privilege for everybody taken away", d, "REVOKE SELECT ON sales.parts FROM PUBLIC", "GRANT SELECT ON sales.parts TO PUBLIC", "relation .* to public"},
            {"one of two grantors of the same privilege", d, "REVOKE SELECT ON sales.orders FROM " + ann, "GRANT SELECT ON sales.orders TO " + ann, null},
            {"a column, which is a written limit", d, "GRANT UPDATE (price) ON sales.orders TO " + bob, "REVOKE UPDATE (price) ON sales.orders FROM " + bob, null},
            {"the owner gives itself less", d, "SET ROLE " + owner + "; REVOKE DELETE ON sales.orders FROM " + owner + "; RESET ROLE", "SET ROLE " + owner + "; GRANT DELETE ON sales.orders TO " + owner + "; RESET ROLE", null},
            {"the built-in CONNECT and TEMPORARY taken away", d, "REVOKE ALL ON DATABASE " + d + " FROM PUBLIC", "GRANT CONNECT, TEMPORARY ON DATABASE " + d + " TO PUBLIC", null},
            {"another owner", d, "ALTER TABLE sales.orders OWNER TO " + role("writers"), "ALTER TABLE sales.orders OWNER TO " + owner, null},
            {"a table made again: nothing of what was approved", d, "DROP VIEW " + odd + ".cheap; CREATE VIEW " + odd + ".cheap AS SELECT 1 AS id; ALTER VIEW " + odd + ".cheap OWNER TO " + owner + "; REVOKE ALL ON " + odd + ".cheap FROM " + bob,
                "GRANT SELECT ON " + odd + ".cheap TO " + readers, "relation .*"},
            {"another name of a table", d, "ALTER TABLE " + odd + ".parts RENAME TO pieces", "ALTER TABLE " + odd + ".pieces RENAME TO parts", "relation[: ].*"},
            {"another name of a role", d, "ALTER ROLE " + role("public_role") + " RENAME TO " + quoted(P + "renamed"), "ALTER ROLE " + quoted(P + "renamed") + " RENAME TO " + role("public_role"), null},
        };
        for (String[] c : changes) {
            for (int i = 2; i <= 3; i++) {
                try (Connection x = server.superuser(c[1])) {
                    PostgresqlDifferential.run(x, c[i]);
                }
                if (i == 2) {
                    compare(c[0], entry, approved, c[4] == null ? "" : c[4]);
                }
            }
        }
        newOwner(entry, d, owner, bob);
        compare("everything undone", entry, approved, null);
    }

    /** What becomes of an open finding when its grantee becomes the owner of the table, and when somebody else does again. */
    private void newOwner(JsonNode entry, String database, String owner, String grantee) throws Exception {
        sql(database, "CREATE TABLE sales.handed_over (id int)", "ALTER TABLE sales.handed_over OWNER TO " + owner, "GRANT SELECT ON sales.handed_over TO " + grantee);
        Evaluation before = evaluate(entry);
        List<Open> open = before.findings().stream().filter(f -> f.detail() instanceof Finding.DatabaseGrantDivergence g && g.on().name().equals("handed_over"))
                .map(Open::of).toList();
        sql(database, "ALTER TABLE sales.handed_over OWNER TO " + grantee);
        List<Change> handedOver = changes(before, open, evaluate(entry));
        sql(database, "ALTER TABLE sales.handed_over OWNER TO " + owner);
        List<Change> back = changes(before, open, evaluate(entry));
        sql(database, "DROP TABLE sales.handed_over");
        boolean right = open.size() == 1 && handedOver.equals(List.of(Change.NOT_VERIFIABLE)) && back.equals(List.of(Change.CLOSED_ABSENT));
        System.out.printf("%-86s %s, then %s  %s%n", "the grantee of an open finding becomes the owner, and no longer is", handedOver, back, right ? "MATCH" : "MISMATCH");
        compared++;
        findings += open.size();
        differences += right ? 0 : 1;
    }

    private static List<Change> changes(Evaluation before, List<Open> open, Evaluation now) {
        return Comparison.compare(before.evaluatedAt(), open, now).stream().filter(t -> open.stream().anyMatch(o -> o.key().equals(t.key()))).map(Comparison.Transition::change).toList();
    }

    private void atRandom(JsonNode entry, Map<String, Set<String>> approved, int rounds, long seed) throws Exception {
        Random r = new Random(seed);
        int done = 0;
        int refused = 0;
        for (int round = 0; round < rounds; round++) {
            String d = DATABASES.get(r.nextInt(2));
            try (Connection c = server.superuser(d)) {
                for (int i = 0; i < 3 + r.nextInt(6); i++) {
                    try {
                        PostgresqlDifferential.run(c, statement(r, d));
                        done++;
                    } catch (SQLException e) {
                        refused++; // the server refuses a circle of memberships, a grant that depends on another, and the like
                    } finally {
                        PostgresqlDifferential.run(c, "RESET ROLE");
                    }
                }
            }
            compare("random round " + round, entry, approved, null);
        }
        System.out.printf("%d random rounds: %d statements, %d refused by the server%n", rounds, done, refused);
    }

    private static <T> T pick(Random r, List<T> of) {
        return of.get(r.nextInt(of.size()));
    }

    private static String statement(Random r, String database) {
        String who = r.nextInt(6) == 0 ? "PUBLIC" : quoted(pick(r, ROLES));
        boolean give = r.nextInt(5) < 3;
        boolean option = !who.equals("PUBLIC") && r.nextInt(4) == 0;
        String as = r.nextInt(5) == 0 ? "SET ROLE " + quoted(pick(r, ROLES)) + "; " : "";
        String schema = quoted(pick(r, SCHEMAS));
        String on;
        List<String> privileges;
        switch (r.nextInt(8)) {
            case 0, 1 -> {
                String role = quoted(pick(r, ROLES));
                String member = quoted(pick(r, ROLES));
                String o = pick(r, List.of("ADMIN", "INHERIT", "SET"));
                return as + (give ? "GRANT " + role + " TO " + member + " WITH " + o + " " + (r.nextBoolean() ? "TRUE" : "FALSE")
                        : "REVOKE " + (r.nextBoolean() ? "" : o + " OPTION FOR ") + role + " FROM " + member + " CASCADE");
            }
            case 2 -> {
                return "ALTER TABLE " + schema + "." + pick(r, List.of("orders", "parts")) + " OWNER TO " + quoted(pick(r, ROLES));
            }
            case 3 -> {
                on = "DATABASE " + database;
                privileges = List.of("CONNECT", "CREATE", "TEMPORARY");
            }
            case 4 -> {
                on = "SCHEMA " + schema;
                privileges = List.of("USAGE", "CREATE");
            }
            case 5 -> {
                on = "SEQUENCE " + schema + ".numbers";
                privileges = List.of("USAGE", "SELECT", "UPDATE");
            }
            default -> {
                on = "TABLE " + schema + "." + pick(r, List.of("orders", "parts", "cheap", "summary", "\"Order \"\"Lines\"\"\""));
                privileges = List.of("SELECT", "INSERT", "UPDATE", "DELETE", "TRUNCATE", "REFERENCES", "TRIGGER");
            }
        }
        String some = privileges.stream().filter(p -> r.nextInt(privileges.size()) < 2).collect(Collectors.joining(", "));
        some = some.isEmpty() || some.contains("CREATE") && who.equals("PUBLIC") ? privileges.getFirst() : some;
        return as + (give ? "GRANT " + some + " ON " + on + " TO " + who + (option ? " WITH GRANT OPTION" : "")
                : "REVOKE " + (option ? "GRANT OPTION FOR " : "") + some + " ON " + on + " FROM " + who + " CASCADE");
    }

    public static void main(String[] args) throws Exception {
        int wrong = 0;
        for (String s : System.getenv("IDV_PG_SERVERS").split(",")) {
            Server server = new Server(Integer.parseInt(s.split("=")[0]), s.split("=")[1]);
            PostgresqlDifferential.refuseWhatIsNotOurs(server);
            var lab = new GovernancePostgresqlReal(server);
            System.out.println("# G08 vs PostgreSQL " + server.version());
            lab.setup();
            JsonNode entry = generate(server, lab.core.source(), Path.of(args[0]));
            Map<String, Set<String>> approved = approvals(entry);
            System.out.println(entry.get("memberships").size() + " memberships and " + entry.get("grants").size() + " grants written by the query");
            lab.compare("just generated", entry, approved, "");
            // An empty list approves nothing: every row that needs an approval is a finding.
            JsonNode empty = JSON.valueToTree(Map.of("source", lab.core.source(), "memberships", List.of(), "grants", List.of()));
            lab.compare("empty lists", empty, Map.of(), ".*");
            lab.everyKind(entry, approved);
            lab.atRandom(entry, approved, Integer.parseInt(args[1]), Long.parseLong(args[2]));
            System.out.println(lab.kinds);
            System.out.println("RESULT: " + lab.compared + " comparisons, " + lab.findings + " findings, " + lab.differences + " difference(s)");
            wrong += lab.differences;
        }
        System.exit(wrong == 0 ? 0 : 1);
    }

    private interface Reader {
        void row(ResultSet r) throws SQLException;
    }

    private static void each(Connection c, String sql, Reader reader) throws SQLException {
        try (Statement s = c.createStatement(); ResultSet r = s.executeQuery(sql)) {
            while (r.next()) {
                reader.row(r);
            }
        }
    }

    private static String one(Connection c, String sql) throws SQLException {
        return PostgresqlDifferential.column(c, sql).getFirst();
    }
}
