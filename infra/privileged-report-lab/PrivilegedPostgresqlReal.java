package io.identivyr.access.postgresql;

import io.identivyr.access.Work;
import io.identivyr.app.core.projection.PublishedPostgresql;
import io.identivyr.app.core.projection.PublishedPostgresql.Facts;
import io.identivyr.access.postgresql.PostgresqlDifferential.Observed;
import io.identivyr.access.postgresql.PostgresqlDifferential.Server;
import java.sql.Connection;
import java.sql.ResultSet;
import java.sql.Statement;
import java.util.*;
import java.util.stream.Collectors;
import java.util.stream.Stream;

/**
 * Real-source laboratory for privileged-report on PostgreSQL. It creates roles that exercise ALL EIGHT criteria on a
 * real server, discovers them with the REAL PostgreSqlConnector as the unprivileged discovery role, puts the result
 * through the real store, projection and loader (PublishedPostgresql), runs the SAME reader the command uses
 * (PostgresqlPrivileges), and compares each (role, criterion) with what the server itself answers (pg_roles,
 * pg_has_role for USAGE and SET toward ANY powerful role, pg_auth_members for ADMIN OPTION). A powerful role is a
 * powerful predefined role OR a role that is a superuser, carries a privileged attribute, or inherits a powerful
 * predefined -- exactly {@link PostgresqlPrivileges} power(). pg-can-set-role has no "USAGE is false" condition: a
 * plain GRANT gives both the predefined line and the set-role line, and the laboratory expects both. Fails if the
 * report names a criterion it does not compare.
 *
 * Run: java -cp <privileges classpath> io.identivyr.access.postgresql.PrivilegedPostgresqlReal   (IDV_PG_SERVERS set)
 */
public final class PrivilegedPostgresqlReal {

    static final String PREFIX = "idv_diff_"; // PostgresqlDifferential.clean removes these
    static final String DISCOVERY = PREFIX + "discovery";
    static final String DB = PREFIX + "lab";
    static final List<String> POWERFUL = List.copyOf(PostgresqlPrivileges.POWERFUL_PREDEFINED);
    static final List<String> CRITERIA = List.of("pg-superuser", "pg-bypassrls", "pg-createrole", "pg-createdb", "pg-replication",
            "pg-predefined", "pg-can-set-role", "pg-can-grant-itself");

    public static void main(String[] args) throws Exception {
        Server server = Stream.of(System.getenv("IDV_PG_SERVERS").split(",")).map(s -> s.split("="))
                .map(s -> new Server(Integer.parseInt(s[0]), s[1])).findFirst().orElseThrow();
        PostgresqlDifferential.refuseWhatIsNotOurs(server);
        try {
            setup(server);
            Observed observed = PostgresqlDifferential.discover(server, "pg", List.of(DB), List.of());
            Facts facts = new PublishedPostgresql().publish("pg", observed.objects(), observed.relationships(), observed.result());
            PostgresqlFacts pg = new PostgresqlFacts(facts.state(), facts.objects(), facts.relationships(), facts.coverage());
            PostgresqlPrivileges.Report report = new PostgresqlPrivileges().of(pg, Work.atMost(5_000_000));

            Map<String, Set<String>> said = new TreeMap<>();
            for (PostgresqlPrivileges.Row r : report.rows()) {
                said.computeIfAbsent(r.criterion(), k -> new TreeSet<>()).add(r.subject().nativeId());
            }
            for (String criterion : said.keySet()) {
                if (!CRITERIA.contains(criterion)) {
                    throw new IllegalStateException("the report names a criterion the laboratory does not compare: " + criterion);
                }
            }
            Map<String, Set<String>> truth = truth(server);

            System.out.println("# privileged-report vs PostgreSQL " + server.version() + " (" + server.address() + "), all eight criteria");
            int wrong = 0;
            for (String criterion : CRITERIA) {
                Set<String> a = said.getOrDefault(criterion, Set.of());
                Set<String> b = truth.getOrDefault(criterion, Set.of());
                Set<String> onlyReport = new TreeSet<>(a); onlyReport.removeAll(b);
                Set<String> onlyServer = new TreeSet<>(b); onlyServer.removeAll(a);
                System.out.printf("%-20s report %3d  server %3d  %s%n", criterion, a.size(), b.size(),
                        onlyReport.isEmpty() && onlyServer.isEmpty() ? "MATCH" : "MISMATCH");
                if (!onlyReport.isEmpty()) { System.out.println("    only in report: " + withNames(server, onlyReport)); wrong++; }
                if (!onlyServer.isEmpty()) { System.out.println("    only in server: " + withNames(server, onlyServer)); wrong++; }
            }
            System.out.println(report.missing().isEmpty() ? "missing: none" : "missing: " + report.missing().size());
            System.out.println(wrong == 0 ? "RESULT: the eight PostgreSQL criteria agree with the server, both directions."
                    : "RESULT: " + wrong + " disagreement(s).");
            if (wrong != 0) System.exit(1);
        } finally {
            PostgresqlDifferential.clean(server);
        }
    }

    /** One role per criterion and its opposite, plus the normal cases a plain GRANT makes and set-role / grant toward
     *  a superuser, a CREATEROLE role, and through an inherited role. */
    static void setup(Server server) throws Exception {
        try (Connection c = server.superuser("postgres")) {
            PostgresqlDifferential.run(c, "CREATE ROLE " + DISCOVERY + " LOGIN NOINHERIT");
            PostgresqlDifferential.run(c, "CREATE DATABASE " + DB);
            PostgresqlDifferential.run(c, "GRANT CONNECT ON DATABASE " + DB + " TO " + DISCOVERY);
            // direct attributes
            PostgresqlDifferential.run(c, "CREATE ROLE " + PREFIX + "super LOGIN SUPERUSER");
            PostgresqlDifferential.run(c, "CREATE ROLE " + PREFIX + "createrole LOGIN CREATEROLE");
            PostgresqlDifferential.run(c, "CREATE ROLE " + PREFIX + "createdb LOGIN CREATEDB");
            PostgresqlDifferential.run(c, "CREATE ROLE " + PREFIX + "bypassrls LOGIN BYPASSRLS");
            PostgresqlDifferential.run(c, "CREATE ROLE " + PREFIX + "replication LOGIN REPLICATION");
            // pg-predefined: inherits a powerful predefined (USAGE), cannot SET ROLE to it (isolated).
            PostgresqlDifferential.run(c, "CREATE ROLE " + PREFIX + "inherit LOGIN INHERIT");
            PostgresqlDifferential.run(c, "GRANT pg_read_all_data TO " + PREFIX + "inherit WITH INHERIT TRUE, SET FALSE");
            PostgresqlDifferential.run(c, "CREATE ROLE " + PREFIX + "mid LOGIN INHERIT");
            PostgresqlDifferential.run(c, "GRANT pg_write_all_data TO " + PREFIX + "mid WITH INHERIT TRUE, SET FALSE");
            PostgresqlDifferential.run(c, "CREATE ROLE " + PREFIX + "chainer LOGIN INHERIT");
            PostgresqlDifferential.run(c, "GRANT " + PREFIX + "mid TO " + PREFIX + "chainer WITH INHERIT TRUE, SET FALSE");
            // the NORMAL case: a plain GRANT (default INHERIT and SET) -> both pg-predefined and pg-can-set-role.
            PostgresqlDifferential.run(c, "CREATE ROLE " + PREFIX + "plaingrant LOGIN INHERIT");
            PostgresqlDifferential.run(c, "GRANT pg_read_all_data TO " + PREFIX + "plaingrant");
            // pg-can-set-role toward a powerful predefined (isolated: no inherit).
            PostgresqlDifferential.run(c, "CREATE ROLE " + PREFIX + "setrole LOGIN");
            PostgresqlDifferential.run(c, "GRANT pg_read_all_data TO " + PREFIX + "setrole WITH INHERIT FALSE, SET TRUE");
            // powerful NON-predefined targets: a superuser and a CREATEROLE role.
            PostgresqlDifferential.run(c, "CREATE ROLE " + PREFIX + "su_target LOGIN SUPERUSER");
            PostgresqlDifferential.run(c, "CREATE ROLE " + PREFIX + "cr_target LOGIN CREATEROLE");
            // pg-can-set-role toward a superuser, and toward a CREATEROLE role.
            PostgresqlDifferential.run(c, "CREATE ROLE " + PREFIX + "set_su LOGIN");
            PostgresqlDifferential.run(c, "GRANT " + PREFIX + "su_target TO " + PREFIX + "set_su WITH INHERIT FALSE, SET TRUE");
            PostgresqlDifferential.run(c, "CREATE ROLE " + PREFIX + "set_cr LOGIN");
            PostgresqlDifferential.run(c, "GRANT " + PREFIX + "cr_target TO " + PREFIX + "set_cr WITH INHERIT FALSE, SET TRUE");
            // pg-can-grant-itself: ADMIN OPTION on a powerful predefined; on a superuser; and through an inherited role.
            PostgresqlDifferential.run(c, "CREATE ROLE " + PREFIX + "granter LOGIN");
            PostgresqlDifferential.run(c, "GRANT pg_write_all_data TO " + PREFIX + "granter WITH ADMIN TRUE, INHERIT FALSE, SET FALSE");
            PostgresqlDifferential.run(c, "CREATE ROLE " + PREFIX + "grant_su LOGIN");
            PostgresqlDifferential.run(c, "GRANT " + PREFIX + "su_target TO " + PREFIX + "grant_su WITH ADMIN TRUE, INHERIT FALSE, SET FALSE");
            PostgresqlDifferential.run(c, "CREATE ROLE " + PREFIX + "admin_holder LOGIN");
            PostgresqlDifferential.run(c, "GRANT pg_write_all_data TO " + PREFIX + "admin_holder WITH ADMIN TRUE, INHERIT FALSE, SET FALSE");
            PostgresqlDifferential.run(c, "CREATE ROLE " + PREFIX + "grant_inh LOGIN INHERIT");
            PostgresqlDifferential.run(c, "GRANT " + PREFIX + "admin_holder TO " + PREFIX + "grant_inh WITH INHERIT TRUE, SET FALSE");
            // opposites: an excluded predefined; a membership with nothing usable; a plain role.
            PostgresqlDifferential.run(c, "CREATE ROLE " + PREFIX + "monitor LOGIN INHERIT");
            PostgresqlDifferential.run(c, "GRANT pg_monitor TO " + PREFIX + "monitor WITH INHERIT TRUE");
            PostgresqlDifferential.run(c, "CREATE ROLE " + PREFIX + "none LOGIN INHERIT");
            PostgresqlDifferential.run(c, "GRANT pg_read_all_data TO " + PREFIX + "none WITH INHERIT FALSE, SET FALSE, ADMIN FALSE");
            PostgresqlDifferential.run(c, "CREATE ROLE " + PREFIX + "plain LOGIN");
        }
    }

    /** The server's own answer for the eight criteria, by the same rules; a superuser is only pg-superuser.
     *  A target is "powerful" exactly as the reader's power(): a powerful predefined, OR a superuser, OR a role with a
     *  privileged attribute, OR a role that inherits a powerful predefined. */
    static Map<String, Set<String>> truth(Server server) throws Exception {
        Map<String, Set<String>> out = new TreeMap<>();
        CRITERIA.forEach(c -> out.put(c, new TreeSet<>()));
        try (Connection c = server.superuser("postgres")) {
            String preds = POWERFUL.stream().map(p -> "'" + p + "'").collect(Collectors.joining(","));
            // every powerful role, by oid.
            Set<String> powerful = new TreeSet<>();
            try (Statement s = c.createStatement(); ResultSet r = s.executeQuery(
                    "SELECT r.oid FROM pg_roles r WHERE r.rolname IN (" + preds + ") "
                    + "OR r.rolsuper OR r.rolbypassrls OR r.rolcreaterole OR r.rolcreatedb OR r.rolreplication "
                    + "OR (SELECT bool_or(pg_has_role(r.oid, p, 'USAGE')) FROM unnest(ARRAY[" + preds + "]) p)")) {
                while (r.next()) powerful.add(r.getString(1));
            }
            String powerfulArr = "ARRAY[" + String.join(",", powerful) + "]::oid[]";
            // ADMIN OPTION on a superuser role is not enough to grant it: only a superuser may grant a superuser
            // (PostgresqlPrivileges RoleStep line "Only a superuser may grant a superuser"). SET ROLE to a superuser
            // does work, so the superuser targets stay in the set-role set and leave only the grant-itself set.
            Set<String> powerfulNonSuper = new TreeSet<>();
            try (Statement s = c.createStatement(); ResultSet r = s.executeQuery(
                    "SELECT oid FROM pg_roles WHERE NOT rolsuper AND oid = ANY(" + powerfulArr + ")")) {
                while (r.next()) powerfulNonSuper.add(r.getString(1));
            }
            String grantArr = "ARRAY[" + String.join(",", powerfulNonSuper) + "]::oid[]";
            try (Statement s = c.createStatement(); ResultSet r = s.executeQuery(
                    "SELECT oid, rolname, rolsuper, rolbypassrls, rolcreaterole, rolcreatedb, rolreplication "
                    + "FROM pg_roles WHERE rolname NOT LIKE 'pg\\_%' ORDER BY oid")) {
                while (r.next()) {
                    String oid = r.getString("oid"), role = r.getString("rolname");
                    if (r.getBoolean("rolsuper")) { out.get("pg-superuser").add(oid); continue; } // only pg-superuser
                    if (r.getBoolean("rolbypassrls")) out.get("pg-bypassrls").add(oid);
                    if (r.getBoolean("rolcreaterole")) out.get("pg-createrole").add(oid);
                    if (r.getBoolean("rolcreatedb")) out.get("pg-createdb").add(oid);
                    if (r.getBoolean("rolreplication")) out.get("pg-replication").add(oid);
                    if (predefined(c, role, preds)) out.get("pg-predefined").add(oid);
                    if (canSetRole(c, role, oid, powerfulArr)) out.get("pg-can-set-role").add(oid);
                    if (canGrantItself(c, role, oid, grantArr)) out.get("pg-can-grant-itself").add(oid);
                }
            }
        }
        return out;
    }

    /** Inherits a powerful predefined role (USAGE reach). */
    static boolean predefined(Connection c, String role, String preds) throws Exception {
        try (Statement s = c.createStatement(); ResultSet r = s.executeQuery(
                "SELECT bool_or(pg_has_role('" + role + "', p, 'USAGE')) FROM unnest(ARRAY[" + preds + "]) p")) {
            return r.next() && r.getBoolean(1);
        }
    }

    /** Can SET ROLE to some powerful role other than itself (the reader writes the line even when it also inherits). */
    static boolean canSetRole(Connection c, String role, String oid, String powerfulArr) throws Exception {
        try (Statement s = c.createStatement(); ResultSet r = s.executeQuery(
                "SELECT bool_or(pg_has_role('" + role + "', t, 'SET')) FROM unnest(" + powerfulArr + ") t WHERE t <> " + oid)) {
            return r.next() && r.getBoolean(1);
        }
    }

    /** Can grant a powerful role to itself: it, or a role it inherits, holds ADMIN OPTION on a powerful role. */
    static boolean canGrantItself(Connection c, String role, String oid, String powerfulArr) throws Exception {
        try (Statement s = c.createStatement(); ResultSet r = s.executeQuery(
                "SELECT count(*) FROM pg_auth_members m WHERE m.admin_option AND m.roleid = ANY(" + powerfulArr + ") "
                + "AND m.member IN (SELECT g.oid FROM pg_roles g WHERE g.oid = " + oid + " OR pg_has_role('" + role + "', g.oid, 'USAGE'))")) {
            return r.next() && r.getInt(1) > 0;
        }
    }

    static String withNames(Server server, Set<String> oids) throws Exception {
        try (Connection c = server.superuser("postgres"); Statement s = c.createStatement();
             ResultSet r = s.executeQuery("SELECT oid, rolname FROM pg_roles WHERE oid IN (" + String.join(",", oids) + ")")) {
            Map<String, String> names = new TreeMap<>();
            while (r.next()) names.put(r.getString(1), r.getString(2));
            return names.toString();
        }
    }
}
