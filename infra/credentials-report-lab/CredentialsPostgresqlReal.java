package io.identivyr.access.postgresql;

import io.identivyr.app.core.projection.PublishedPostgresql;
import io.identivyr.app.core.projection.PublishedPostgresql.Facts;
import io.identivyr.access.postgresql.PostgresqlDifferential.Observed;
import io.identivyr.access.postgresql.PostgresqlDifferential.Server;
import java.sql.Connection;
import java.sql.ResultSet;
import java.sql.Statement;
import java.time.Duration;
import java.time.Instant;
import java.util.*;
import java.util.stream.Stream;

/**
 * Real-source laboratory for credentials-report on PostgreSQL. Creates roles whose password-expiry (rolvaliduntil)
 * covers every case on a real server — a future date, a past date, infinity, MINUS infinity, and none at all — plus a
 * NOLOGIN role, discovers them with the REAL PostgreSqlConnector as the unprivileged discovery role, puts the result
 * through the real store/projection/loader (PublishedPostgresql), runs the SAME reader the command uses
 * (CredentialsPostgresql), and compares each role's password_expiry (the actual EXPIRY INSTANT for the dated cases,
 * not only the kind) and can_login with what the server itself answers (pg_roles.rolvaliduntil, rolcanlogin), in both
 * directions. The laboratory drives the connector and the reader directly; it does NOT run the credentials-report CLI
 * command. Disposable container (loopback, trust auth, synthetic data). IDV_PG_SERVERS set.
 */
public final class CredentialsPostgresqlReal {

    static final String PREFIX = "idv_diff_";
    static final String DISCOVERY = PREFIX + "discovery";
    static final String DB = PREFIX + "lab";
    static final String FUTURE = "2099-01-01T00:00:00Z";
    static final String PAST = "2000-01-01T00:00:00Z";

    public static void main(String[] args) throws Exception {
        Server server = Stream.of(System.getenv("IDV_PG_SERVERS").split(",")).map(s -> s.split("="))
                .map(s -> new Server(Integer.parseInt(s[0]), s[1])).findFirst().orElseThrow();
        PostgresqlDifferential.refuseWhatIsNotOurs(server);
        try {
            setup(server);
            Observed observed = PostgresqlDifferential.discover(server, "pg", List.of(DB), List.of());
            Facts facts = new PublishedPostgresql().publish("pg", observed.objects(), observed.relationships(), observed.result());
            PostgresqlFacts pg = new PostgresqlFacts(facts.state(), facts.objects(), facts.relationships(), facts.coverage());
            Instant asOf = facts.context().evaluatedAt();
            CredentialsPostgresql.Report report = new CredentialsPostgresql().of(pg, asOf);

            // report: role name -> (raw password_expiry token, can_login)
            Map<String, String[]> said = new TreeMap<>();
            for (CredentialsPostgresql.Credential c : report.credentials())
                said.put(c.subjectName(), new String[] {c.passwordExpiry(), String.valueOf(c.canLogin())});
            Map<String, Expected> truth = truth(server);

            System.out.println("# credentials-report vs PostgreSQL " + server.version() + " (" + server.address() + ")");
            System.out.println("# password_expiry (the actual expiry INSTANT for dated roles) and can_login, both directions.");
            System.out.println("# The laboratory drives the real connector and reader directly, not the credentials-report CLI command.");
            int wrong = 0;
            // forward: every role the lab created appears with the right values
            for (var e : truth.entrySet()) {
                String[] a = said.get(e.getKey()); Expected b = e.getValue();
                if (a == null) { System.out.println("  only in server: " + e.getKey()); wrong++; continue; }
                boolean loginOk = a[1].equals(b.canLogin);
                boolean expiryOk = b.matches(a[0]);
                String mark = (loginOk && expiryOk) ? "MATCH" : "MISMATCH";
                System.out.printf("%-22s report[expiry=%s login=%s]  server[%s login=%s]  %s%n",
                        e.getKey(), a[0], a[1], b.describe(), b.canLogin, mark);
                if (!mark.equals("MATCH")) wrong++;
            }
            // reverse: no lab role the report invented
            for (String name : said.keySet())
                if (name.startsWith(PREFIX) && !truth.containsKey(name) && !name.equals(DISCOVERY)) {
                    System.out.println("  only in report: " + name); wrong++;
                }
            System.out.println(report.missing().isEmpty() ? "missing: none" : "missing: " + report.missing().size());
            System.out.println(wrong == 0 ? "RESULT: password_expiry (instant and kind) and can_login agree with the server, both directions."
                    : "RESULT: " + wrong + " disagreement(s).");
            if (wrong != 0) System.exit(1);
        } finally {
            PostgresqlDifferential.clean(server);
        }
    }

    static void setup(Server server) throws Exception {
        try (Connection c = server.superuser("postgres")) {
            PostgresqlDifferential.run(c, "CREATE ROLE " + DISCOVERY + " LOGIN NOINHERIT");
            PostgresqlDifferential.run(c, "CREATE DATABASE " + DB);
            PostgresqlDifferential.run(c, "GRANT CONNECT ON DATABASE " + DB + " TO " + DISCOVERY);
            PostgresqlDifferential.run(c, "CREATE ROLE " + PREFIX + "future LOGIN VALID UNTIL '2099-01-01 00:00:00+00'");
            PostgresqlDifferential.run(c, "CREATE ROLE " + PREFIX + "past LOGIN VALID UNTIL '2000-01-01 00:00:00+00'");
            PostgresqlDifferential.run(c, "CREATE ROLE " + PREFIX + "infinity LOGIN VALID UNTIL 'infinity'");
            PostgresqlDifferential.run(c, "CREATE ROLE " + PREFIX + "pastinfinity LOGIN VALID UNTIL '-infinity'");
            PostgresqlDifferential.run(c, "CREATE ROLE " + PREFIX + "noexpiry LOGIN");       // rolvaliduntil NULL
            PostgresqlDifferential.run(c, "CREATE ROLE " + PREFIX + "nologin NOLOGIN");       // can_login false
        }
    }

    /** What pg_roles says each lab role should look like in the report. */
    record Expected(String kind, Instant at, String canLogin) {
        /** does the report token agree? for dated kinds compare the instant to the second. */
        boolean matches(String token) {
            if (kind.equals("expires") || kind.equals("expired")) {
                if (!token.startsWith(kind + ":")) return false;
                try { return Duration.between(Instant.parse(token.substring(kind.length() + 1)), at).abs().getSeconds() < 2; }
                catch (RuntimeException ex) { return false; }
            }
            return token.equals(kind);
        }
        String describe() { return at != null ? kind + "=" + at : "expiry=" + kind; }
    }

    static Map<String, Expected> truth(Server server) throws Exception {
        Map<String, Expected> t = new TreeMap<>();
        Instant now = Instant.now();
        try (Connection c = server.superuser("postgres"); Statement st = c.createStatement();
             ResultSet rs = st.executeQuery("SELECT rolname, rolcanlogin, rolvaliduntil FROM pg_roles WHERE rolname LIKE '" + PREFIX + "%'")) {
            while (rs.next()) {
                String name = rs.getString("rolname");
                if (name.equals(DISCOVERY)) continue;
                String vu = rs.getString("rolvaliduntil");
                String login = String.valueOf(rs.getBoolean("rolcanlogin"));
                if (vu == null) t.put(name, new Expected("no-expiry-set", null, login));
                else if (vu.startsWith("infinity")) t.put(name, new Expected("no-expiry", null, login));
                else if (vu.startsWith("-infinity")) t.put(name, new Expected("expired-no-date", null, login));
                else {
                    Instant at = rs.getTimestamp("rolvaliduntil").toInstant();
                    t.put(name, new Expected(at.isAfter(now) ? "expires" : "expired", at, login));
                }
            }
        }
        return t;
    }
}
