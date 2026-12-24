package io.identivyr.access.postgresql;

import io.identivyr.access.AccessQuery;
import io.identivyr.access.AccessResult;
import io.identivyr.access.AccessResult.Outcome;
import io.identivyr.access.AccessResult.Potential;
import io.identivyr.access.Reason;
import io.identivyr.access.Witness.StepKind;
import io.identivyr.access.Work;
import io.identivyr.access.postgresql.PostgresqlDifferential.Observed;
import io.identivyr.access.postgresql.PostgresqlDifferential.Question;
import io.identivyr.access.postgresql.PostgresqlDifferential.Role;
import io.identivyr.access.postgresql.PostgresqlDifferential.Sample;
import io.identivyr.access.postgresql.PostgresqlDifferential.Server;
import io.identivyr.access.postgresql.PostgresqlDifferential.Thing;
import io.identivyr.access.postgresql.PostgresqlRequest.Target;
import io.identivyr.access.postgresql.RoleStep.Kind;
import io.identivyr.access.postgresql.potential.PostgresqlPotentialEvaluator;
import io.identivyr.app.core.access.AccessQuestion;
import io.identivyr.app.core.access.ForwardCheck;
import io.identivyr.app.core.projection.PublishedPostgresql;
import java.nio.file.Files;
import java.nio.file.Path;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;

import static io.identivyr.access.postgresql.PostgresqlDifferential.PREFIX;
import static io.identivyr.access.postgresql.PostgresqlDifferential.column;
import static io.identivyr.access.postgresql.PostgresqlDifferential.count;
import static io.identivyr.access.postgresql.PostgresqlDifferential.discover;
import static io.identivyr.access.postgresql.PostgresqlDifferential.one;
import static io.identivyr.access.postgresql.PostgresqlDifferential.run;
import static io.identivyr.access.postgresql.PostgresqlDifferential.wrong;

/**
 * Compares the potential access of PostgreSQL with steps that are really made (M2-10, ADR-055 part B): as every role, every
 * {@code SET ROLE} and every grant of a role to itself is tried on the server, and after each that worked the server is asked what
 * the session may do then. Every step is rolled back.
 */
final class PostgresqlSteps {

    private static final String DATABASE_OWNER = "6171";

    private PostgresqlSteps() {
    }

    /** One statement of one role that worked. */
    record Made(Kind kind, String role) {
    }

    /** What the server said: with no step, and after each step that worked. */
    record Truth(Set<Question> now, Map<Question, Set<Made>> then) {
    }

    /** @param published how many of the samples also go through the store, the projection and the loader, and are asked as the API asks (M2-11-b) */
    static void samples(List<Server> servers, Path fixtures, long seed, int samples, int published, Path report) throws Exception {
        PostgresqlDifferential.realRequests(fixtures);
        PublishedPostgresql store = published > 0 ? new PublishedPostgresql() : null;
        List<Future<?>> all = new ArrayList<>();
        try (ExecutorService each = Executors.newFixedThreadPool(servers.size())) {
            for (Server s : servers) {
                all.add(each.submit(() -> {
                    for (int i = 0; i < samples; i++) {
                        sample(new Sample(s, seed * 1_000_003 + i * 31L + s.version()), seed + "/" + i + "/" + s.version(), i < published ? store : null);
                        PostgresqlDifferential.clean(s);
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
        out.addAll(PostgresqlDifferential.digests());
        out.addAll(PostgresqlDifferential.WRONG.stream().map(w -> "WRONG\t" + w).toList());
        Files.write(report, out);
        out.forEach(System.out::println);
    }

    private static void sample(Sample sample, String name, PublishedPostgresql store) throws Exception {
        sample.create();
        String source = store == null ? "pg" : "pg-" + name.replace('/', '-');
        Observed observed = discover(sample.server, source, sample.databases, sample.schemas);
        PostgresqlFacts facts = observed.world().facts();
        // A column that does not exist has no privileges to compare, and those of a sequence are not read.
        List<Question> questions = sample.questions().stream().filter(q -> q.thing().column() < 3 && sample.exists(q)
                && !(q.thing().target() == Target.COLUMN && "sequence".equals(q.thing().kind()))).toList();
        Truth truth = truth(sample.server, sample.roles, questions, facts, name);
        count("samples");
        Set<String> asked = new TreeSet<>();
        Set<String> answered = new TreeSet<>();
        for (Question q : questions) {
            boolean covered = q.thing().target() == Target.ROLE || q.thing().target() == Target.DATABASE || !q.thing().database().equals(sample.noConnect)
                    && (q.thing().target() == Target.SCHEMA || sample.schemas.contains(q.thing().database() + "." + q.thing().schema()));
            AccessResult a = ask(facts, q);
            judge(name, q, a, PgWorld.ask(facts, q.query(PgWorld.SOURCE)), truth, covered, sample.noConnect != null);
            String what = String.join(" ", q.role().name(), q.thing().target().name(), String.valueOf(q.thing().database()), q.thing().sql(), "" + q.thing().column(), q.privilege());
            asked.add(what);
            answered.add(what + " " + a.outcome() + " " + a.reasons().stream().map(Reason::code).distinct().sorted().toList());
        }
        // What a repetition is compared by, as for the privileges: names and codes, never an identifier that a server gives.
        PostgresqlDifferential.say("questions", name + " " + PostgresqlDifferential.digest(asked));
        PostgresqlDifferential.say("answers", name + " " + PostgresqlDifferential.digest(answered));
        if (store != null) {
            forward(name, source, store.publish(source, observed.objects(), observed.relationships(), observed.result()), facts, questions, truth);
        }
        statements(sample, name, facts, questions);
    }

    /**
     * The same questions as the access API answers them, from what was published: beside the direct evaluator, only what M2-11-b allows may
     * change, and the outcome is the one that was compared with the server. A step has to be one that the server made, for an access that it
     * refused before. Where the direct access is UNKNOWN, what the server said before is counted and is no error.
     */
    private static void forward(String name, String source, PublishedPostgresql.Facts p, PostgresqlFacts compared, List<Question> questions, Truth truth) {
        PostgresqlFacts facts = new PostgresqlFacts(p.state(), p.objects(), p.relationships(), p.coverage());
        count("samples asked as the API asks");
        for (Question q : questions) {
            AccessQuery query = q.query(source);
            AccessResult direct = new PostgresqlEvaluator().evaluate(query, facts, PostgresqlEvaluator.provenance(p.context(), source));
            AccessQuestion.Answer a = ForwardCheck.answer(p.loaded(), PostgresqlEvaluator.NAME, source, Map.of("kind", "role", "nativeId", query.subject().ref().nativeId()),
                    Map.of("privilege", query.action().name(), "type", query.resource().ref().type(), "nativeId", query.resource().ref().nativeId()), Map.of());
            Outcome now = a.result().outcome();
            count("API: " + (now == direct.outcome() ? "still " + now : direct.outcome() + " to " + now));
            ForwardCheck.wrong(direct, a).forEach(w -> wrong(name + " API: " + w + ": " + q));
            if (now != ask(compared, q).outcome()) {
                wrong(name + " API: " + now + " and not " + ask(compared, q).outcome() + ", which was compared: " + q);
            }
            if (a.result() instanceof Potential x) {
                Made step = named(x);
                boolean before = truth.now().contains(q);
                count("API: " + step.kind() + " where the direct access is " + direct.outcome() + ": " + (before ? "allowed" : "refused") + " before, "
                        + (truth.then().getOrDefault(q, Set.of()).contains(step) ? "allowed" : "refused") + " after");
                if (direct.outcome() == Outcome.DENIED && before || !truth.then().getOrDefault(q, Set.of()).contains(step)) {
                    wrong(name + " API: the server does not agree with this step: " + q + " " + step);
                }
            }
        }
    }

    static AccessResult ask(PostgresqlFacts facts, Question q) {
        AccessQuery query = q.query(PgWorld.SOURCE);
        return new PostgresqlPotentialEvaluator().evaluate(query, facts, PostgresqlPotentialEvaluator.provenance(PgWorld.CONTEXT, PgWorld.SOURCE));
    }

    private static void judge(String name, Question q, AccessResult a, AccessResult direct, Truth truth, boolean covered, boolean unread) {
        count("questions");
        count("questions: " + a.outcome());
        Set<Made> steps = truth.then().getOrDefault(q, Set.of());
        Outcome real = truth.now().contains(q) ? Outcome.CONFIRMED : steps.isEmpty() ? Outcome.DENIED : Outcome.POTENTIAL;
        if (a.outcome() != direct.outcome() && a.outcome() != Outcome.POTENTIAL) {
            wrong(name + " changes the direct answer: " + q + " " + direct.outcome() + " to " + a.outcome());
        }
        if (a.outcome() == Outcome.UNKNOWN) {
            a.reasons().stream().map(Reason::code).distinct().forEach(x -> count("reason: " + x + " in " + q.thing().partition()));
            if (covered && !unread) {
                wrong(name + " unexplained UNKNOWN: " + q + " " + a.reasons());
            }
            return;
        }
        if (!covered) {
            wrong(name + " decided without coverage: " + q);
            return;
        }
        count("decided");
        count("decided: " + q.thing().target() + " " + a.outcome());
        if (a.outcome() != real) {
            count("false: " + a.outcome());
            wrong(name + " DISAGREEMENT: " + q + " evaluator " + a.outcome() + " " + a.reasons() + ", server " + real + " " + steps);
        }
        if (a instanceof Potential p) {
            Made named = named(p);
            count("the step of a POTENTIAL, made on the server: " + named.kind());
            if (!steps.contains(named)) {
                wrong(name + " this step does not give it: " + q + " " + named + ", server " + steps);
            }
            if (named.kind() == Kind.ADMIN_SELF_GRANT && steps.stream().anyMatch(s -> s.kind() == Kind.SET_ROLE)) {
                wrong(name + " a grant was named where a switch is enough: " + q);
            }
        }
    }

    private static Made named(Potential p) {
        return p.enabling().steps().stream().filter(s -> s.kind() == StepKind.IDENTITY_SWITCH && (s.name().equals("set-role") || s.name().equals("admin-self-grant")))
                .map(s -> new Made(s.name().equals("set-role") ? Kind.SET_ROLE : Kind.ADMIN_SELF_GRANT, s.to().nativeId())).reduce((a, b) -> {
                    throw new IllegalStateException("two steps: " + p.enabling());
                }).orElseThrow();
    }

    /** Every step of every role is tried in every database, and the steps that work are compared with those that the evaluator knows. */
    private static Truth truth(Server server, List<Role> roles, List<Question> questions, PostgresqlFacts facts, String name) throws SQLException {
        Truth truth = new Truth(new HashSet<>(), new HashMap<>());
        Map<String, Map<Role, List<Question>>> by = new TreeMap<>();
        questions.forEach(q -> by.computeIfAbsent(q.thing().target() == Target.ROLE ? "postgres" : q.thing().database(), k -> new LinkedHashMap<>())
                .computeIfAbsent(q.role(), k -> new ArrayList<>()).add(q));
        for (Map.Entry<String, Map<Role, List<Question>>> e : by.entrySet()) {
            try (Connection c = server.superuser(e.getKey())) {
                Map<String, String> others = new TreeMap<>();
                column(c, "SELECT oid || ' ' || rolname FROM pg_roles").forEach(x -> others.put(x.split(" ")[0], x.split(" ")[1]));
                for (Role s : roles) {
                    List<Question> asked = e.getValue().getOrDefault(s, List.of());
                    c.setAutoCommit(false);
                    run(c, "SET LOCAL SESSION AUTHORIZATION " + s.name());
                    truth.now().addAll(allowed(c, asked));
                    c.rollback();
                    Set<Made> made = new HashSet<>();
                    for (Map.Entry<String, String> t : others.entrySet()) {
                        if (t.getKey().equals(s.oid())) {
                            continue;
                        }
                        for (Kind kind : Kind.values()) {
                            count("steps tried");
                            run(c, "SET LOCAL SESSION AUTHORIZATION " + s.name());
                            try {
                                run(c, statement(kind, t.getValue(), s.name()));
                            } catch (SQLException x) {
                                if (!x.getSQLState().equals("42501") && !x.getSQLState().equals("0LP01")
                                        && !x.getMessage().contains("pg_database_owner\" cannot have explicit members")) {
                                    throw x;
                                }
                                count("steps refused: " + kind);
                                c.rollback();
                                continue;
                            }
                            count("steps made: " + kind);
                            Made m = new Made(kind, t.getKey());
                            made.add(m);
                            for (Question q : allowed(c, asked)) {
                                if (counts(kind, q)) {
                                    truth.then().computeIfAbsent(q, k -> new HashSet<>()).add(m);
                                }
                            }
                            c.rollback();
                        }
                    }
                    c.setAutoCommit(true);
                    compareSteps(name, s, made, facts);
                }
            }
        }
        return truth;
    }

    /**
     * A superuser may make every step and needs none: its direct answers are already CONFIRMED. For the
     * others the two sets are the same, but for the switch to pg_database_owner: whoever is it in a database has what it has there without a
     * switch, or by one to the owner. That no answer is wrong for want of it is seen where the answers are compared.
     */
    private static void compareSteps(String name, Role s, Set<Made> made, PostgresqlFacts facts) {
        if (facts.item(PostgresqlFacts.ROLE, s.oid()).facts().get("superuser").equals("true")) {
            return;
        }
        Set<Made> known = new HashSet<>();
        for (RoleStep x : facts.roleSteps(s.oid(), Work.unlimited())) {
            if (x.doubt() == null) {
                known.add(new Made(x.kind(), x.role()));
            } else {
                count("steps not decided");
            }
        }
        count("roles whose steps were compared");
        if (made.removeIf(m -> m.role().equals(DATABASE_OWNER))) {
            count("roles that can switch to pg_database_owner, which gives nothing that the owner has not");
        }
        if (!known.equals(made)) {
            wrong(name + " steps of " + s + ": evaluator " + known + ", server " + made);
        }
    }

    /** The server refuses a connection before there is a session to switch in, and asks who logged in when a session switches again. */
    private static boolean counts(Kind kind, Question q) {
        return kind != Kind.SET_ROLE || !(q.privilege().equals("CONNECT") || q.thing().target() == Target.ROLE && q.privilege().equals("SET"));
    }

    private static String statement(Kind kind, String role, String self) {
        return kind == Kind.SET_ROLE ? "SET LOCAL ROLE " + role : "GRANT " + role + " TO " + self + " WITH INHERIT TRUE, SET TRUE";
    }

    /** Which of these the current role of the session may do, by the functions that answer for it and not for a named role. */
    private static List<Question> allowed(Connection c, List<Question> questions) throws SQLException {
        Map<String, List<Question>> by = new LinkedHashMap<>();
        for (Question q : questions) {
            boolean sequence = "sequence".equals(q.thing().kind()) && Set.of("USAGE", "SELECT", "UPDATE").contains(q.privilege());
            by.computeIfAbsent(switch (q.thing().target()) {
                case ROLE -> "pg_has_role(o, p)";
                case DATABASE -> "has_database_privilege(o, p)";
                case SCHEMA -> "has_schema_privilege(o, p)";
                case RELATION -> sequence ? "has_sequence_privilege(o, p)" : "has_table_privilege(o, p)";
                case COLUMN -> "has_column_privilege(o, n, p)";
            }, k -> new ArrayList<>()).add(q);
        }
        List<Question> out = new ArrayList<>();
        for (Map.Entry<String, List<Question>> e : by.entrySet()) {
            List<Question> qs = e.getValue();
            try (PreparedStatement s = c.prepareStatement("SELECT " + e.getKey() + " FROM unnest(?::oid[], ?::int2[], ?::text[]) WITH ORDINALITY AS q (o, n, p, i) ORDER BY i")) {
                s.setArray(1, c.createArrayOf("text", qs.stream().map(q -> q.thing().oid()).toArray()));
                s.setArray(2, c.createArrayOf("text", qs.stream().map(q -> "" + q.thing().column()).toArray()));
                s.setArray(3, c.createArrayOf("text", qs.stream().map(Question::privilege).toArray()));
                try (ResultSet r = s.executeQuery()) {
                    for (Question q : qs) {
                        r.next();
                        if (r.getBoolean(1)) {
                            out.add(q);
                        }
                    }
                }
            }
        }
        return out;
    }

    /** For some of the POTENTIAL about a table: the statement itself, refused before the step and run after it. */
    private static void statements(Sample sample, String name, PostgresqlFacts facts, List<Question> questions) throws SQLException {
        List<Question> some = new ArrayList<>(questions.stream().filter(q -> q.thing().target() == Target.RELATION && Set.of("table", "view", "partitioned-table")
                .contains(q.thing().kind()) && Set.of("SELECT", "INSERT", "UPDATE", "DELETE").contains(q.privilege())).toList());
        Collections.shuffle(some, sample.r);
        int[] left = {40};
        for (String d : sample.databases) {
            try (Connection c = sample.server.superuser(d)) {
                run(c, "GRANT USAGE ON SCHEMA s, t, public TO PUBLIC");
                c.setAutoCommit(false);
                for (Question q : some) {
                    if (!q.thing().database().equals(d) || left[0] == 0 || !(ask(facts, q) instanceof Potential p)) {
                        continue;
                    }
                    if (!q.privilege().equals("DELETE") && one(c, "SELECT has_any_column_privilege(" + q.role().oid() + "::oid, " + q.thing().oid() + "::oid, '"
                            + q.privilege() + "')").equals("t")) {
                        count("statements left out: a privilege on one column is enough for them");
                        continue;
                    }
                    left[0]--;
                    Made m = named(p);
                    String to = one(c, "SELECT " + m.role() + "::regrole");
                    for (boolean step : new boolean[] {false, true}) {
                        String result = attempt(c, q, step ? statement(m.kind(), to, q.role().name()) : null);
                        count("statements " + (step ? "after" : "before") + " the step: " + (result.equals("42501") ? "refused" : "not refused"));
                        if (result.equals("42501") == step) {
                            wrong(name + " statement " + (step ? "after" : "before") + " " + m + ": " + q + " " + result);
                        }
                    }
                }
                c.rollback();
                c.setAutoCommit(true);
            }
        }
    }

    private static String attempt(Connection c, Question q, String step) throws SQLException {
        String o = q.thing().sql();
        try {
            run(c, "SET LOCAL SESSION AUTHORIZATION " + q.role().name());
            if (step != null) {
                run(c, step);
            }
            run(c, switch (q.privilege()) {
                case "SELECT" -> "SELECT 1 FROM " + o;
                case "INSERT" -> "INSERT INTO " + o + " DEFAULT VALUES";
                case "UPDATE" -> "UPDATE " + o + " SET a = 1";
                default -> "DELETE FROM " + o;
            });
            return "ok";
        } catch (SQLException e) {
            return e.getSQLState();
        } finally {
            c.rollback();
        }
    }

    // --- By hand ------------------------------------------------------------------------------------------------------

    /** @param step what a POTENTIAL must rest on: the kind and the role */
    private record Case(String name, String subject, String kind, String thing, String privilege, Outcome outcome, String step) {
    }

    private static final String CLUSTER = """
            CREATE ROLE g_t; CREATE ROLE g_mid; CREATE ROLE g_noset; CREATE ROLE g_adm; CREATE ROLE g_super SUPERUSER; CREATE ROLE g_owner; CREATE ROLE g_other;
            CREATE ROLE u_direct; CREATE ROLE u_set; CREATE ROLE u_none; CREATE ROLE u_chain; CREATE ROLE u_broken; CREATE ROLE u_admin; CREATE ROLE u_admin_inh;
            CREATE ROLE u_admin_set; CREATE ROLE u_admin_super; CREATE ROLE u_super; CREATE ROLE u_both; CREATE ROLE u_pre_set; CREATE ROLE u_pre_admin;
            CREATE ROLE u_other; CREATE ROLE u_create CREATEROLE; CREATE ROLE u_reverse; CREATE ROLE u_no_admin;
            GRANT g_t TO u_direct; GRANT g_t TO u_set WITH INHERIT FALSE, SET TRUE; GRANT g_t TO u_none WITH INHERIT FALSE, SET FALSE;
            GRANT g_t TO g_mid WITH INHERIT FALSE, SET TRUE; GRANT g_mid TO u_chain WITH INHERIT FALSE, SET TRUE;
            GRANT g_t TO g_noset WITH INHERIT FALSE, SET FALSE; GRANT g_noset TO u_broken WITH INHERIT FALSE, SET TRUE;
            GRANT g_t TO u_admin WITH ADMIN TRUE, INHERIT FALSE, SET FALSE; GRANT g_t TO u_no_admin WITH ADMIN FALSE, INHERIT FALSE, SET FALSE;
            GRANT g_t TO g_adm WITH ADMIN TRUE, INHERIT FALSE, SET FALSE; GRANT g_adm TO u_admin_inh WITH INHERIT TRUE, SET FALSE;
            GRANT g_adm TO u_admin_set WITH INHERIT FALSE, SET TRUE; GRANT g_super TO u_admin_super WITH ADMIN TRUE, INHERIT FALSE, SET FALSE;
            GRANT g_super TO u_super WITH INHERIT FALSE, SET TRUE; GRANT g_t TO u_both WITH ADMIN TRUE, INHERIT FALSE, SET TRUE;
            GRANT pg_read_all_data TO u_pre_set WITH INHERIT FALSE, SET TRUE; GRANT pg_read_all_data TO u_pre_admin WITH ADMIN TRUE, INHERIT FALSE, SET FALSE;
            GRANT g_other TO u_other WITH ADMIN TRUE, INHERIT FALSE, SET TRUE; GRANT u_reverse TO g_t WITH INHERIT FALSE, SET TRUE, ADMIN TRUE;
            CREATE DATABASE golden""";

    private static final String OBJECTS = """
            CREATE SCHEMA s; GRANT USAGE ON SCHEMA s TO PUBLIC; CREATE TABLE s.t (id int, a int); GRANT SELECT ON s.t TO g_t; GRANT UPDATE (a) ON s.t TO g_t;
            CREATE TABLE s.owned (id int, a int); ALTER TABLE s.owned OWNER TO g_owner; REVOKE ALL ON s.owned FROM g_owner;
            REVOKE CONNECT ON DATABASE golden FROM PUBLIC; GRANT CONNECT ON DATABASE golden TO g_t, idv_diff_discovery""";

    private static final List<Case> CASES = List.of(
            new Case("a member that inherits has it already", "u_direct", "table", "s.t", "SELECT", Outcome.CONFIRMED, null),
            new Case("SET without INHERIT", "u_set", "table", "s.t", "SELECT", Outcome.POTENTIAL, "SET_ROLE g_t"),
            new Case("the same on one column", "u_set", "column", "s.t.a", "UPDATE", Outcome.POTENTIAL, "SET_ROLE g_t"),
            new Case("neither SET nor INHERIT nor ADMIN", "u_none", "table", "s.t", "SELECT", Outcome.DENIED, null),
            new Case("a chain of SET is one statement", "u_chain", "table", "s.t", "SELECT", Outcome.POTENTIAL, "SET_ROLE g_t"),
            new Case("a chain with a link without SET", "u_broken", "table", "s.t", "SELECT", Outcome.DENIED, null),
            new Case("ADMIN alone", "u_admin", "table", "s.t", "SELECT", Outcome.POTENTIAL, "ADMIN_SELF_GRANT g_t"),
            new Case("the same membership without ADMIN", "u_no_admin", "table", "s.t", "SELECT", Outcome.DENIED, null),
            new Case("ADMIN of a role that is inherited", "u_admin_inh", "table", "s.t", "SELECT", Outcome.POTENTIAL, "ADMIN_SELF_GRANT g_t"),
            new Case("ADMIN of a role to switch to first: two steps", "u_admin_set", "table", "s.t", "SELECT", Outcome.DENIED, null),
            new Case("ADMIN on a superuser: only a superuser may grant it", "u_admin_super", "table", "s.t", "SELECT", Outcome.DENIED, null),
            new Case("a switch to a superuser", "u_super", "table", "s.t", "DELETE", Outcome.POTENTIAL, "SET_ROLE g_super"),
            new Case("both ways: the one that changes nothing is named", "u_both", "table", "s.t", "SELECT", Outcome.POTENTIAL, "SET_ROLE g_t"),
            new Case("a predefined role to switch to", "u_pre_set", "table", "s.t", "SELECT", Outcome.POTENTIAL, "SET_ROLE pg_read_all_data"),
            new Case("a predefined role with ADMIN", "u_pre_admin", "table", "s.t", "SELECT", Outcome.POTENTIAL, "ADMIN_SELF_GRANT pg_read_all_data"),
            new Case("a step to a role that has nothing", "u_other", "table", "s.t", "SELECT", Outcome.DENIED, null),
            new Case("the memberships go the other way", "u_reverse", "table", "s.t", "SELECT", Outcome.DENIED, null),
            new Case("CREATEROLE without ADMIN on the role", "u_create", "table", "s.t", "SELECT", Outcome.DENIED, null),
            new Case("ST16: an owner without the privilege", "g_owner", "table", "s.owned", "SELECT", Outcome.DENIED, null),
            new Case("CONNECT is decided before any switch", "u_set", "database", "golden", "CONNECT", Outcome.DENIED, null),
            new Case("CONNECT after a grant made from another database", "u_admin", "database", "golden", "CONNECT", Outcome.POTENTIAL, "ADMIN_SELF_GRANT g_t"),
            new Case("SET is asked of who logged in", "u_admin_set", "role", "g_t", "SET", Outcome.DENIED, null),
            new Case("SET after a grant", "u_admin", "role", "g_t", "SET", Outcome.POTENTIAL, "ADMIN_SELF_GRANT g_t"),
            new Case("USAGE of a role after a switch", "u_set", "role", "g_t", "USAGE", Outcome.POTENTIAL, "SET_ROLE g_t"));

    static void byHand(List<Server> servers) throws Exception {
        String db = PREFIX + "golden";
        for (Server server : servers) {
            try (Connection c = server.superuser("postgres")) {
                run(c, "CREATE ROLE " + PostgresqlDifferential.DISCOVERY + " LOGIN NOINHERIT");
                for (String s : PostgresqlDifferential.prefixed(CLUSTER).split(";")) {
                    run(c, s);
                }
            }
            try (Connection c = server.superuser(db)) {
                for (String s : PostgresqlDifferential.prefixed(OBJECTS).split(";")) {
                    run(c, s);
                }
                PostgresqlFacts facts = discover(server, "pg", List.of(db), List.of(db + ".s")).world().facts();
                Map<Case, Question> questions = new LinkedHashMap<>();
                List<Role> roles = new ArrayList<>();
                for (Case x : CASES) {
                    Role who = new Role(PREFIX + x.subject(), one(c, "SELECT '" + PREFIX + x.subject() + "'::regrole::oid"));
                    roles.add(who);
                    questions.put(x, new Question(who, PostgresqlDifferential.named(c, x.kind(), x.kind().equals("table") || x.kind().equals("column") ? x.thing()
                            : PREFIX + x.thing(), db), x.privilege()));
                }
                Truth truth = truth(server, roles.stream().distinct().toList(), List.copyOf(questions.values()), facts, "by hand/" + server.version());
                for (Case x : CASES) {
                    Question q = questions.get(x);
                    AccessResult a = ask(facts, q);
                    judge("by hand/" + server.version() + "/" + x.name(), q, a, PgWorld.ask(facts, q.query(PgWorld.SOURCE)), truth, true, false);
                    String step = null;
                    if (a instanceof Potential p) {
                        Made m = named(p);
                        step = m.kind() + " " + one(c, "SELECT replace(" + m.role() + "::regrole::text, '" + PREFIX + "', '')");
                    }
                    if (a.outcome() != x.outcome() || !Objects.equals(step, x.step())) {
                        wrong("by hand/" + server.version() + "/" + x.name() + ": " + a.outcome() + " " + step + " " + a.reasons());
                    }
                    if (x.name().startsWith("ST16") && a.reasons().stream().map(Reason::code).noneMatch("owner-can-grant"::equals)) {
                        wrong("by hand/" + server.version() + "/" + x.name() + ": the owner is not named");
                    }
                    System.out.println(server.version() + "\t" + a.outcome() + "\t" + (step == null ? "" : step) + "\t" + x.name());
                }
            }
            PostgresqlDifferential.clean(server);
        }
        PostgresqlDifferential.COUNTS.forEach((k, v) -> System.out.println(k + "\t" + v));
    }
}
