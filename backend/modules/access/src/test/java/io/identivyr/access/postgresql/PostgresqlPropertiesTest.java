package io.identivyr.access.postgresql;

import static org.assertj.core.api.Assertions.assertThat;

import io.identivyr.access.AccessResult;
import io.identivyr.access.AccessResult.Confirmed;
import io.identivyr.access.AccessResult.Outcome;
import io.identivyr.access.EvaluationRefusedException;
import io.identivyr.access.Witness.Step;
import io.identivyr.access.Witness.StepKind;
import io.identivyr.access.postgresql.PostgresqlRequest.Target;
import io.identivyr.observation.projection.Projection.Applicability;
import io.identivyr.observation.projection.Projection.EntryResult;
import io.identivyr.observation.projection.Projection.RelationshipState;
import io.identivyr.observation.projection.ProjectionEvidence.EntryKey;
import io.identivyr.observation.projection.ProjectionEvidence.Kind;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Random;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.function.Consumer;
import java.util.stream.IntStream;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

/**
 * P1 to P9 of OD-13 for the evaluator of M2-6, over generated clusters. The kit of M2-3 is about one kind of membership
 * and coverage by group; here a membership has three options, an object three states of its ACL, and one entry covers all
 * memberships, so the properties are the same and the cases are generated here. The oracle is {@link Cluster#holds}: a
 * transitive closure over a matrix, which shares nothing with the evaluator. Every property rejects a wrong evaluator, or
 * it proves nothing.
 */
class PostgresqlPropertiesTest {

    static final long SEED = Long.getLong("identivyr.access.properties.seed", 20261223L);
    static final List<String> ROLES = List.of("20000", "20001", "20002", "20003", "20004");
    static final List<String> RELATIONS = List.of("30000", "30001", "30002");
    private static final String OWNER_ROLE = "6171";
    private static final List<EntryKey> MEMBERSHIPS = List.of(new EntryKey("cluster", Kind.OBJECT, "pg.membership"),
            new EntryKey("cluster", Kind.RELATIONSHIP, "pg.member"), new EntryKey("cluster", Kind.RELATIONSHIP, "pg.granted-role"));
    private static final List<EntryKey> ACLS = List.of(new EntryKey(PgWorld.IN_SCHEMA, Kind.OBJECT, "pg.acl-entry"),
            new EntryKey(PgWorld.IN_SCHEMA, Kind.RELATIONSHIP, "pg.acl-on"), new EntryKey(PgWorld.IN_SCHEMA, Kind.RELATIONSHIP, "pg.acl-grantee"));
    private static final Map<Property, String> REPORT = new TreeMap<>();

    // --- The model -------------------------------------------------------------------------------------------------------

    record Member(String member, String role, String options) {
    }

    record Relation(String oid, String owner, boolean builtIn) {
    }

    /** @param column 0 for the whole relation */
    record Granted(String oid, int column, String grantee, Set<String> privileges) {
    }

    record Cluster(List<Member> members, String databaseOwner, String superuser, List<Relation> relations, List<Granted> grants) {

        static final List<String> NODES = List.of("20000", "20001", "20002", "20003", "20004", OWNER_ROLE, "6181");

        boolean[][] closure(String option) {
            boolean[][] reach = new boolean[NODES.size()][NODES.size()];
            for (int i = 0; i < reach.length; i++) {
                reach[i][i] = true;
            }
            members.stream().filter(m -> option.isEmpty() || m.options().contains(option))
                    .forEach(m -> reach[NODES.indexOf(m.member())][NODES.indexOf(m.role())] = true);
            reach[NODES.indexOf(databaseOwner)][NODES.indexOf(OWNER_ROLE)] = true;
            for (int k = 0; k < reach.length; k++) {
                for (int i = 0; i < reach.length; i++) {
                    for (int j = 0; j < reach.length; j++) {
                        reach[i][j] |= reach[i][k] && reach[k][j];
                    }
                }
            }
            return reach;
        }

        boolean holds(String role, PostgresqlRequest q) {
            if (role.equals(superuser)) {
                return true;
            }
            if (q.target() == Target.ROLE) {
                return closure(switch (q.privilege()) {
                    case "USAGE" -> "i";
                    case "SET" -> "s";
                    default -> "";
                })[NODES.indexOf(role)][NODES.indexOf(q.object())];
            }
            boolean[] has = closure("i")[NODES.indexOf(role)];
            Relation r = relations.stream().filter(x -> q.object().equals("5." + x.oid())).findFirst().orElseThrow();
            return q.privilege().equals("SELECT") && has[NODES.indexOf("6181")] || r.builtIn() && has[NODES.indexOf(r.owner())]
                    || grants.stream().anyMatch(g -> g.oid().equals(r.oid()) && g.privileges().contains(q.privilege()) && (g.column() == 0 || g.column() == q.column())
                            && (g.grantee().equals("public") || has[NODES.indexOf(g.grantee())]));
        }
    }

    /** What was observed of a cluster that is {@code truth}. {@code seen} holds every item of the observation, whatever its state. */
    record Observed(Cluster truth, Cluster seen, PgWorld world, Set<String> incomplete) {

        boolean unknown(String key) {
            RelationshipState r = world.relationships.get(key);
            return (r != null ? r.applicability() : world.objects.get(key).applicability()) == Applicability.UNKNOWN;
        }
    }

    record Question(String role, PostgresqlRequest request) {
    }

    interface Evaluator {
        AccessResult ask(Observed o, Question q);
    }

    /**
     * With the bound that P8 is about: every membership ten times at most, in one search for the privilege and four for what the
     * role could do about it, each for what is certain and again for what is possible; and every grant once.
     */
    private static AccessResult real(Observed o, Question q) {
        Set<String> keys = o.world().objects.keySet();
        long memberships = keys.stream().filter(k -> k.startsWith("pg.membership")).count();
        long grants = keys.stream().filter(k -> k.startsWith("pg.acl-entry")).count();
        return PgWorld.ask(new PostgresqlEvaluator((int) (10 * memberships + grants + 1)), o.world().facts(), q.request().askedFor(PgWorld.SOURCE, q.role()));
    }

    /** The real evaluator, on an observation that says something else. */
    private static Evaluator misled(Consumer<PgWorld> lie) {
        return (o, q) -> {
            PgWorld w = o.world().copy();
            lie.accept(w);
            return w.ask(q.role(), q.request());
        };
    }

    static void all(PgWorld w, Applicability from, Applicability to) {
        List.copyOf(w.objects.entrySet()).stream().filter(e -> e.getValue().applicability() == from).forEach(e -> w.state(e.getKey(), to));
        List.copyOf(w.relationships.entrySet()).stream().filter(e -> e.getValue().applicability() == from).forEach(e -> w.state(e.getKey(), to));
    }

    static void closed(PgWorld w) {
        all(w, Applicability.UNKNOWN, Applicability.NOT_OBSERVED_IN_COMPLETE_RUN);
        List.copyOf(w.coverage.keySet()).forEach(k -> w.cover(k, EntryResult.COMPLETE_ELIGIBLE));
    }

    /** Reads only the membership that was granted last, of every role. */
    static void oneMembership(PgWorld w) {
        Set<String> members = new TreeSet<>();
        List.copyOf(w.relationships.values()).reversed().stream().filter(r -> r.type().equals("pg.member")).filter(r -> !members.add(r.to().nativeId()))
                .forEach(r -> w.state("pg.membership " + r.from().nativeId(), Applicability.NOT_OBSERVED_IN_COMPLETE_RUN));
    }

    private static AccessResult twoLevels(Observed o, Question q) {
        return twoLevels(o.world(), q.role()).ask(q.role(), q.request());
    }

    /** Follows two memberships in a row and no third. */
    static PgWorld twoLevels(PgWorld from, String role) {
        PgWorld w = from.copy();
        List<RelationshipState> links = List.copyOf(w.relationships.values());
        Set<String> near = new TreeSet<>(Set.of(role));
        Set<String> followed = new TreeSet<>();
        for (int level = 0; level < 2; level++) {
            links.stream().filter(r -> r.type().equals("pg.member") && near.contains(r.to().nativeId())).forEach(r -> followed.add(r.from().nativeId()));
            links.stream().filter(r -> r.type().equals("pg.granted-role") && followed.contains(r.from().nativeId())).forEach(r -> near.add(r.to().nativeId()));
        }
        w.objects.keySet().removeIf(k -> k.startsWith("pg.membership ") && !followed.contains(k.substring(k.indexOf(' ') + 1)));
        return w;
    }

    private static final Evaluator CLOSED_WORLD = misled(PostgresqlPropertiesTest::closed);
    private static final Evaluator OPTIMISTIC = misled(w -> all(w, Applicability.UNKNOWN, Applicability.UNCERTAIN));
    private static final Evaluator IGNORES_UNCERTAIN = misled(w -> all(w, Applicability.UNCERTAIN, Applicability.NOT_OBSERVED_IN_COMPLETE_RUN));

    private interface Check {
        int violations(PostgresqlPropertiesTest t, Evaluator e, Random r, int cases);
    }

    enum Property {
        P1("every witness is a derivation from observed facts", PostgresqlPropertiesTest::p1, 300, OPTIMISTIC, "CONFIRMED", "uncertain-fact", "unknown-fact"),
        P2("exact on complete observations", PostgresqlPropertiesTest::p2, 400, IGNORES_UNCERTAIN, "CONFIRMED", "DENIED", "uncertain-fact"),
        P3("true in every possible cluster", PostgresqlPropertiesTest::p3, 400, CLOSED_WORLD, "CONFIRMED", "DENIED", "UNKNOWN", "incomplete-entry",
                "unknown-fact", "unknown-owner"),
        P4("no false answer against the hidden truth", PostgresqlPropertiesTest::p4, 300, CLOSED_WORLD, "CONFIRMED", "DENIED", "UNKNOWN",
                "incomplete-entry", "unknown-fact"),
        P5("an added grant or membership never lowers an outcome", PostgresqlPropertiesTest::p5, 300, misled(PostgresqlPropertiesTest::oneMembership),
                "CONFIRMED", "DENIED", "UNKNOWN"),
        P6("more knowledge never reverses a decision", PostgresqlPropertiesTest::p6, 300, OPTIMISTIC, "CONFIRMED", "DENIED", "UNKNOWN", "unknown-fact",
                "incomplete-entry"),
        P7("making every inherited membership direct changes nothing", PostgresqlPropertiesTest::p7, 200, PostgresqlPropertiesTest::twoLevels,
                "CONFIRMED", "DENIED"),
        P8("ends within a multiple of the memberships and grants, also on a circle", PostgresqlPropertiesTest::p8, 2, (o, q) -> {
            throw new EvaluationRefusedException("always");
        }, "large", "circle"),
        P9("independent of the order of arrival", PostgresqlPropertiesTest::p9, 100, (o, q) -> {
            // Believes the facts that came first.
            PgWorld w = o.world().copy();
            List<String> all = List.copyOf(w.objects.keySet());
            all.subList(all.size() / 2, all.size()).forEach(w.objects::remove);
            return w.ask(q.role(), q.request());
        }, "CONFIRMED", "DENIED", "UNKNOWN");

        final String title;
        final Check check;
        final int cases;
        final Evaluator control;
        final Set<String> required;

        Property(String title, Check check, int cases, Evaluator control, String... required) {
            this.title = title;
            this.check = check;
            this.cases = cases;
            this.control = control;
            this.required = Set.of(required);
        }
    }

    private final Map<String, Integer> seen = new TreeMap<>();

    @ParameterizedTest
    @EnumSource(Property.class)
    @DisplayName("The evaluator holds the property, and a wrong one does not")
    void property(Property p) {
        long seed = SEED * 31 + p.ordinal();
        int violations = p.check.violations(this, PostgresqlPropertiesTest::real, new Random(seed), p.cases);
        Map<String, Integer> counted = new TreeMap<>(seen);
        int control = p.check.violations(this, p.control, new Random(seed), p.cases);
        REPORT.put(p, "| %s | %s | %d | %d | %d | %s |%n".formatted(p, p.title, p.cases, violations, control, counted));
        assertThat(violations).as("%s: %s, seed %s", p, p.title, SEED).isZero();
        assertThat(counted.keySet()).as("%s: classes of cases that must occur", p).containsAll(p.required);
        assertThat(control).as("%s accepts its negative control: it checks nothing", p).isPositive();
    }

    @AfterAll
    static void report() throws IOException {
        Files.writeString(Path.of("target", "postgresql-properties.md"), "# Properties of the PostgreSQL privilege evaluator (M2-6)\n\nSeed: " + SEED
                + "\n\n| Property | What it says | Generated clusters | Violations | Violations of the negative control | Questions |\n"
                + "| --- | --- | --- | --- | --- | --- |\n" + String.join("", REPORT.values()));
    }

    // --- Generators -----------------------------------------------------------------------------------------------------

    static <T> T pick(Random r, List<T> from) {
        return from.get(r.nextInt(from.size()));
    }

    private static Set<String> some(Random r) {
        return pick(r, List.of(Set.of("SELECT"), Set.of("INSERT"), Set.of("SELECT", "INSERT"), Set.of("DELETE")));
    }

    static Member member(Random r) {
        int from = r.nextInt(ROLES.size());
        // Upwards only: the server refuses circles. P8 has one all the same.
        String role = from == ROLES.size() - 1 || r.nextInt(12) == 0 ? "6181" : ROLES.get(from + 1 + r.nextInt(ROLES.size() - from - 1));
        return new Member(ROLES.get(from), role, pick(r, List.of("i", "i", "s", "a", "is", "sa", "")));
    }

    static Granted grant(Random r, String relation) {
        int column = Math.max(0, r.nextInt(5) - 2);
        Set<String> privileges = some(r);
        return new Granted(relation, privileges.contains("DELETE") ? 0 : column, pick(r, List.of("public", "20001", "20002", "20003", "20004", "20004", OWNER_ROLE)),
                privileges);
    }

    static Cluster cluster(Random r, int memberships, int grants) {
        List<Relation> relations = RELATIONS.stream().map(t -> new Relation(t, pick(r, ROLES), r.nextInt(3) == 0)).toList();
        List<Member> members = new ArrayList<>();
        IntStream.range(0, memberships).forEach(i -> members.add(member(r)));
        List<Granted> granted = new ArrayList<>();
        for (int i = 0; i < grants; i++) {
            add(granted, relations, grant(r, pick(r, RELATIONS)));
        }
        return new Cluster(members, pick(r, ROLES), r.nextInt(6) == 0 ? pick(r, ROLES) : "none", relations, granted);
    }

    /** One entry for one grantee, as one grantor makes it; and none on a relation that still has the built-in default. */
    static boolean add(List<Granted> to, List<Relation> relations, Granted g) {
        boolean fits = (g.column() > 0 || relations.stream().noneMatch(x -> x.oid().equals(g.oid()) && x.builtIn()))
                && to.stream().noneMatch(x -> x.oid().equals(g.oid()) && x.column() == g.column() && x.grantee().equals(g.grantee()));
        if (fits) {
            to.add(g);
        }
        return fits;
    }

    static List<Question> questions() {
        List<Question> out = new ArrayList<>();
        for (String role : ROLES) {
            for (String t : RELATIONS) {
                out.add(new Question(role, PgWorld.relation(t, "SELECT")));
                out.add(new Question(role, PgWorld.relation(t, "DELETE")));
                out.add(new Question(role, PgWorld.column(t, 1, "INSERT")));
            }
            for (String p : List.of("MEMBER", "USAGE", "SET")) {
                out.add(new Question(role, PgWorld.toRole("20004", p)));
            }
        }
        return out;
    }

    /** How much of a cluster an observation loses. */
    record Loss(double incomplete, double hidden, double uncertain, double unknown) {
    }

    static Observed observe(Random r, Cluster truth, Loss l) {
        Set<String> incomplete = new TreeSet<>();
        for (String side : List.of("memberships", "acls")) {
            if (r.nextDouble() < l.incomplete()) {
                incomplete.add(side);
            }
        }
        Cluster seen = new Cluster(truth.members().stream().filter(m -> !incomplete.contains("memberships") || r.nextDouble() >= l.hidden()).toList(),
                truth.databaseOwner(), truth.superuser(), truth.relations(),
                truth.grants().stream().filter(g -> !incomplete.contains("acls") || r.nextDouble() >= l.hidden()).toList());
        PgWorld w = world(truth, seen, incomplete);
        for (String key : open(w)) {
            double x = r.nextDouble();
            if (x < l.unknown()) {
                w.state(key, Applicability.UNKNOWN);
            } else if (x < l.unknown() + l.uncertain()) {
                w.state(key, Applicability.UNCERTAIN);
            }
        }
        return new Observed(truth, seen, w, incomplete);
    }

    /** What an observation may be in doubt about: memberships, grants with their references, and who owns what. */
    static List<String> open(PgWorld w) {
        List<String> out = new ArrayList<>(w.objects.keySet().stream().filter(k -> k.startsWith("pg.membership") || k.startsWith("pg.acl-entry")).toList());
        out.addAll(w.relationships.keySet());
        return out;
    }

    /** The state of an ACL is a fact about the object, and says that there is an entry also when none was seen. */
    static PgWorld world(Cluster truth, Cluster seen, Set<String> incomplete) {
        PgWorld w = PgWorld.cluster();
        w.relationships.remove("pg.owned-by 5>10");
        w.link("pg.owned-by", "pg.database", "5", "pg.role", seen.databaseOwner(), "cluster");
        ROLES.forEach(x -> w.role(x).fact("pg.role " + x, "superuser", "" + x.equals(seen.superuser())));
        seen.members().forEach(m -> w.member(m.member(), m.role(), m.options()));
        for (Relation t : seen.relations()) {
            boolean entries = truth.grants().stream().anyMatch(g -> g.oid().equals(t.oid()) && g.column() == 0);
            w.relation(t.oid(), "table", t.owner(), t.builtIn() ? "default" : entries ? "explicit" : "empty");
        }
        seen.grants().forEach(g -> w.grant(g.oid(), g.column(), g.grantee(), String.join(",", new TreeSet<>(g.privileges()))));
        (incomplete.contains("memberships") ? MEMBERSHIPS : List.<EntryKey>of()).forEach(k -> w.cover(k, EntryResult.PARTIAL));
        (incomplete.contains("acls") ? ACLS : List.<EntryKey>of()).forEach(k -> w.cover(k, EntryResult.PARTIAL));
        return w;
    }

    private AccessResult ask(Evaluator e, Observed o, Question q) {
        AccessResult a = e.ask(o, q);
        seen.merge("questions", 1, Integer::sum);
        seen.merge(a.outcome().name(), 1, Integer::sum);
        count(!o.incomplete().isEmpty(), "incomplete-entry");
        List<String> open = open(o.world());
        count(open.stream().anyMatch(o::unknown), "unknown-fact");
        count(open.stream().anyMatch(k -> k.startsWith("pg.owned-by") && o.unknown(k)), "unknown-owner");
        count(o.world().objects.values().stream().anyMatch(x -> x.applicability() == Applicability.UNCERTAIN), "uncertain-fact");
        return a;
    }

    private void count(boolean when, String what) {
        if (when) {
            seen.merge(what, 1, Integer::sum);
        }
    }

    // --- Properties ------------------------------------------------------------------------------------------------------

    static final Loss USUAL = new Loss(.3, .3, .2, .1);

    private int p1(Evaluator e, Random r, int n) {
        int v = 0;
        for (int i = 0; i < n; i++) {
            Observed o = observe(r, cluster(r, 5, 5), USUAL);
            for (Question q : questions()) {
                v += !(ask(e, o, q) instanceof Confirmed c) || witnessHolds(o, q, c) ? 0 : 1;
            }
        }
        return v;
    }

    /** Every fact a witness names is usable, its steps follow each other, and the facts it names are enough by themselves. */
    static boolean witnessHolds(Observed o, Question q, Confirmed c) {
        Set<String> named = new TreeSet<>();
        for (Step s : c.witness().steps()) {
            String link = s.name() + " " + s.from().nativeId() + ">" + s.to().nativeId();
            String back = s.name() + " " + s.to().nativeId() + ">" + s.from().nativeId();
            String object = s.to().type() + " " + s.to().nativeId();
            String key = o.world().relationships.containsKey(link) ? link : o.world().relationships.containsKey(back) ? back
                    : s.kind() != StepKind.RULE && s.name().equals(s.from().type()) ? s.from().type() + " " + s.from().nativeId() : object;
            boolean known = o.world().objects.containsKey(key) || o.world().relationships.containsKey(key);
            if (s.kind() != StepKind.RULE && (!known || o.unknown(key))) {
                return false;
            }
            named.add(key);
        }
        List<Member> members = o.seen().members();
        List<Member> used = IntStream.range(0, members.size()).filter(i -> named.contains("pg.membership " + (901 + i))).mapToObj(members::get).toList();
        List<Granted> grants = o.seen().grants().stream().filter(g -> named.contains("pg.acl-entry " + (g.column() > 0 ? "column:5." + g.oid() + "." + g.column()
                : "relation:5." + g.oid()) + "/" + g.grantee() + "/10")).toList();
        boolean databaseOwner = named.contains("pg.owned-by 5>" + o.seen().databaseOwner());
        List<Relation> relations = o.seen().relations().stream().map(t -> new Relation(t.oid(), t.owner(), t.builtIn()
                && named.contains("pg.owned-by 5." + t.oid() + ">" + t.owner()))).toList();
        // An owner that is not named is one that nobody here is.
        return new Cluster(used, databaseOwner ? o.seen().databaseOwner() : OWNER_ROLE, o.seen().superuser(), relations, grants).holds(q.role(), q.request());
    }

    private int p2(Evaluator e, Random r, int n) {
        int v = 0;
        for (int i = 0; i < n; i++) {
            Observed o = observe(r, cluster(r, 2 + r.nextInt(7), r.nextInt(8)), new Loss(0, 0, .3, 0));
            for (Question q : questions()) {
                v += ask(e, o, q).outcome() == (o.truth().holds(q.role(), q.request()) ? Outcome.CONFIRMED : Outcome.DENIED) ? 0 : 1;
            }
        }
        return v;
    }

    /**
     * Every cluster that fits the observation. More memberships and more grants never take a privilege away, so for each choice
     * of the owners that are not known two clusters are enough: with everything that is only possible, and without.
     */
    private int p3(Evaluator e, Random r, int n) {
        int v = 0;
        for (int i = 0; i < n; i++) {
            Observed o = observe(r, cluster(r, 1 + r.nextInt(5), r.nextInt(5)), new Loss(.12, .5, .1, .06));
            List<Cluster> least = clusters(o, false);
            List<Cluster> most = clusters(o, true);
            for (Question q : questions()) {
                Outcome a = ask(e, o, q).outcome();
                v += a == Outcome.CONFIRMED && !least.stream().allMatch(c -> c.holds(q.role(), q.request()))
                        || a == Outcome.DENIED && most.stream().anyMatch(c -> c.holds(q.role(), q.request())) ? 1 : 0;
            }
        }
        return v;
    }

    static List<Cluster> clusters(Observed o, boolean most) {
        List<Member> members = new ArrayList<>();
        for (int i = 0; i < o.seen().members().size(); i++) {
            Member m = o.seen().members().get(i);
            String id = "" + (901 + i);
            // A reference in doubt: the membership could be another role's, or one of another role.
            List<String> whose = o.unknown("pg.member " + id + ">" + m.member()) ? ROLES : List.of(m.member());
            List<String> of = o.unknown("pg.granted-role " + id + ">" + m.role()) ? Cluster.NODES : List.of(m.role());
            if (most || !o.unknown("pg.membership " + id) && whose.size() + of.size() == 2) {
                whose.forEach(a -> of.forEach(b -> members.add(new Member(a, b, m.options()))));
            }
        }
        List<Granted> grants = new ArrayList<>();
        for (Granted g : o.seen().grants()) {
            String id = (g.column() > 0 ? "column:5." + g.oid() + "." + g.column() : "relation:5." + g.oid()) + "/" + g.grantee() + "/10";
            boolean anybody = !g.grantee().equals("public") && o.unknown("pg.acl-grantee " + id + ">" + g.grantee());
            boolean anywhere = o.unknown("pg.acl-on " + id + ">5." + g.oid());
            if (most || !o.unknown("pg.acl-entry " + id) && !anywhere && !anybody) {
                for (String t : anywhere ? RELATIONS : List.of(g.oid())) {
                    if (g.column() > 0 || o.truth().grants().stream().anyMatch(x -> x.oid().equals(t) && x.column() == 0)) {
                        grants.add(new Granted(t, g.column(), anybody ? "public" : g.grantee(), g.privileges()));
                    }
                }
            }
        }
        if (most && o.incomplete().contains("memberships")) {
            IntStream.range(0, ROLES.size()).forEach(i -> IntStream.range(i + 1, ROLES.size()).forEach(j -> members.add(new Member(ROLES.get(i), ROLES.get(j), "isa"))));
            ROLES.forEach(x -> members.add(new Member(x, "6181", "isa")));
        }
        for (Relation t : o.seen().relations()) {
            boolean entry = o.truth().grants().stream().anyMatch(g -> g.oid().equals(t.oid()) && g.column() == 0);
            if (most && o.incomplete().contains("acls")) {
                grants.add(new Granted(t.oid(), entry ? 0 : 1, "public", Set.of("SELECT", "INSERT", "DELETE")));
            }
        }
        List<Cluster> out = new ArrayList<>(List.of(new Cluster(members, o.seen().databaseOwner(), o.seen().superuser(), o.seen().relations(), grants)));
        if (o.unknown("pg.owned-by 5>" + o.seen().databaseOwner())) {
            out = new ArrayList<>(ROLES.stream().map(x -> new Cluster(members, x, o.seen().superuser(), o.seen().relations(), grants)).toList());
        }
        for (Relation t : o.seen().relations()) {
            if (o.unknown("pg.owned-by 5." + t.oid() + ">" + t.owner())) {
                out = new ArrayList<>(out.stream().flatMap(c -> ROLES.stream().map(x -> new Cluster(c.members(), c.databaseOwner(), c.superuser(),
                        c.relations().stream().map(y -> y.oid().equals(t.oid()) ? new Relation(y.oid(), x, y.builtIn()) : y).toList(), c.grants()))).toList());
            }
        }
        return out;
    }

    private int p4(Evaluator e, Random r, int n) {
        int v = 0;
        for (int i = 0; i < n; i++) {
            Observed o = observe(r, cluster(r, 9, 10), new Loss(.2, .4, .1, .05));
            for (Question q : questions()) {
                Outcome a = ask(e, o, q).outcome();
                v += a != Outcome.UNKNOWN && o.truth().holds(q.role(), q.request()) != (a == Outcome.CONFIRMED) ? 1 : 0;
            }
        }
        return v;
    }

    private static int rank(Outcome o) {
        return List.of(Outcome.DENIED, Outcome.UNKNOWN, Outcome.CONFIRMED).indexOf(o);
    }

    private int p5(Evaluator e, Random r, int n) {
        int v = 0;
        for (int i = 0; i < n; i++) {
            Observed before = observe(r, cluster(r, 4, 5), USUAL);
            List<Member> members = new ArrayList<>(before.seen().members());
            List<Granted> grants = new ArrayList<>(before.seen().grants());
            Relation t = pick(r, before.truth().relations());
            // Only where there are entries already: the first grant of all replaces the built-in default, and that may take away.
            boolean entries = before.truth().grants().stream().anyMatch(g -> g.oid().equals(t.oid()) && g.column() == 0);
            if (r.nextBoolean() || !entries || !add(grants, before.seen().relations(), grant(r, t.oid()))) {
                members.add(member(r));
            }
            Cluster more = new Cluster(members, before.seen().databaseOwner(), before.seen().superuser(), before.seen().relations(), grants);
            PgWorld w = world(before.truth(), more, before.incomplete());
            before.world().objects.forEach((k, x) -> w.state(k, x.applicability()));
            before.world().relationships.forEach((k, x) -> w.state(k, x.applicability()));
            Observed after = new Observed(before.truth(), more, w, before.incomplete());
            for (Question q : questions()) {
                v += rank(ask(e, after, q).outcome()) < rank(ask(e, before, q).outcome()) ? 1 : 0;
            }
        }
        return v;
    }

    /** One entry becomes complete, or every doubt is settled, as it is in the cluster. */
    private int p6(Evaluator e, Random r, int n) {
        int v = 0;
        for (int i = 0; i < n; i++) {
            Cluster truth = cluster(r, 5, 6);
            Observed before = observe(r, truth, new Loss(.3, .4, .1, .1));
            // A phantom: something unknown that is not there. Settled, it goes away.
            Set<String> phantoms = new TreeSet<>();
            PgWorld w = before.world();
            Member ghost = member(r);
            phantoms.add("pg.membership " + w.member(ghost.member(), ghost.role(), "is"));
            phantoms.forEach(k -> w.state(k, Applicability.UNKNOWN));
            PgWorld more = w.copy();
            if (before.incomplete().isEmpty() || r.nextBoolean()) {
                open(more).stream().filter(before::unknown).forEach(k -> more.state(k, phantoms.contains(k) ? Applicability.NOT_OBSERVED_IN_COMPLETE_RUN
                        : Applicability.CONTEMPORARY));
            } else {
                List<Member> members = new ArrayList<>(truth.members());
                before.seen().members().forEach(members::remove);
                members.forEach(m -> more.member(m.member(), m.role(), m.options()));
                truth.grants().stream().filter(g -> !before.seen().grants().contains(g))
                        .forEach(g -> more.grant(g.oid(), g.column(), g.grantee(), String.join(",", g.privileges())));
                more.coverage.keySet().stream().toList().forEach(k -> more.cover(k, EntryResult.COMPLETE_ELIGIBLE));
            }
            Observed after = new Observed(truth, before.seen(), more, Set.of());
            for (Question q : questions()) {
                Outcome a = ask(e, before, q).outcome();
                v += a != Outcome.UNKNOWN && ask(e, after, q).outcome() != a ? 1 : 0;
            }
        }
        return v;
    }

    private int p7(Evaluator e, Random r, int n) {
        int v = 0;
        for (int i = 0; i < n; i++) {
            Observed o = observe(r, cluster(r, 6, 5), new Loss(0, 0, 0, 0));
            List<Member> direct = new ArrayList<>(o.seen().members());
            for (String a : ROLES) {
                for (String b : ROLES) {
                    if (!a.equals(b) && !a.equals(o.seen().superuser()) && ask(e, o, new Question(a, PgWorld.toRole(b, "USAGE"))).outcome() == Outcome.CONFIRMED) {
                        direct.add(new Member(a, b, "i"));
                    }
                }
            }
            Cluster same = new Cluster(direct, o.seen().databaseOwner(), o.seen().superuser(), o.seen().relations(), o.seen().grants());
            Observed closed = new Observed(same, same, world(same, same, Set.of()), Set.of());
            for (Question q : questions()) {
                v += ask(e, o, q).outcome() == ask(e, closed, q).outcome() ? 0 : 1;
            }
        }
        return v;
    }

    private int p8(Evaluator e, Random r, int n) {
        int v = 0;
        for (int c = 0; c < n; c++) {
            PgWorld w = PgWorld.cluster();
            int roles = 2000;
            IntStream.range(0, roles).forEach(i -> w.role("" + (20000 + i)));
            for (int i = 0; i < roles; i++) {
                for (int k = 0; k < 3; k++) {
                    int to = c == 0 ? i + 1 + r.nextInt(roles) : r.nextInt(roles);
                    if (to < roles) {
                        w.member("" + (20000 + i), "" + (20000 + to), "is");
                    }
                }
            }
            w.role("90000").relation("30000", "table", "90000", "explicit").grant("30000", 0, "90000", "SELECT");
            long memberships = w.objects.keySet().stream().filter(k -> k.startsWith("pg.membership")).count();
            count(memberships > 2000, "large");
            count(c == 1, "circle");
            try {
                v += ask(e, new Observed(null, null, w, Set.of()), new Question("20000", PgWorld.relation("30000", "SELECT"))).outcome() == Outcome.DENIED ? 0 : 1;
            } catch (EvaluationRefusedException x) {
                v++;
            }
        }
        return v;
    }

    private int p9(Evaluator e, Random r, int n) {
        int v = 0;
        for (int i = 0; i < n; i++) {
            Observed o = observe(r, cluster(r, 6, 6), USUAL);
            Set<String> digests = new TreeSet<>();
            for (int k = 0; k < 3; k++) {
                Observed again = new Observed(o.truth(), o.seen(), o.world().shuffled(r), o.incomplete());
                StringBuilder all = new StringBuilder();
                questions().forEach(q -> all.append(ask(e, again, q).contentDigest()));
                digests.add(all.toString());
            }
            v += digests.size() > 1 ? 1 : 0;
        }
        return v;
    }
}
