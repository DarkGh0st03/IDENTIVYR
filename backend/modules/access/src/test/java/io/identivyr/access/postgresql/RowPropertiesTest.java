package io.identivyr.access.postgresql;

import static io.identivyr.access.postgresql.PostgresqlPropertiesTest.pick;
import static org.assertj.core.api.Assertions.assertThat;

import io.identivyr.access.AccessResult;
import io.identivyr.access.AccessResult.Confirmed;
import io.identivyr.access.AccessResult.Outcome;
import io.identivyr.access.EvaluationRefusedException;
import io.identivyr.access.Witness.Step;
import io.identivyr.access.Witness.StepKind;
import io.identivyr.access.Work;
import io.identivyr.access.postgresql.PostgresqlPropertiesTest.Loss;
import io.identivyr.access.postgresql.PostgresqlPropertiesTest.Member;
import io.identivyr.access.postgresql.RowRequest.Command;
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
 * P1 to P9 of OD-13, and P10 of its own, for the three evaluators of M2-7 together, over generated clusters with one relation. The oracle is
 * {@link Cluster#layers}: what the server decides, with the third answer "a policy decides" where one applies, which is what
 * makes an UNKNOWN right also on a complete observation. It shares nothing with the evaluators.
 */
class RowPropertiesTest {

    private static final List<String> ROLES = List.of("20000", "20001", "20002", "20003", "20004");
    private static final String READS_ALL = "6181";
    private static final String T = "30000";
    private static final Map<Property, String> REPORT = new TreeMap<>();

    // --- The model -------------------------------------------------------------------------------------------------------

    enum Says { YES, NO, A_POLICY_DECIDES }

    /** @param roles empty for PUBLIC */
    record Rule(String command, boolean permissive, Set<String> roles, boolean using, boolean check) {
    }

    /** @param usage who has USAGE on the schema, or {@code public}; {@code granted} has everything on the relation */
    record Cluster(List<Member> members, String superuser, String bypassing, String noLogin, String owner, boolean enabled, boolean forced, String usage, String granted,
            List<Rule> rules) {

        private Set<String> inherits(String role) {
            return through("i", role);
        }

        /** The roles, other than this one, that a session of it may switch to, and so could begin as. */
        private Set<String> assumes(String role) {
            Set<String> all = through("s", role);
            all.remove(role);
            return all;
        }

        private Set<String> through(String option, String role) {
            Set<String> all = new TreeSet<>(Set.of(role));
            while (members.stream().filter(m -> m.options().contains(option) && all.contains(m.member())).map(m -> all.add(m.role())).toList().contains(true)) {
                continue;
            }
            return all;
        }

        /** USAGE, the privilege and row security: whether each of them leaves something. */
        private List<Boolean> parts(String role, Command c) {
            Set<String> has = inherits(role);
            boolean superuser = role.equals(this.superuser);
            boolean readsAll = has.contains(READS_ALL);
            return List.of(superuser || usage.equals("public") || has.contains(usage) || readsAll, superuser || has.contains(granted) || c == Command.READ_ROWS && readsAll,
                    layers(role, c).get(1) != Says.NO);
        }

        /** As {@link #layers}, but A_POLICY_DECIDES stands for a refusal too that a role to begin as could undo: every part refused is one that such a role has. */
        List<Says> withoutSettings(String role, Command c) {
            List<Says> as = layers(role, c);
            List<Boolean> own = parts(role, c);
            boolean open = as.get(2) != Says.NO && IntStream.range(0, 3).allMatch(i -> own.get(i) || assumes(role).stream().anyMatch(x -> parts(x, c).get(i)));
            return as.stream().map(s -> open && s == Says.NO ? Says.A_POLICY_DECIDES : s).toList();
        }

        /** L1, L2 and L3. */
        List<Says> layers(String role, Command c) {
            Set<String> has = inherits(role);
            boolean superuser = role.equals(this.superuser);
            boolean privileges = superuser || (usage.equals("public") || has.contains(usage) || has.contains(READS_ALL))
                    && (has.contains(granted) || c == Command.READ_ROWS && has.contains(READS_ALL));
            boolean exempt = !enabled || superuser || role.equals(bypassing) || !forced && has.contains(owner);
            boolean applies = rules.stream().anyMatch(p -> p.permissive() && (p.command().equals("all") || c.name().toLowerCase(java.util.Locale.ROOT).startsWith(
                    p.command().equals("select") ? "read" : p.command())) && (p.using() || c == Command.INSERT_ROWS && p.check())
                    && (p.roles().isEmpty() || p.roles().stream().anyMatch(has::contains)));
            return List.of(privileges ? Says.YES : Says.NO, exempt ? Says.YES : applies ? Says.A_POLICY_DECIDES : Says.NO, role.equals(noLogin) ? Says.NO : Says.YES);
        }

        Cluster with(List<Member> members, List<Rule> rules, String owner) {
            return new Cluster(members, superuser, bypassing, noLogin, owner, enabled, forced, usage, granted, rules);
        }
    }

    record Observed(Cluster truth, Cluster seen, PgWorld world, Set<String> incomplete) {

        private boolean unknown(String key) {
            RelationshipState r = world.relationships.get(key);
            return (r != null ? r.applicability() : world.objects.get(key).applicability()) == Applicability.UNKNOWN;
        }
    }

    record Question(String role, Command command) {
    }

    interface Evaluator {
        RowAccess ask(PgWorld w, Question q);
    }

    private static RowAccess ask(PgWorld w, Question q, int maxSteps) {
        return RowAccess.evaluate(new RowRequest(q.command(), PgWorld.relation(T, q.command().privilege)).askedFor(PgWorld.SOURCE, q.role()), w.facts(), PgWorld.CONTEXT,
                LoginAssumption.WITHOUT_PASSWORD, maxSteps, Work.unlimited());
    }

    /** With the bound that P8 is about: the one of a single privilege, and every policy once. */
    private static RowAccess real(PgWorld w, Question q) {
        long memberships = w.objects.keySet().stream().filter(k -> k.startsWith("pg.membership")).count();
        long others = w.objects.keySet().stream().filter(k -> k.startsWith("pg.acl-entry") || k.startsWith("pg.policy")).count();
        return ask(w, q, (int) (10 * memberships + others + 1));
    }

    private static Evaluator misled(Consumer<PgWorld> lie) {
        return (o, q) -> {
            PgWorld w = o.copy();
            lie.accept(w);
            return ask(w, q, 10_000);
        };
    }

    private static final Evaluator CLOSED_WORLD = misled(PostgresqlPropertiesTest::closed);
    private static final Evaluator OPTIMISTIC = misled(w -> PostgresqlPropertiesTest.all(w, Applicability.UNKNOWN, Applicability.UNCERTAIN));
    private static final Evaluator IGNORES_UNCERTAIN = misled(w -> PostgresqlPropertiesTest.all(w, Applicability.UNCERTAIN, Applicability.NOT_OBSERVED_IN_COMPLETE_RUN));

    private interface Check {
        int violations(RowPropertiesTest t, Evaluator e, Random r, int cases);
    }

    enum Property {
        P1("every witness is a derivation from observed facts", RowPropertiesTest::p1, 400, OPTIMISTIC, "CONFIRMED", "uncertain-fact", "unknown-fact"),
        P2("exact on complete observations, UNKNOWN where a policy decides", RowPropertiesTest::p2, 1500, IGNORES_UNCERTAIN, "CONFIRMED", "DENIED", "UNKNOWN", "uncertain-fact"),
        P3("true in every possible cluster", RowPropertiesTest::p3, 1000, CLOSED_WORLD, "CONFIRMED", "DENIED", "UNKNOWN", "incomplete-entry", "unknown-fact", "unknown-owner"),
        P4("no false answer against the hidden truth", RowPropertiesTest::p4, 1000, CLOSED_WORLD, "CONFIRMED", "DENIED", "UNKNOWN", "incomplete-entry", "unknown-fact"),
        P5("an added policy or membership never lowers an outcome", RowPropertiesTest::p5, 600, misled(PostgresqlPropertiesTest::oneMembership), "CONFIRMED", "DENIED", "UNKNOWN"),
        P6("more knowledge never reverses a decision", RowPropertiesTest::p6, 600, OPTIMISTIC, "CONFIRMED", "DENIED", "UNKNOWN", "unknown-fact", "incomplete-entry"),
        P7("making every inherited membership direct changes nothing", RowPropertiesTest::p7, 400,
                (w, q) -> ask(PostgresqlPropertiesTest.twoLevels(w, q.role()), q, 10_000), "CONFIRMED", "DENIED"),
        P8("ends within a multiple of the memberships, grants and policies, also on a circle", RowPropertiesTest::p8, 2, (w, q) -> {
            throw new EvaluationRefusedException("always");
        }, "large", "circle"),
        P9("independent of the order of arrival", RowPropertiesTest::p9, 200, misled(w -> {
            List<String> all = List.copyOf(w.objects.keySet());
            all.subList(all.size() / 2, all.size()).forEach(w.objects::remove);
        }), "CONFIRMED", "DENIED", "UNKNOWN"),
        P10("no false DENIED, whichever role the session begins as", RowPropertiesTest::p10, 1000, CLOSED_WORLD, "DENIED", "UNKNOWN", "incomplete-entry", "unknown-fact", "begins-as-another");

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
    @DisplayName("The evaluators hold the property, and wrong ones do not")
    void property(Property p) {
        long seed = PostgresqlPropertiesTest.SEED * 37 + p.ordinal();
        int violations = p.check.violations(this, RowPropertiesTest::real, new Random(seed), p.cases);
        Map<String, Integer> counted = new TreeMap<>(seen);
        int control = p.check.violations(this, p.control, new Random(seed), p.cases);
        REPORT.put(p, "| %s | %s | %d | %d | %d | %s |%n".formatted(p, p.title, p.cases, violations, control, counted));
        assertThat(violations).as("%s: %s", p, p.title).isZero();
        assertThat(counted.keySet()).as("%s: classes of cases that must occur", p).containsAll(p.required);
        assertThat(control).as("%s accepts its negative control: it checks nothing", p).isPositive();
    }

    @AfterAll
    static void report() throws IOException {
        Files.writeString(Path.of("target", "postgresql-row-properties.md"), "# Properties of the PostgreSQL row evaluators (M2-7)\n\nSeed: " + PostgresqlPropertiesTest.SEED
                + "\n\n| Property | What it says | Generated clusters | Violations | Violations of the negative control | Questions |\n"
                + "| --- | --- | --- | --- | --- | --- |\n" + String.join("", REPORT.values()));
    }

    // --- Generators -----------------------------------------------------------------------------------------------------

    private static Member member(Random r) {
        int from = r.nextInt(ROLES.size());
        String role = from == ROLES.size() - 1 || r.nextInt(12) == 0 ? READS_ALL : ROLES.get(from + 1 + r.nextInt(ROLES.size() - from - 1));
        return new Member(ROLES.get(from), role, pick(r, List.of("i", "i", "i", "s", "a", "is", "")));
    }

    private static Rule rule(Random r) {
        String command = pick(r, List.of("all", "select", "insert", "update", "delete"));
        Set<String> roles = new TreeSet<>();
        IntStream.range(0, r.nextInt(3)).forEach(i -> roles.add(pick(r, ROLES)));
        return new Rule(command, r.nextInt(4) > 0, roles, !command.equals("insert") && r.nextInt(6) > 0, !Set.of("select", "delete").contains(command) && r.nextBoolean());
    }

    private static String maybe(Random r, int one) {
        return r.nextInt(one) == 0 ? pick(r, ROLES) : "none";
    }

    private static Cluster cluster(Random r, int memberships, int rules) {
        List<Member> members = new ArrayList<>();
        IntStream.range(0, memberships).forEach(i -> members.add(member(r)));
        List<Rule> all = new ArrayList<>();
        IntStream.range(0, rules).forEach(i -> all.add(rule(r)));
        return new Cluster(members, maybe(r, 6), maybe(r, 4), maybe(r, 4), pick(r, ROLES), r.nextInt(6) > 0, r.nextInt(3) == 0, r.nextBoolean() ? "public" : pick(r, ROLES),
                pick(r, ROLES.subList(2, 5)), all);
    }

    private static List<Question> questions() {
        return ROLES.stream().flatMap(x -> List.of(Command.values()).stream().map(c -> new Question(x, c))).toList();
    }

    private static PgWorld world(Cluster c, Set<String> incomplete) {
        PgWorld w = PgWorld.cluster();
        for (String x : ROLES) {
            w.role(x).fact("pg.role " + x, "superuser", "" + x.equals(c.superuser())).fact("pg.role " + x, "bypass_rls", "" + x.equals(c.bypassing()))
                    .fact("pg.role " + x, "can_login", "" + !x.equals(c.noLogin()));
        }
        c.members().forEach(m -> w.member(m.member(), m.role(), m.options()));
        w.object("pg.schema", "5.40000", PgWorld.IN_DB, "10", "name", "s", "acl_state", "explicit");
        w.grant("pg.schema", "5.40000", PgWorld.IN_DB, 0, c.usage(), "USAGE");
        w.relation(T, "table", c.owner(), "explicit").grant(T, 0, c.granted(), "SELECT,INSERT,UPDATE,DELETE");
        w.fact("pg.relation 5." + T, "row_security", "" + c.enabled()).fact("pg.relation 5." + T, "force_row_security", "" + c.forced());
        for (int i = 0; i < c.rules().size(); i++) {
            Rule p = c.rules().get(i);
            String key = "pg.policy " + w.policy("" + (50000 + i), T, p.command(), p.permissive(), p.roles().isEmpty() ? "public" : String.join(",", p.roles()));
            w.fact(key, "has_using", "" + p.using()).fact(key, "has_with_check", "" + p.check());
        }
        for (EntryKey k : List.copyOf(w.coverage.keySet())) {
            if (incomplete.contains("memberships") && k.type().equals("pg.membership") || incomplete.contains("policies") && k.kind() == Kind.OBJECT && k.type().equals("pg.policy")) {
                w.cover(k, EntryResult.PARTIAL);
            }
        }
        return w;
    }

    private static List<String> open(PgWorld w) {
        List<String> out = new ArrayList<>(w.objects.keySet().stream().filter(k -> k.startsWith("pg.membership") || k.startsWith("pg.policy")).toList());
        w.relationships.keySet().stream().filter(k -> Set.of("pg.member", "pg.granted-role", "pg.policy-on", "pg.policy-role").contains(k.substring(0, k.indexOf(' ')))
                || k.startsWith("pg.owned-by 5." + T)).forEach(out::add);
        return out;
    }

    private static Observed observe(Random r, Cluster truth, Loss l) {
        Set<String> incomplete = new TreeSet<>();
        for (String side : List.of("memberships", "policies")) {
            if (r.nextDouble() < l.incomplete()) {
                incomplete.add(side);
            }
        }
        Cluster seen = truth.with(truth.members().stream().filter(m -> !incomplete.contains("memberships") || r.nextDouble() >= l.hidden()).toList(),
                truth.rules().stream().filter(p -> !incomplete.contains("policies") || r.nextDouble() >= l.hidden()).toList(), truth.owner());
        PgWorld w = world(seen, incomplete);
        for (String key : open(w)) {
            double x = r.nextDouble();
            if (x < l.unknown() + l.uncertain()) {
                w.state(key, x < l.unknown() ? Applicability.UNKNOWN : Applicability.UNCERTAIN);
            }
        }
        return new Observed(truth, seen, w, incomplete);
    }

    private List<AccessResult> ask(Evaluator e, Observed o, Question q) {
        RowAccess a = e.ask(o.world(), q);
        List<AccessResult> layers = a.layers().layers();
        Outcome weakest = List.of(Outcome.DENIED, Outcome.UNKNOWN, Outcome.CONFIRMED).stream().filter(x -> layers.stream().anyMatch(l -> l.outcome() == x)).findFirst().orElseThrow();
        assertThat(a.outcome()).as("never more, nor less, than the weakest layer").isEqualTo(weakest);
        assertThat(a.causes().isEmpty()).isEqualTo(a.outcome() != Outcome.DENIED);
        seen.merge("questions", 1, Integer::sum);
        seen.merge(a.outcome().name(), 1, Integer::sum);
        count(!o.incomplete().isEmpty(), "incomplete-entry");
        List<String> open = open(o.world());
        count(open.stream().anyMatch(o::unknown), "unknown-fact");
        count(open.stream().anyMatch(k -> k.startsWith("pg.owned-by") && o.unknown(k)), "unknown-owner");
        count(o.world().objects.values().stream().anyMatch(x -> x.applicability() == Applicability.UNCERTAIN), "uncertain-fact");
        return layers;
    }

    private void count(boolean when, String what) {
        if (when) {
            seen.merge(what, 1, Integer::sum);
        }
    }

    private static boolean falseAnswer(Outcome a, Says truth) {
        return a == Outcome.CONFIRMED && truth != Says.YES || a == Outcome.DENIED && truth != Says.NO;
    }

    // --- Properties ------------------------------------------------------------------------------------------------------

    private static final Loss USUAL = new Loss(.3, .3, .2, .1);

    private int p1(Evaluator e, Random r, int n) {
        int v = 0;
        for (int i = 0; i < n; i++) {
            Observed o = observe(r, cluster(r, 6, 2), USUAL);
            for (Question q : questions()) {
                List<AccessResult> layers = ask(e, o, q);
                for (int l = 0; l < 3; l++) {
                    v += !(layers.get(l) instanceof Confirmed c) || witnessHolds(o, q, l, c) ? 0 : 1;
                }
            }
        }
        return v;
    }

    /** Every fact a witness names is usable, and with the memberships and the owner that it names alone the layer still says yes. */
    private static boolean witnessHolds(Observed o, Question q, int layer, Confirmed c) {
        Set<String> named = new TreeSet<>();
        for (Step s : c.witness().steps()) {
            for (String key : List.of(s.name() + " " + s.from().nativeId() + ">" + s.to().nativeId(), s.name() + " " + s.to().nativeId() + ">" + s.from().nativeId(),
                    s.name() + " " + s.from().nativeId(), s.name() + " " + s.to().nativeId())) {
                if (s.kind() != StepKind.RULE && (o.world().relationships.containsKey(key) || o.world().objects.containsKey(key))) {
                    if (o.unknown(key)) {
                        return false;
                    }
                    named.add(key);
                }
            }
        }
        List<Member> members = o.seen().members();
        List<Member> used = IntStream.range(0, members.size()).filter(i -> named.contains("pg.membership " + (901 + i))).mapToObj(members::get).toList();
        String owner = named.contains("pg.owned-by 5." + T + ">" + o.seen().owner()) ? o.seen().owner() : "none";
        return o.seen().with(used, List.of(), owner).layers(q.role(), q.command()).get(layer) == Says.YES;
    }

    private int p2(Evaluator e, Random r, int n) {
        int v = 0;
        for (int i = 0; i < n; i++) {
            Observed o = observe(r, cluster(r, r.nextInt(8), r.nextInt(4)), new Loss(0, 0, .3, 0));
            for (Question q : questions()) {
                List<Outcome> right = o.truth().withoutSettings(q.role(), q.command()).stream()
                        .map(s -> s == Says.YES ? Outcome.CONFIRMED : s == Says.NO ? Outcome.DENIED : Outcome.UNKNOWN).toList();
                v += ask(e, o, q).stream().map(AccessResult::outcome).toList().equals(right) ? 0 : 1;
            }
        }
        return v;
    }

    /** More memberships and more policies only add: with each possible owner, the least and the most of them are enough. */
    private int p3(Evaluator e, Random r, int n) {
        int v = 0;
        for (int i = 0; i < n; i++) {
            Observed o = observe(r, cluster(r, 1 + r.nextInt(5), r.nextInt(3)), new Loss(.12, .5, .1, .06));
            List<Cluster> possible = new ArrayList<>(clusters(o, false));
            possible.addAll(clusters(o, true));
            for (Question q : questions()) {
                List<AccessResult> a = ask(e, o, q);
                v += possible.stream().anyMatch(c -> IntStream.range(0, 3).anyMatch(l -> falseAnswer(a.get(l).outcome(), c.layers(q.role(), q.command()).get(l)))) ? 1 : 0;
            }
        }
        return v;
    }

    private static List<Cluster> clusters(Observed o, boolean most) {
        List<Member> members = new ArrayList<>();
        for (int i = 0; i < o.seen().members().size(); i++) {
            Member m = o.seen().members().get(i);
            String id = "" + (901 + i);
            boolean anyMember = o.unknown("pg.member " + id + ">" + m.member());
            boolean anyRole = o.unknown("pg.granted-role " + id + ">" + m.role());
            List<String> of = new ArrayList<>(anyRole ? ROLES : List.of(m.role()));
            if (anyRole) {
                of.add(READS_ALL);
            }
            if (most || !anyMember && !anyRole && !o.unknown("pg.membership " + id)) {
                (anyMember ? ROLES : List.of(m.member())).forEach(a -> of.forEach(b -> members.add(new Member(a, b, m.options()))));
            }
        }
        List<Rule> rules = new ArrayList<>();
        for (int i = 0; i < o.seen().rules().size(); i++) {
            Rule p = o.seen().rules().get(i);
            String id = "5." + (50000 + i);
            boolean anybody = p.roles().stream().anyMatch(x -> o.unknown("pg.policy-role " + id + ">" + x));
            boolean sure = !o.unknown("pg.policy " + id) && !o.unknown("pg.policy-on " + id + ">5." + T);
            if (most) {
                // What is in doubt about the policy itself could be anything.
                rules.add(new Rule(p.command(), p.permissive(), anybody ? Set.of() : p.roles(), p.using(), p.check()));
            } else if (sure && !anybody) {
                rules.add(p);
            }
        }
        if (most && o.incomplete().contains("memberships")) {
            ROLES.forEach(a -> ROLES.stream().filter(b -> b.compareTo(a) > 0).forEach(b -> members.add(new Member(a, b, "isa"))));
            ROLES.forEach(a -> members.add(new Member(a, READS_ALL, "isa")));
        }
        if (most && o.incomplete().contains("policies")) {
            rules.add(new Rule("all", true, Set.of(), true, true));
        }
        boolean anyOwner = o.unknown("pg.owned-by 5." + T + ">" + o.seen().owner());
        return (anyOwner ? ROLES : List.of(o.seen().owner())).stream().map(x -> o.seen().with(members, rules, x)).toList();
    }

    private int p4(Evaluator e, Random r, int n) {
        int v = 0;
        for (int i = 0; i < n; i++) {
            Observed o = observe(r, cluster(r, 8, 4), new Loss(.2, .4, .1, .05));
            for (Question q : questions()) {
                List<AccessResult> a = ask(e, o, q);
                List<Says> truth = o.truth().layers(q.role(), q.command());
                v += IntStream.range(0, 3).anyMatch(l -> falseAnswer(a.get(l).outcome(), truth.get(l))) ? 1 : 0;
            }
        }
        return v;
    }

    private int p10(Evaluator e, Random r, int n) {
        int v = 0;
        for (int i = 0; i < n; i++) {
            Observed o = observe(r, cluster(r, 8, 4), new Loss(.1, .3, .1, .05));
            for (Question q : questions()) {
                boolean login = o.truth().layers(q.role(), q.command()).get(2) == Says.YES;
                boolean rows = login && o.truth().assumes(q.role()).stream().anyMatch(x -> !o.truth().layers(x, q.command()).subList(0, 2).contains(Says.NO));
                count(rows, "begins-as-another");
                v += ask(e, o, q).stream().anyMatch(l -> l.outcome() == Outcome.DENIED) && rows ? 1 : 0;
            }
        }
        return v;
    }

    private static List<Integer> ranks(List<AccessResult> a) {
        return a.stream().map(x -> List.of(Outcome.DENIED, Outcome.UNKNOWN, Outcome.CONFIRMED).indexOf(x.outcome())).toList();
    }

    private int p5(Evaluator e, Random r, int n) {
        int v = 0;
        for (int i = 0; i < n; i++) {
            Observed before = observe(r, cluster(r, 4, 2), USUAL);
            List<Member> members = new ArrayList<>(before.seen().members());
            List<Rule> rules = new ArrayList<>(before.seen().rules());
            if (r.nextBoolean()) {
                members.add(member(r));
            } else {
                rules.add(rule(r));
            }
            Cluster more = before.seen().with(members, rules, before.seen().owner());
            PgWorld w = world(more, before.incomplete());
            before.world().objects.forEach((k, x) -> w.state(k, x.applicability()));
            before.world().relationships.forEach((k, x) -> w.state(k, x.applicability()));
            Observed after = new Observed(before.truth(), more, w, before.incomplete());
            for (Question q : questions()) {
                List<Integer> then = ranks(ask(e, before, q));
                List<Integer> now = ranks(ask(e, after, q));
                v += IntStream.range(0, 3).anyMatch(l -> now.get(l) < then.get(l)) ? 1 : 0;
            }
        }
        return v;
    }

    private int p6(Evaluator e, Random r, int n) {
        int v = 0;
        for (int i = 0; i < n; i++) {
            Observed before = observe(r, cluster(r, 5, 3), new Loss(.3, .4, .1, .1));
            PgWorld w = before.world();
            // Something unknown that is not there: settled, it goes away.
            Member ghost = member(r);
            Set<String> phantoms = Set.of("pg.membership " + w.member(ghost.member(), ghost.role(), "is"), "pg.policy " + w.policy("59999", T, "all", true, pick(r, ROLES)));
            phantoms.forEach(k -> w.state(k, Applicability.UNKNOWN));
            PgWorld more = before.incomplete().isEmpty() || r.nextBoolean() ? w.copy() : world(before.truth(), Set.of());
            if (more.objects.keySet().containsAll(phantoms)) {
                open(more).stream().filter(before::unknown).forEach(k -> more.state(k, phantoms.contains(k) ? Applicability.NOT_OBSERVED_IN_COMPLETE_RUN : Applicability.CONTEMPORARY));
            }
            Observed after = new Observed(before.truth(), before.seen(), more, Set.of());
            for (Question q : questions()) {
                List<AccessResult> a = ask(e, before, q);
                List<AccessResult> b = ask(e, after, q);
                v += IntStream.range(0, 3).anyMatch(l -> a.get(l).outcome() != Outcome.UNKNOWN && a.get(l).outcome() != b.get(l).outcome()) ? 1 : 0;
            }
        }
        return v;
    }

    private int p7(Evaluator e, Random r, int n) {
        int v = 0;
        for (int i = 0; i < n; i++) {
            Observed o = observe(r, cluster(r, 8, 2), new Loss(0, 0, 0, 0));
            List<Member> direct = new ArrayList<>(o.seen().members());
            ROLES.forEach(a -> o.seen().inherits(a).stream().filter(b -> !a.equals(b)).forEach(b -> direct.add(new Member(a, b, "i"))));
            Cluster same = o.seen().with(direct, o.seen().rules(), o.seen().owner());
            Observed closed = new Observed(same, same, world(same, Set.of()), Set.of());
            for (Question q : questions()) {
                v += ranks(ask(e, o, q)).equals(ranks(ask(e, closed, q))) ? 0 : 1;
            }
        }
        return v;
    }

    private int p8(Evaluator e, Random r, int n) {
        int v = 0;
        for (int c = 0; c < n; c++) {
            PgWorld w = world(new Cluster(List.of(), "none", "none", "none", "20004", true, false, "public", "20003", List.of()), Set.of());
            int roles = 2000;
            IntStream.range(5, roles).forEach(i -> w.role("" + (20000 + i)));
            for (int i = 5; i < roles; i++) {
                for (int k = 0; k < 3; k++) {
                    int to = c == 0 ? i + 1 + r.nextInt(roles) : 5 + r.nextInt(roles - 5);
                    if (to < roles) {
                        w.member("" + (20000 + i), "" + (20000 + to), "is");
                    }
                }
            }
            IntStream.range(0, 1000).forEach(i -> w.policy("" + (50000 + i), T, "all", true, "20002"));
            long memberships = w.objects.keySet().stream().filter(k -> k.startsWith("pg.membership")).count();
            count(memberships > 2000, "large");
            count(c == 1, "circle");
            try {
                v += ranks(ask(e, new Observed(null, null, w, Set.of()), new Question("20005", Command.READ_ROWS))).equals(List.of(0, 0, 2)) ? 0 : 1;
            } catch (EvaluationRefusedException x) {
                v++;
            }
        }
        return v;
    }

    private int p9(Evaluator e, Random r, int n) {
        int v = 0;
        for (int i = 0; i < n; i++) {
            Observed o = observe(r, cluster(r, 6, 3), USUAL);
            Set<String> digests = new TreeSet<>();
            for (int k = 0; k < 3; k++) {
                Observed again = new Observed(o.truth(), o.seen(), o.world().shuffled(r), o.incomplete());
                StringBuilder all = new StringBuilder();
                questions().forEach(q -> ask(e, again, q).forEach(a -> all.append(a.contentDigest())));
                digests.add(all.toString());
            }
            v += digests.size() > 1 ? 1 : 0;
        }
        return v;
    }
}
