package io.identivyr.access.postgresql;

import static io.identivyr.access.postgresql.PostgresqlPropertiesTest.USUAL;
import static io.identivyr.access.postgresql.PostgresqlPropertiesTest.cluster;
import static io.identivyr.access.postgresql.PostgresqlPropertiesTest.clusters;
import static io.identivyr.access.postgresql.PostgresqlPropertiesTest.member;
import static io.identivyr.access.postgresql.PostgresqlPropertiesTest.observe;
import static io.identivyr.access.postgresql.PostgresqlPropertiesTest.open;
import static org.assertj.core.api.Assertions.assertThat;

import io.identivyr.access.AccessResult;
import io.identivyr.access.AccessResult.Confirmed;
import io.identivyr.access.AccessResult.Outcome;
import io.identivyr.access.AccessResult.Potential;
import io.identivyr.access.EvaluationRefusedException;
import io.identivyr.access.Witness;
import io.identivyr.access.Witness.Step;
import io.identivyr.access.Witness.StepKind;
import io.identivyr.access.postgresql.PostgresqlPropertiesTest.Cluster;
import io.identivyr.access.postgresql.PostgresqlPropertiesTest.Loss;
import io.identivyr.access.postgresql.PostgresqlPropertiesTest.Member;
import io.identivyr.access.postgresql.PostgresqlPropertiesTest.Observed;
import io.identivyr.access.postgresql.PostgresqlPropertiesTest.Question;
import io.identivyr.access.postgresql.PostgresqlRequest.Target;
import io.identivyr.access.postgresql.potential.PostgresqlPotentialEvaluator;
import io.identivyr.observation.projection.Projection.Applicability;
import io.identivyr.observation.projection.Projection.EntryResult;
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
 * P1 to P9 of OD-13 for the PostgreSQL steps of M2-10, and that they never change a direct answer but from DENIED or UNKNOWN to
 * POTENTIAL. The clusters and the closure over a matrix are those of {@link PostgresqlPropertiesTest}; who may take a step is asked
 * of that closure.
 */
class PostgresqlPotentialPropertiesTest {

    private static final long SEED = PostgresqlPropertiesTest.SEED + 10;
    private static final Map<Property, String> REPORT = new TreeMap<>();

    interface Evaluator {
        AccessResult ask(Observed o, Question q);
    }

    private interface Check {
        int violations(PostgresqlPotentialPropertiesTest t, Evaluator e, Random r, int cases);
    }

    static AccessResult ask(PostgresqlPotentialEvaluator e, PostgresqlFacts facts, String role, PostgresqlRequest q) {
        return e.evaluate(q.askedFor(PgWorld.SOURCE, role), facts, PostgresqlPotentialEvaluator.provenance(PgWorld.CONTEXT, PgWorld.SOURCE));
    }

    private static AccessResult real(Observed o, Question q) {
        return ask(new PostgresqlPotentialEvaluator(), o.world().facts(), q.role(), q.request());
    }

    private static AccessResult direct(Observed o, Question q) {
        return o.world().ask(q.role(), q.request());
    }

    private static Evaluator misled(Consumer<PgWorld> lie) {
        return (o, q) -> {
            PgWorld w = o.world().copy();
            lie.accept(w);
            return real(new Observed(o.truth(), o.seen(), w, o.incomplete()), q);
        };
    }

    private static final Evaluator CLOSED_WORLD = misled(PostgresqlPropertiesTest::closed);
    private static final Evaluator OPTIMISTIC = misled(w -> PostgresqlPropertiesTest.all(w, Applicability.UNKNOWN, Applicability.UNCERTAIN));
    private static final Evaluator ONE_MEMBERSHIP = misled(PostgresqlPropertiesTest::oneMembership);

    enum Property {
        P1("both halves of a step are derivations from observed facts", PostgresqlPotentialPropertiesTest::p1, 200, OPTIMISTIC, "set-role", "admin-self-grant",
                "uncertain-fact"),
        P2("exact on complete observations", PostgresqlPotentialPropertiesTest::p2, 300, PostgresqlPotentialPropertiesTest::direct, "CONFIRMED", "set-role",
                "admin-self-grant", "DENIED"),
        P3("true in every possible cluster", PostgresqlPotentialPropertiesTest::p3, 300, CLOSED_WORLD, "CONFIRMED", "POTENTIAL", "DENIED", "UNKNOWN",
                "step-not-decided", "incomplete-entry"),
        P4("no false answer against the hidden truth", PostgresqlPotentialPropertiesTest::p4, 200, CLOSED_WORLD, "CONFIRMED", "POTENTIAL", "DENIED", "UNKNOWN",
                "step-not-decided", "incomplete-entry"),
        P5("an added membership never lowers an outcome", PostgresqlPotentialPropertiesTest::p5, 200, ONE_MEMBERSHIP, "CONFIRMED", "POTENTIAL", "DENIED", "UNKNOWN"),
        P6("more knowledge never reverses a decision", PostgresqlPotentialPropertiesTest::p6, 200, OPTIMISTIC, "CONFIRMED", "POTENTIAL", "DENIED", "UNKNOWN",
                "step-not-decided"),
        P7("a chain of switches made direct changes nothing", PostgresqlPotentialPropertiesTest::p7, 150, ONE_MEMBERSHIP, "CONFIRMED", "POTENTIAL", "DENIED"),
        P8("ends within the number of roles, also on a circle", PostgresqlPotentialPropertiesTest::p8, 2, (o, q) -> {
            throw new EvaluationRefusedException("always");
        }, "large"),
        P9("independent of the order of arrival", PostgresqlPotentialPropertiesTest::p9, 60, (o, q) -> {
            PgWorld w = o.world().copy();
            List<String> all = List.copyOf(w.objects.keySet());
            all.subList(all.size() / 2, all.size()).forEach(w.objects::remove);
            return real(new Observed(o.truth(), o.seen(), w, o.incomplete()), q);
        }, "CONFIRMED", "POTENTIAL", "DENIED", "UNKNOWN"),
        DIRECT("the direct answer changes only to POTENTIAL", PostgresqlPotentialPropertiesTest::unchanged, 150, CLOSED_WORLD, "CONFIRMED", "POTENTIAL", "DENIED",
                "UNKNOWN", "step-not-decided");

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
        int violations = p.check.violations(this, PostgresqlPotentialPropertiesTest::real, new Random(seed), p.cases);
        Map<String, Integer> counted = new TreeMap<>(seen);
        int control = p.check.violations(this, p.control, new Random(seed), p.cases);
        REPORT.put(p, "| %s | %s | %d | %d | %d | %s |%n".formatted(p, p.title, p.cases, violations, control, counted));
        assertThat(violations).as("%s: %s, seed %s", p, p.title, SEED).isZero();
        assertThat(counted.keySet()).as("%s: classes of cases that must occur", p).containsAll(p.required);
        assertThat(control).as("%s accepts its negative control: it checks nothing", p).isPositive();
    }

    @AfterAll
    static void report() throws IOException {
        Files.writeString(Path.of("target", "postgresql-potential-properties.md"), "# Properties of the potential access of PostgreSQL (M2-10)\n\nSeed: " + SEED
                + "\n\n| Property | What it says | Generated clusters | Violations | Violations of the negative control | Questions |\n"
                + "| --- | --- | --- | --- | --- | --- |\n" + String.join("", REPORT.values()));
    }

    // --- Oracle ------------------------------------------------------------------------------------------------------------

    private static List<Question> questions() {
        List<Question> out = new ArrayList<>(PostgresqlPropertiesTest.questions());
        PostgresqlPropertiesTest.ROLES.forEach(r -> List.of("USAGE", "SET").forEach(p -> out.add(new Question(r, PgWorld.toRole("20002", p)))));
        return out;
    }

    /** Whether the closure over the memberships with SET leads to a role that has the privilege. */
    private static boolean switches(Cluster c, Question q) {
        return !(q.request().target() == Target.ROLE && q.request().privilege().equals("SET"))
                && others(q).anyMatch(r -> c.closure("s")[node(q.role())][node(r)] && c.holds(r, q.request()));
    }

    /** Whether the role, or one it inherits, may grant a role that has the privilege. */
    private static boolean grantsItself(Cluster c, Question q) {
        return others(q).filter(r -> !r.equals(c.superuser()) && c.holds(r, q.request())).anyMatch(r -> c.members().stream()
                .anyMatch(m -> m.role().equals(r) && m.options().contains("a") && c.closure("i")[node(q.role())][node(m.member())]));
    }

    private static java.util.stream.Stream<String> others(Question q) {
        return Cluster.NODES.stream().filter(r -> !r.equals(q.role()) && !r.equals("6171"));
    }

    private static int node(String role) {
        return Cluster.NODES.indexOf(role);
    }

    private static boolean step(Cluster c, Question q) {
        return switches(c, q) || grantsItself(c, q);
    }

    /** Whether an answer is false of a cluster. A DENIED is about the direct access, and about the steps unless one is named as open. */
    private static boolean wrong(AccessResult a, Cluster c, Question q) {
        boolean direct = c.holds(q.role(), q.request());
        return switch (a.outcome()) {
            case CONFIRMED -> !direct;
            case POTENTIAL -> !direct && !(name(a).equals("set-role") ? switches(c, q) : grantsItself(c, q));
            case DENIED -> direct || !undecided(a) && step(c, q);
            case UNKNOWN -> false;
        };
    }

    private static String name(AccessResult a) {
        return ((Potential) a).enabling().steps().stream().filter(s -> s.kind() == StepKind.IDENTITY_SWITCH).findFirst().orElseThrow().name();
    }

    private static boolean undecided(AccessResult a) {
        return a.reasons().stream().anyMatch(r -> r.code().equals("step-not-decided"));
    }

    private AccessResult ask(Evaluator e, Observed o, Question q) {
        AccessResult a = e.ask(o, q);
        seen.merge("questions", 1, Integer::sum);
        seen.merge(a.outcome().name(), 1, Integer::sum);
        count(a.outcome() == Outcome.POTENTIAL, a.outcome() == Outcome.POTENTIAL ? name(a) : "");
        count(undecided(a), "step-not-decided");
        count(!o.incomplete().isEmpty(), "incomplete-entry");
        count(o.world().objects.values().stream().anyMatch(x -> x.applicability() == Applicability.UNCERTAIN), "uncertain-fact");
        return a;
    }

    private void count(boolean when, String what) {
        if (when) {
            seen.merge(what, 1, Integer::sum);
        }
    }

    // --- Properties ----------------------------------------------------------------------------------------------------------

    private int p1(Evaluator e, Random r, int n) {
        int v = 0;
        for (int i = 0; i < n; i++) {
            Observed o = observe(r, cluster(r, 6, 5), USUAL);
            for (Question q : questions()) {
                v += !(ask(e, o, q) instanceof Potential p) || holds(o, q, p) ? 0 : 1;
            }
        }
        return v;
    }

    /** The memberships named before the switch alone allow the statement, and what is named after it alone gives the other role the privilege. */
    private static boolean holds(Observed o, Question q, Potential p) {
        List<Step> steps = p.enabling().steps();
        List<Step> switches = steps.stream().filter(s -> s.kind() == StepKind.IDENTITY_SWITCH).toList();
        if (switches.size() != 1 || p.openPreconditions().isEmpty()) {
            return false;
        }
        int at = steps.indexOf(switches.getFirst());
        String role = steps.get(at).to().nativeId();
        Question other = new Question(role, q.request());
        Set<String> named = new TreeSet<>(steps.subList(0, at).stream().map(s -> s.to().type() + " " + s.to().nativeId()).toList());
        List<Member> all = o.seen().members();
        List<Member> used = IntStream.range(0, all.size()).filter(i -> named.contains("pg.membership " + (901 + i))).mapToObj(all::get).toList();
        boolean usable = steps.subList(0, at).stream().filter(s -> s.kind() == StepKind.MEMBERSHIP).allMatch(s -> usable(o, s));
        // The privilege is asked of the whole cluster here, and of the named facts below.
        Cluster only = new Cluster(used, "20000".equals(role) ? "20001" : "20000", o.seen().superuser(), o.seen().relations(), o.seen().grants());
        boolean allowed = steps.get(at).name().equals("set-role") ? only.closure("s")[node(q.role())][node(role)]
                : used.stream().anyMatch(m -> m.role().equals(role) && m.options().contains("a") && only.closure("i")[node(q.role())][node(m.member())]);
        return usable && allowed && PostgresqlPropertiesTest.witnessHolds(o, other, new Confirmed(other.request().askedFor(PgWorld.SOURCE, role), p.layer(),
                new Witness(other.request().askedFor(PgWorld.SOURCE, role), steps.subList(at + 1, steps.size())), p.provenance()));
    }

    private static boolean usable(Observed o, Step s) {
        String link = s.name() + " " + s.from().nativeId() + ">" + s.to().nativeId();
        String back = s.name() + " " + s.to().nativeId() + ">" + s.from().nativeId();
        return !o.unknown(o.world().relationships.containsKey(link) ? link : o.world().relationships.containsKey(back) ? back : s.to().type() + " " + s.to().nativeId());
    }

    private int p2(Evaluator e, Random r, int n) {
        int v = 0;
        for (int i = 0; i < n; i++) {
            Observed o = observe(r, cluster(r, 2 + r.nextInt(7), r.nextInt(8)), new Loss(0, 0, .3, 0));
            for (Question q : questions()) {
                Outcome right = o.truth().holds(q.role(), q.request()) ? Outcome.CONFIRMED : step(o.truth(), q) ? Outcome.POTENTIAL : Outcome.DENIED;
                AccessResult a = ask(e, o, q);
                v += a.outcome() == right && !undecided(a) && !wrong(a, o.truth(), q) ? 0 : 1;
            }
        }
        return v;
    }

    private int p3(Evaluator e, Random r, int n) {
        int v = 0;
        for (int i = 0; i < n; i++) {
            Observed o = observe(r, cluster(r, 1 + r.nextInt(6), 1 + r.nextInt(5)), new Loss(.12, .5, .1, .06));
            List<Cluster> possible = new ArrayList<>(clusters(o, false));
            possible.addAll(clusters(o, true));
            for (Question q : questions()) {
                AccessResult a = ask(e, o, q);
                v += possible.stream().anyMatch(c -> wrong(a, c, q)) ? 1 : 0;
            }
        }
        return v;
    }

    private int p4(Evaluator e, Random r, int n) {
        int v = 0;
        for (int i = 0; i < n; i++) {
            Observed o = observe(r, cluster(r, 9, 8), new Loss(.2, .4, .1, .05));
            for (Question q : questions()) {
                v += wrong(ask(e, o, q), o.truth(), q) ? 1 : 0;
            }
        }
        return v;
    }

    private static int rank(AccessResult a) {
        return List.of(Outcome.DENIED, Outcome.UNKNOWN, Outcome.POTENTIAL, Outcome.CONFIRMED).indexOf(a.outcome());
    }

    private int p5(Evaluator e, Random r, int n) {
        int v = 0;
        for (int i = 0; i < n; i++) {
            Observed before = observe(r, cluster(r, 5, 5), USUAL);
            Member more = member(r);
            PgWorld w = before.world().copy();
            w.member(more.member(), more.role(), more.options());
            Observed after = new Observed(before.truth(), before.seen(), w, before.incomplete());
            for (Question q : questions()) {
                v += rank(ask(e, after, q)) < rank(ask(e, before, q)) ? 1 : 0;
            }
        }
        return v;
    }

    /** Every doubt is settled as it is in the cluster, and one membership that is not there goes away. */
    private int p6(Evaluator e, Random r, int n) {
        int v = 0;
        for (int i = 0; i < n; i++) {
            Observed before = observe(r, cluster(r, 6, 6), new Loss(.3, 0, .1, .1));
            Member ghost = member(r);
            String gone = "pg.membership " + before.world().member(ghost.member(), ghost.role(), ghost.options());
            before.world().state(gone, Applicability.UNKNOWN);
            PgWorld w = before.world().copy();
            open(w).stream().filter(before::unknown).forEach(k -> w.state(k, k.equals(gone) ? Applicability.NOT_OBSERVED_IN_COMPLETE_RUN : Applicability.CONTEMPORARY));
            List.copyOf(w.coverage.keySet()).forEach(k -> w.cover(k, EntryResult.COMPLETE_ELIGIBLE));
            Observed after = new Observed(before.truth(), before.seen(), w, Set.of());
            for (Question q : questions()) {
                AccessResult a = ask(e, before, q);
                Outcome then = ask(e, after, q).outcome();
                v += switch (a.outcome()) {
                    case CONFIRMED -> then == Outcome.CONFIRMED;
                    case POTENTIAL -> then == Outcome.POTENTIAL || then == Outcome.CONFIRMED;
                    case DENIED -> then == Outcome.DENIED || undecided(a) && then == Outcome.POTENTIAL;
                    case UNKNOWN -> true;
                } ? 0 : 1;
            }
        }
        return v;
    }

    private int p7(Evaluator e, Random r, int n) {
        int v = 0;
        for (int i = 0; i < n; i++) {
            Observed o = observe(r, cluster(r, 7, 5), new Loss(0, 0, 0, 0));
            PgWorld w = o.world().copy();
            boolean[][] set = o.truth().closure("s");
            for (String a : PostgresqlPropertiesTest.ROLES) {
                PostgresqlPropertiesTest.ROLES.stream().filter(b -> !a.equals(b) && set[node(a)][node(b)]).forEach(b -> w.member(a, b, "s"));
            }
            Observed closed = new Observed(o.truth(), o.seen(), w, Set.of());
            for (Question q : questions()) {
                v += ask(e, o, q).outcome() == (e == ONE_MEMBERSHIP ? real(closed, q) : ask(e, closed, q)).outcome() ? 0 : 1;
            }
        }
        return v;
    }

    /** As many roles as the bound allows are looked at; one more is refused. */
    private int p8(Evaluator e, Random r, int n) {
        int v = 0;
        for (int c = 0; c < n; c++) {
            PgWorld w = PgWorld.cluster();
            int roles = 500;
            IntStream.range(0, roles).forEach(i -> w.role("" + (20000 + i)));
            for (int i = 0; i < roles; i++) {
                if (c == 1 || i + 1 < roles) {
                    w.member("" + (20000 + i), "" + (20000 + (i + 1) % roles), "s");
                }
                w.member("" + (20000 + i), "" + (20000 + r.nextInt(roles)), "a");
            }
            w.role("90000").relation("30000", "table", "90000", "explicit").grant("30000", 0, "90000", "SELECT");
            count(true, "large");
            try {
                Observed o = new Observed(null, null, w, Set.of());
                Question q = new Question("20000", PgWorld.relation("30000", "SELECT"));
                v += e.ask(o, q).outcome() == Outcome.DENIED ? 0 : 1;
                ask(new PostgresqlPotentialEvaluator(new PostgresqlEvaluator(), roles - 1), w.facts(), q.role(), q.request());
                try {
                    ask(new PostgresqlPotentialEvaluator(new PostgresqlEvaluator(), roles - 2), w.facts(), q.role(), q.request());
                    v++;
                } catch (EvaluationRefusedException x) {
                    v += x.getMessage().contains("postgresql-max-roles") ? 0 : 1;
                }
            } catch (EvaluationRefusedException x) {
                v++;
            }
        }
        return v;
    }

    private int p9(Evaluator e, Random r, int n) {
        int v = 0;
        for (int i = 0; i < n; i++) {
            Observed o = observe(r, cluster(r, 7, 6), USUAL);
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

    /** Also: every limit and every reason of the direct answer is still there. */
    private int unchanged(Evaluator e, Random r, int n) {
        int v = 0;
        for (int i = 0; i < n; i++) {
            Observed o = observe(r, cluster(r, 6, 6), USUAL);
            for (Question q : questions()) {
                AccessResult now = direct(o, q);
                AccessResult a = ask(e, o, q);
                v += a.outcome() == now.outcome() && a.reasons().containsAll(now.reasons()) || a.outcome() == Outcome.POTENTIAL && now.outcome() != Outcome.CONFIRMED ? 0 : 1;
            }
        }
        return v;
    }
}
