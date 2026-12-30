package io.identivyr.access.postgresql;

import io.identivyr.access.Condition;
import io.identivyr.access.DependencySet;
import io.identivyr.access.EntityRef;
import io.identivyr.access.EvaluationProvenance;
import io.identivyr.access.EvaluationRefusedException;
import io.identivyr.access.Reason;
import io.identivyr.access.Witness.Step;
import io.identivyr.access.Work;
import io.identivyr.access.postgresql.PostgresqlFacts.Item;
import io.identivyr.access.postgresql.PostgresqlRequest.Target;
import io.identivyr.access.postgresql.RoleStep.Kind;
import io.identivyr.observation.projection.Projection.EvaluationContext;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;

/**
 * Which other roles a role could become, by statements of its own one after the other (FR-048, ADR-056): {@code SET ROLE}, and the grant
 * to itself of a role that it administers. Every step is one of {@link RoleStep}, of the role that takes it. Nothing here is an access:
 * what each role has is asked of it apart.
 *
 * <p>{@code SET ROLE} is allowed to the role that opened the session, whoever it has become since. A chain holds all the same: each
 * step leaves a way with the option SET from that role to the one it leads to, the switch because it takes one, and the grant because it makes
 * one. What stays of the first role all along is in {@link #OF_THE_SESSION}.
 */
public final class PostgresqlStepChains {

    public static final String NAME = "postgresql-roles-steps";
    public static final String VERSION = "1";
    /** How many steps a chain has at most. What is reached with the last one is not examined, and the answer says so. */
    public static final int MAX_LENGTH = 6;
    /** How many lines and doubts an answer has at most; with one more it is refused, and never cut. */
    public static final int MAX_LINES = 1_000;
    public static final String SET_ROLE = "set-role";
    public static final String ADMIN_SELF_GRANT = "admin-self-grant";
    /** Ways to another role that are not looked for, whatever {@link Answer#complete} says. */
    public static final List<String> NOT_SOUGHT = List.of("createrole", "security-definer-function", "view-of-another-role", "program-or-file-on-the-server",
            "login-as-another-role", "setting-of-a-role-or-database");
    /** What nobody has by becoming a role, although the role has it: the server asks it of the role that opened the session. */
    public static final List<String> OF_THE_SESSION = List.of("connect-to-a-database", "set-role-of-the-other-role-alone");
    private static final int MAX_NAMED = PostgresqlEvaluator.MAX_NAMED;

    /**
     * What one more step leads to.
     *
     * @param before the line the step starts from, by its place in the list, or {@code -1}: the subject itself
     * @param by the role that makes the statement
     * @param length how many steps the chain has, this one included; there is no shorter one
     * @param superuser whether the role is a superuser: no chain goes on from it, because it already is whoever it wants. {@code null}
     *         if it is not known
     * @param enabling from {@code by} to {@code role}
     * @param open what else the step needs, and nobody observed
     */
    public record Line(int before, String by, String step, int length, String role, Boolean superuser, List<Step> enabling, Set<Condition> open) {
    }

    /**
     * A step that nobody knows whether it can be taken. No chain goes on from it.
     *
     * @param role {@code null} if it could be any
     * @param by how many of the roles that are reached would take it
     */
    public record Doubt(String step, String role, int by, Set<Reason> reasons) {
    }

    /**
     * @param observed whether the subject is known to exist
     * @param superuser whether the subject itself is one, and then nothing is listed; {@code null} if it is not known
     * @param canLogin whether the subject can open a session; if not, only somebody who already is that role can take these steps
     * @param reachesSuperuser whether a line leads to a superuser, and from there to every role
     * @param complete whether, on the current evidence, there is no other role that these steps lead to; never if a superuser is reached
     * @param why it is not complete; empty if it is
     */
    public record Answer(EntityRef subject, boolean observed, Boolean superuser, Boolean canLogin, boolean reachesSuperuser, boolean complete, Set<Reason> why,
            List<Line> lines, List<Doubt> undecided) {
    }

    /** The role that every cluster is made with. */
    private static final String ANY_ROLE = "10";

    private final int maxLength;
    private final int maxLines;

    public PostgresqlStepChains() {
        this(MAX_LENGTH, MAX_LINES);
    }

    PostgresqlStepChains(int maxLength, int maxLines) {
        this.maxLength = maxLength;
        this.maxLines = maxLines;
    }

    public static EvaluationProvenance provenance(EvaluationContext context, String source) {
        return EvaluationProvenance.of(context, List.of(source), NAME, VERSION, PostgresqlEvaluator.DOMAIN, Map.of());
    }

    /** @throws EvaluationRefusedException if the list is longer than one answer may be */
    public Answer of(EntityRef role, PostgresqlFacts facts, Work work) {
        if (!PostgresqlReach.supports(role) || !role.source().equals(facts.source())) {
            throw new IllegalArgumentException("only a role of this source can be asked about, by its OID");
        }
        return new Search(role, facts, work).run();
    }

    /** A step from a line, before it is known to be the best one to its role. */
    private record Found(int from, String by, RoleStep step) {

        private long uncertain() {
            return step.steps().stream().filter(PostgresqlEvaluator::uncertain).count();
        }
    }

    private record Open(Set<String> by, Set<Reason> reasons) {
    }

    /** As the evaluator of one step chooses: what changes nothing first, then what is certain, then the shortest; the order of the lines decides the rest. */
    private static final Comparator<Found> PREFERENCE = Comparator.<Found, Kind>comparing(f -> f.step().kind()).thenComparingLong(Found::uncertain)
            .thenComparingInt(f -> f.step().steps().size()).thenComparingInt(Found::from)
            .thenComparing(f -> String.join(" ", f.step().steps().stream().map(s -> s.to().nativeId()).toList()));

    private final class Search {

        private final EntityRef who;
        private final PostgresqlFacts facts;
        private final Work work;
        private final List<Line> lines = new ArrayList<>();
        private final Set<String> reached = new HashSet<>();
        private final Map<String, Open> open = new TreeMap<>();
        private final Set<Reason> why = new TreeSet<>();
        private boolean reachesSuperuser;

        Search(EntityRef who, PostgresqlFacts facts, Work work) {
            this.who = who;
            this.facts = facts;
            this.work = work;
        }

        Answer run() {
            Item role = facts.item(PostgresqlFacts.ROLE, who.nativeId());
            boolean usable = role != null && role.item().usable();
            Boolean superuser = usable ? PostgresqlFacts.bool(role.facts().get("superuser")) : null;
            if (!ServerVersion.supports(facts.predefined())) {
                why.add(new Reason("out-of-domain", "server-version"));
            } else if (role == null) {
                why.add(new Reason("subject-not-observed", PostgresqlFacts.ROLE + "/" + who.nativeId()));
            } else if (!usable) {
                why.add(new Reason("premise-unknown", role.item().name()));
            } else if (Boolean.TRUE.equals(superuser)) {
                why.add(Reason.of("subject-is-a-superuser"));
            } else {
                if (superuser == null) {
                    why.add(new Reason("facts-not-readable", role.item().name()));
                }
                if (ServerVersion.of(facts.predefined()).isEmpty()) {
                    why.add(Reason.of("server-version-not-determined"));
                }
                search();
            }
            List<Doubt> undecided = undecided();
            bound(lines.size() + undecided.size());
            return new Answer(who, role != null, superuser, usable ? PostgresqlFacts.bool(role.facts().get("can_login")) : null, reachesSuperuser, why.isEmpty(),
                    Collections.unmodifiableSet(why), List.copyOf(lines), undecided);
        }

        private void search() {
            // Every role and every membership is asked for, whatever the request. It is not about the subject, because of pg_database_owner nobody can ask it.
            PostgresqlRequest any = new PostgresqlRequest(Target.ROLE, PostgresqlFacts.CLUSTER, null, ANY_ROLE, 0, "USAGE");
            why.addAll(DependencySet.resolve(new PostgresqlEvaluator().dependencies(any.askedFor(who.source(), who.nativeId())), facts.entries()).blocking());
            reached.add(who.nativeId());
            try {
                work.steps(facts.entries().size() + 1);
                int next = 0;
                Map<String, Found> found = examine(-1, who.nativeId());
                for (int length = 1; !found.isEmpty(); length++) {
                    if (length > maxLength) {
                        break;
                    }
                    for (Map.Entry<String, Found> f : found.entrySet()) {
                        line(f.getKey(), f.getValue(), length);
                    }
                    found = new TreeMap<>();
                    for (int last = lines.size(); next < last; next++) {
                        Line l = lines.get(next);
                        if (Boolean.TRUE.equals(l.superuser())) {
                            continue;
                        }
                        if (length == maxLength) {
                            why.add(new Reason("chain-max-length", String.valueOf(maxLength)));
                        } else {
                            examine(next, l.role()).forEach(merge(found));
                        }
                    }
                }
            } catch (Work.ExhaustedException e) {
                why.add(Reason.of("work-limit-reached"));
            }
        }

        private static java.util.function.BiConsumer<String, Found> merge(Map<String, Found> into) {
            return (role, f) -> into.merge(role, f, (a, b) -> PREFERENCE.compare(a, b) <= 0 ? a : b);
        }

        /** The steps of one role to those that are not reached yet. */
        private Map<String, Found> examine(int from, String by) {
            Map<String, Found> out = new TreeMap<>();
            for (RoleStep s : facts.roleSteps(by, work)) {
                work.step();
                if (s.doubt() != null) {
                    doubt(s, by);
                } else if (!reached.contains(s.role())) {
                    merge(out).accept(s.role(), new Found(from, by, s));
                }
            }
            return out;
        }

        private void line(String role, Found f, int length) {
            Item item = facts.item(PostgresqlFacts.ROLE, role);
            Boolean superuser = PostgresqlFacts.bool(item.facts().get("superuser"));
            lines.add(new Line(f.from(), f.by(), name(f.step()), length, role, superuser, f.step().steps(), conditions(f)));
            bound(lines.size());
            reached.add(role);
            if (Boolean.TRUE.equals(superuser)) {
                reachesSuperuser = true;
                why.add(Reason.of("superuser-reached"));
            } else if (superuser == null) {
                why.add(new Reason("facts-not-readable", item.item().name()));
            }
        }

        private static String name(RoleStep s) {
            return s.kind() == Kind.SET_ROLE ? SET_ROLE : ADMIN_SELF_GRANT;
        }

        private static Set<Condition> conditions(Found f) {
            Set<Condition> out = new TreeSet<>();
            out.add(new Condition(Reason.of(f.step().kind() == Kind.SET_ROLE ? "session-runs-set-role" : "role-changes-its-memberships")));
            if (f.from() < 0) {
                out.add(new Condition(Reason.of("subject-opens-a-session")));
            }
            return Collections.unmodifiableSet(out);
        }

        private void doubt(RoleStep s, String by) {
            Open o = open.computeIfAbsent(name(s) + " " + (s.role() == null ? "" : s.role()), k -> new Open(new HashSet<>(), new TreeSet<>()));
            o.by().add(by);
            if (!o.reasons().contains(s.doubt())) {
                o.reasons().add(o.reasons().size() < MAX_NAMED ? s.doubt() : Reason.of("more-reasons"));
            }
        }

        private List<Doubt> undecided() {
            List<Doubt> out = new ArrayList<>();
            open.forEach((key, o) -> {
                String step = key.substring(0, key.indexOf(' '));
                String role = key.substring(key.indexOf(' ') + 1);
                if (!reached.contains(role)) {
                    out.add(new Doubt(step, role.isEmpty() ? null : role, o.by().size(), Collections.unmodifiableSet(o.reasons())));
                }
            });
            if (!out.isEmpty()) {
                why.add(Reason.of("step-not-decided"));
            }
            return List.copyOf(out);
        }

        private void bound(int size) {
            if (size > maxLines) {
                throw new EvaluationRefusedException("steps-max-lines");
            }
        }
    }
}
