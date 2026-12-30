package io.identivyr.access.postgresql;

import io.identivyr.access.EntityRef;
import io.identivyr.access.EvaluationRefusedException;
import io.identivyr.access.Reason;
import io.identivyr.access.Witness.Step;
import io.identivyr.access.Work;
import io.identivyr.access.postgresql.PostgresqlFacts.Item;
import io.identivyr.access.postgresql.Reach.Through;
import io.identivyr.observation.projection.Projection.Applicability;
import io.identivyr.observation.projection.Projection.LatestObservation;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.TreeMap;

/**
 * The privileged PostgreSQL roles of one cluster (FR-054), for the {@code privileged-report} command. It reads the same
 * facts the evaluators read and reuses {@link PostgresqlFacts#roleSteps} and {@link Reach}; it judges nothing new, so for
 * one role it says what {@link PostgresqlEvaluator} would. Add-only: nothing under this package changes.
 *
 * <p>Attributes do not inherit with membership, so being a role and reaching one are told apart (ADR-055 part B):
 * {@code pg-predefined} is a chain with {@code INHERIT} to a powerful predefined role, {@code pg-can-set-role} a chain
 * with {@code SET}, {@code pg-can-grant-itself} an {@code ADMIN OPTION} on the role itself. A superuser has only its own
 * line: it can become anyone. What a membership's state leaves in doubt is in {@link Report#missing}, not a line.
 */
public final class PostgresqlPrivileges {

    public static final String NAME = "postgresql-privileges";

    /** The predefined roles that give access to data or to the server's machine; the others are excluded in the limits. */
    public static final Set<String> POWERFUL_PREDEFINED = Set.of("pg_read_all_data", "pg_write_all_data", "pg_read_server_files",
            "pg_write_server_files", "pg_execute_server_program", "pg_maintain", "pg_create_subscription");

    /** A direct attribute of a role and the criterion its presence makes, in a fixed order so two reports are equal. */
    private static final List<Map.Entry<String, String>> ATTRIBUTES = List.of(Map.entry("bypass_rls", "pg-bypassrls"),
            Map.entry("create_role", "pg-createrole"), Map.entry("create_db", "pg-createdb"), Map.entry("replication", "pg-replication"));

    /** Whether a role one reaches is worth a line: it has power of its own, or an unread fact leaves that in doubt. */
    private enum Power { YES, NO, UNKNOWN }

    private static final int MAX_STEPS = PostgresqlEvaluator.DEFAULT_MAX_STEPS;

    /**
     * One privileged role.
     *
     * @param target the role reached, by OID, for a membership criterion; {@code null} for a direct attribute
     * @param targetName the reached role's name when it is known (a predefined role, or an observed name), else {@code null}
     * @param via the derivation of a membership criterion; empty for a direct attribute
     * @param certain whether every premise of the line was observed; otherwise the line stands on something uncertain
     */
    public record Row(String criterion, EntityRef subject, String subjectName, String target, String targetName, List<Step> via,
            boolean certain, Boolean canLogin, Applicability applicability, LatestObservation observation) {
    }

    /** A privilege that could be there but was not shown: it is not a line and does not vanish. */
    public record Missing(EntityRef subject, String criterion, Reason reason) {
    }

    public record Report(List<Row> rows, List<Missing> missing) {
    }

    public Report of(PostgresqlFacts facts, Work work) {
        List<Row> rows = new ArrayList<>();
        List<Missing> missing = new ArrayList<>();
        try {
            for (String oid : new java.util.TreeSet<>(facts.roles())) { // sorted, so two reports on the same data are equal
                if (ServerVersion.isPredefined(oid)) {
                    continue; // Predefined roles are not subjects of the list; the bootstrap superuser (OID 10) is.
                }
                Item role = facts.item(PostgresqlFacts.ROLE, oid);
                EntityRef subject = new EntityRef(facts.source(), PostgresqlFacts.ROLE, oid);
                if (role == null || !role.item().usable()) {
                    // Observed enough to be named by a membership, but its own state is not known: not "no privilege".
                    missing.add(new Missing(subject, "pg-role", Reason.of("role-state-not-known")));
                    continue;
                }
                new Role(facts, work, role, subject, rows, missing).run();
            }
        } catch (EvaluationRefusedException | Work.ExhaustedException e) {
            // The walk ran out of budget: a partial list would read as the whole truth, so the report is refused, not cut (C1/R9).
            rows.clear();
            missing.clear();
            missing.add(new Missing(new EntityRef(facts.source(), PostgresqlFacts.ROLE, "cluster"), "pg-refused",
                    Reason.of(e instanceof EvaluationRefusedException r ? r.bound() : "work-limit-reached")));
        }
        return new Report(List.copyOf(rows), List.copyOf(missing));
    }

    /** One candidate role: its own attributes, then what it reaches. */
    private final class Role {

        private final PostgresqlFacts facts;
        private final Work work;
        private final Item role;
        private final EntityRef subject;
        private final String name;
        private final Boolean canLogin;
        private final Applicability applicability;
        private final LatestObservation observation;
        private final List<Row> rows;
        private final List<Missing> missing;

        Role(PostgresqlFacts facts, Work work, Item role, EntityRef subject, List<Row> rows, List<Missing> missing) {
            this.facts = facts;
            this.work = work;
            this.role = role;
            this.subject = subject;
            this.name = role.facts().get("name");
            this.canLogin = PostgresqlFacts.bool(role.facts().get("can_login"));
            this.applicability = role.item().applicability();
            this.observation = role.item().observation();
            this.rows = rows;
            this.missing = missing;
        }

        /** Whether the role's own state is contemporary; a line that rests on stale evidence is not certain (F4). */
        private boolean current() {
            return applicability == Applicability.CONTEMPORARY;
        }

        void run() {
            Boolean superuser = PostgresqlFacts.bool(role.facts().get("superuser"));
            if (Boolean.TRUE.equals(superuser)) {
                add("pg-superuser", null, List.of(), current());
                return; // A superuser can become anyone; a line per role would say nothing.
            }
            if (role.facts().isEmpty()) {
                missing.add(new Missing(subject, "pg-attributes", Reason.of("role-attributes-not-observed")));
            } else {
                if (superuser == null) {
                    missing.add(new Missing(subject, "pg-superuser", Reason.of("attribute-not-observed")));
                }
                ATTRIBUTES.forEach(e -> attribute(e.getKey(), e.getValue()));
            }
            membership();
        }

        private void attribute(String fact, String criterion) {
            Boolean value = PostgresqlFacts.bool(role.facts().get(fact));
            if (Boolean.TRUE.equals(value)) {
                add(criterion, null, List.of(), current()); // the attribute is sure only if the role's state is contemporary
            } else if (value == null) {
                missing.add(new Missing(subject, criterion, Reason.of("attribute-not-observed")));
            }
        }

        /**
         * What the role reaches: a predefined role it inherits, and a powerful role it can switch to or grant itself. A budget
         * exhausted here is not swallowed into a per-role {@code missing}: it propagates, and {@link #of} refuses the whole
         * report (C1/R9), because a role silently left half-read would read as "no privilege".
         */
        private void membership() {
            int[] n = {0};
            Runnable step = () -> {
                work.step();
                if (++n[0] > MAX_STEPS) {
                    throw new EvaluationRefusedException("postgresql-max-steps");
                }
            };
            Reach inherit = new Reach(facts, List.of(oid()), Through.INHERIT, null, step, work);
            inherit.sure.forEach((reached, path) -> {
                if (isPowerfulPredefined(reached)) {
                    rows.add(new Row("pg-predefined", subject, name, reached, targetName(reached), path.steps(),
                            path.uncertain == 0 && current(), canLogin, applicability, observation));
                }
            });
            inherit.possible.forEach((reached, why) -> {
                if (isPowerfulPredefined(reached)) {
                    missing.add(new Missing(subject, "pg-predefined", why));
                }
            });
            if (inherit.anyRole != null) {
                missing.add(new Missing(subject, "pg-predefined", inherit.anyRole)); // could inherit a role that was not read
            }
            for (RoleStep s : facts.roleSteps(oid(), work)) {
                String criterion = s.kind() == RoleStep.Kind.SET_ROLE ? "pg-can-set-role" : "pg-can-grant-itself";
                if (s.role() == null) {
                    missing.add(new Missing(subject, criterion, s.doubt() == null ? Reason.of("any-role") : s.doubt()));
                } else if (s.doubt() != null) {
                    missing.add(new Missing(subject, criterion, s.doubt()));
                } else {
                    switch (power(s.role(), step)) {
                        case YES -> rows.add(new Row(criterion, subject, name, s.role(), targetName(s.role()), s.steps(),
                                current() && s.steps().stream().noneMatch(PostgresqlEvaluator::uncertain), canLogin, applicability, observation));
                        case UNKNOWN -> missing.add(new Missing(subject, criterion, new Reason("premise-unknown", s.role())));
                        case NO -> { } // reached, but not a privileged role: no line
                    }
                }
            }
        }

        private String oid() {
            return role.item().id();
        }

        private void add(String criterion, String target, List<Step> via, boolean certain) {
            rows.add(new Row(criterion, subject, name, target, targetName(target), via, certain, canLogin, applicability, observation));
        }

        /** The reached role's name when known: a powerful predefined role by its fixed name, else an observed {@code name} fact. */
        private String targetName(String oid) {
            if (oid == null) {
                return null;
            }
            String predefined = facts.predefined().get(oid);
            if (predefined != null) {
                return predefined;
            }
            Item item = facts.item(PostgresqlFacts.ROLE, oid);
            return item == null ? null : item.facts().get("name");
        }

        /**
         * Whether a role one can switch to or grant itself is worth a line: it has power of its own or inherits a powerful
         * predefined role ({@link Power#YES}), it plainly has none ({@link Power#NO}), or a fact that would decide was not
         * read ({@link Power#UNKNOWN}), in which case the reach is said in {@code missing} rather than dropped.
         */
        private Power power(String targetOid, Runnable step) {
            if (isPowerfulPredefined(targetOid)) {
                return Power.YES;
            }
            Item target = facts.item(PostgresqlFacts.ROLE, targetOid);
            if (target == null || !target.item().usable()) {
                return Power.UNKNOWN; // its state is not known: it could be a superuser
            }
            Map<String, String> f = target.facts();
            boolean unread = false;
            for (String a : List.of("superuser", "bypass_rls", "create_role", "create_db", "replication")) {
                Boolean v = PostgresqlFacts.bool(f.get(a));
                if (Boolean.TRUE.equals(v)) {
                    return Power.YES;
                }
                unread |= v == null;
            }
            Reach inherit = new Reach(facts, List.of(targetOid), Through.INHERIT, null, step, work);
            if (inherit.sure.keySet().stream().anyMatch(this::isPowerfulPredefined)) {
                return Power.YES;
            }
            if (inherit.anyRole != null || inherit.possible.keySet().stream().anyMatch(this::isPowerfulPredefined)) {
                return Power.UNKNOWN;
            }
            return unread ? Power.UNKNOWN : Power.NO;
        }

        private boolean isPowerfulPredefined(String targetOid) {
            String name = facts.predefined().get(targetOid);
            return name != null && POWERFUL_PREDEFINED.contains(name);
        }
    }
}
