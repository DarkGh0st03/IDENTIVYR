package io.identivyr.access.postgresql;

import io.identivyr.access.EvaluationRefusedException;
import io.identivyr.access.Reason;
import io.identivyr.access.Witness.Step;
import io.identivyr.access.Work;
import io.identivyr.access.postgresql.PostgresqlFacts.Item;
import io.identivyr.access.postgresql.PostgresqlFacts.Link;
import io.identivyr.access.postgresql.PostgresqlFacts.Membership;
import io.identivyr.access.postgresql.Reach.Through;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;

/**
 * What a role may do, by one statement of its own, to have what another role has (M2-10, ADR-055 part B).
 *
 * @param role the other role, by OID; {@code null} if it could be any
 * @param steps the derivation from the one to the other; empty if {@code doubt} is given
 * @param doubt why it is not certain that the statement is allowed, or {@code null} if it is
 */
public record RoleStep(Kind kind, String role, List<Step> steps, Reason doubt) {

    public enum Kind {
        /** {@code SET ROLE}: a chain of memberships that all have the option SET. */
        SET_ROLE,
        /**
         * {@code GRANT role TO itself WITH INHERIT TRUE, SET TRUE}: ADMIN OPTION on the role, of the role itself or of one whose
         * privileges it inherits. That of a role it could only switch to does not count: the switch would be a step of its own.
         */
        ADMIN_SELF_GRANT
    }

    static List<RoleStep> of(PostgresqlFacts facts, String role, Work work) {
        Item self = facts.item(PostgresqlFacts.ROLE, role);
        if (self == null || !self.item().usable()) {
            return List.of();
        }
        int[] steps = {0};
        Runnable step = () -> {
            work.step();
            if (++steps[0] > PostgresqlEvaluator.DEFAULT_MAX_STEPS) {
                throw new EvaluationRefusedException("postgresql-max-steps");
            }
        };
        List<RoleStep> out = new ArrayList<>();
        // Without a database: who is pg_database_owner in one inherits what that role has there, and nothing can be a member of it.
        Reach set = new Reach(facts, List.of(role), Through.SET, null, step, work);
        set.sure.forEach((r, path) -> {
            work.steps(path.length); // A derivation is as long as its path, and each is written out.
            out.add(new RoleStep(Kind.SET_ROLE, r, path.steps(), null));
        });
        set.possible.forEach((r, why) -> out.add(new RoleStep(Kind.SET_ROLE, r, List.of(), why)));
        if (set.anyRole != null) {
            out.add(new RoleStep(Kind.SET_ROLE, null, List.of(), set.anyRole));
        }
        administered(facts, new Reach(facts, List.of(role), Through.INHERIT, null, step, work), out, step, work);
        out.removeIf(s -> role.equals(s.role()));
        return List.copyOf(out);
    }

    private static void administered(PostgresqlFacts facts, Reach acts, List<RoleStep> out, Runnable step, Work work) {
        Map<String, RoleStep> sure = new TreeMap<>();
        Map<String, RoleStep> possible = new TreeMap<>();
        acts.sure.forEach((member, path) -> facts.memberships(member).forEach(m -> {
            step.run();
            RoleStep s = administered(facts, m, null);
            if (s != null && s.doubt() == null) {
                work.steps(Reach.DERIVATION + path.length);
                List<Step> all = new ArrayList<>(path.steps());
                all.addAll(acts.steps(member, m, facts.item(PostgresqlFacts.ROLE, s.role())));
                sure.merge(s.role(), new RoleStep(s.kind(), s.role(), List.copyOf(all), null), RoleStep::better);
            } else if (s != null) {
                possible.putIfAbsent(String.valueOf(s.role()), s);
            }
        }));
        acts.possible.forEach((member, why) -> facts.memberships(member).forEach(m -> {
            step.run();
            RoleStep s = administered(facts, m, why);
            if (s != null) {
                possible.putIfAbsent(String.valueOf(s.role()), s);
            }
        }));
        facts.anybodysMemberships().forEach(m -> {
            step.run();
            RoleStep s = administered(facts, m, null);
            if (s != null) {
                possible.putIfAbsent(String.valueOf(s.role()), s);
            }
        });
        // A membership in a role that cannot be told is itself a doubt about any role, so acts.anyRole adds nothing.
        possible.keySet().removeAll(sure.keySet());
        out.addAll(sure.values());
        out.addAll(possible.values());
    }

    /**
     * What this membership lets its member grant, without the derivation; {@code null} if nothing.
     *
     * @param from why its member is only possible, or {@code null}
     */
    private static RoleStep administered(PostgresqlFacts facts, Membership m, Reason from) {
        Boolean admin = m.option("admin_option");
        if (m.usable() && Boolean.FALSE.equals(admin)) {
            return null;
        }
        String role = Link.known(m.role()) ? Reach.id(m.role()) : null;
        Item item = role == null ? null : facts.item(PostgresqlFacts.ROLE, role);
        Boolean superuser = item == null ? null : PostgresqlFacts.bool(item.facts().get("superuser"));
        if (Boolean.TRUE.equals(superuser) && item.item().usable()) {
            return null; // Only a superuser may grant a superuser, whoever has the ADMIN OPTION.
        }
        Reason doubt = !m.usable() ? Reach.unusable(m) : admin == null ? new Reason("facts-not-readable", m.item().name()) : from != null ? from
                : item == null ? new Reason("unresolved-reference", PostgresqlFacts.ROLE + "/" + role)
                : !item.item().usable() ? new Reason("premise-unknown", item.item().name())
                : superuser == null ? new Reason("facts-not-readable", item.item().name()) : null;
        return new RoleStep(Kind.ADMIN_SELF_GRANT, role, List.of(), doubt);
    }

    /** The one with fewer uncertain premises, then the shorter; then ids, so that the order of the facts does not matter. */
    private static RoleStep better(RoleStep a, RoleStep b) {
        int order = Long.compare(uncertain(a), uncertain(b));
        order = order != 0 ? order : Integer.compare(a.steps().size(), b.steps().size());
        order = order != 0 ? order : ids(a).compareTo(ids(b));
        return order <= 0 ? a : b;
    }

    private static long uncertain(RoleStep s) {
        return s.steps().stream().filter(PostgresqlEvaluator::uncertain).count();
    }

    private static String ids(RoleStep s) {
        return String.join(" ", s.steps().stream().map(x -> x.to().nativeId()).toList());
    }
}
