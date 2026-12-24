package io.identivyr.access.postgresql;

import io.identivyr.access.AccessQuery;
import io.identivyr.access.AccessResult;
import io.identivyr.access.AccessResult.Layer;
import io.identivyr.access.DependencyRequest;
import io.identivyr.access.EntityRef;
import io.identivyr.access.Reason;
import io.identivyr.access.Witness.Step;
import io.identivyr.access.postgresql.PostgresqlFacts.Item;
import io.identivyr.access.postgresql.PostgresqlFacts.Link;
import io.identivyr.access.postgresql.PostgresqlFacts.Policy;
import io.identivyr.access.postgresql.Reach.Path;
import io.identivyr.access.postgresql.Reach.Through;
import io.identivyr.access.postgresql.RowRequest.Command;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.TreeSet;

/**
 * L2 of a question about rows: what row security leaves (ADR-049 §11). CONFIRMED if it is off or does not concern the role,
 * DENIED if no policy lets a row through, and UNKNOWN if one applies: its expression is neither observed nor evaluated.
 *
 * <p>A DENIED here is no refusal of the statement: reading, changing and deleting find no row and report no error; only an
 * INSERT fails.
 */
public final class RowSecurityEvaluator extends RowLayer {

    public static final String NAME = "postgresql-row-security";

    /** Naming why a policy does or might apply takes longer than looking at it. */
    private static final int REASON = 2;

    public RowSecurityEvaluator() {
        this(PostgresqlEvaluator.DEFAULT_MAX_STEPS);
    }

    /** @param maxSteps how many memberships and policies one evaluation may look at */
    public RowSecurityEvaluator(int maxSteps) {
        super(NAME, maxSteps);
    }

    @Override
    public Layer layer() {
        return Layer.L2;
    }

    @Override
    public DependencyRequest dependencies(AccessQuery query) {
        RowRequest q = RowRequest.of(query);
        String source = query.resource().ref().source();
        return entries(query, q.privilege().partition(), List.of(PostgresqlFacts.RELATION, PostgresqlFacts.POLICY),
                List.of(PostgresqlFacts.OWNED_BY, PostgresqlFacts.POLICY_ON, PostgresqlFacts.POLICY_ROLE),
                new TreeSet<>(new PostgresqlEvaluator().dependencies(q.connect().askedFor(source, query.subject().ref().nativeId())).entries().get(source)));
    }

    @Override
    AccessResult answer(Question q) {
        PostgresqlFacts facts = q.facts;
        PostgresqlRequest on = q.request.privilege();
        if (!ServerVersion.supports(facts.predefined())) {
            return q.unknown("out-of-domain", "server-version");
        }
        if (on.onSystemRelation()) {
            return q.unknown("out-of-domain", "system-relation");
        }
        Item role = q.needed("subject-not-observed", PostgresqlFacts.ROLE, q.who.nativeId());
        Item relation = q.needed("object-not-observed", PostgresqlFacts.RELATION, on.object());
        if (relation != null && !on.partition().equals(relation.partition())) {
            q.open("object-not-observed", relation.item().name());
        }
        if (!q.open.isEmpty()) {
            return q.undecided();
        }
        Optional<String> elsewhere = elsewhere(relation.facts().get("kind"));
        if (elsewhere.isPresent()) {
            return q.unknown(elsewhere.get(), relation.item().name());
        }
        Boolean enabled = q.read(relation, "row_security");
        if (Boolean.FALSE.equals(enabled)) {
            return confirmed(q, relation, List.of(q.declared(role.item(), q.who, q.who), Step.rule("row-security-is-off", q.who, q.ref(relation.item()))));
        }
        for (String attribute : List.of("superuser", "bypass_rls")) {
            if (Boolean.TRUE.equals(q.read(role, attribute))) {
                return confirmed(q, relation, List.of(q.declared(role.item(), q.who, q.who),
                        Step.rule(attribute.equals("superuser") ? "superuser-bypasses-row-security" : "role-bypasses-row-security", q.who, q.ref(relation.item()))));
            }
        }
        Reach reach = new Reach(facts, List.of(q.who.nativeId()), Through.INHERIT, on.database(), q::step, q.work);
        List<Link> owners = facts.owners(PostgresqlFacts.RELATION, on.object());
        Boolean forced = PostgresqlFacts.bool(relation.facts().get("force_row_security"));
        AccessResult owner = asOwner(q, role, relation, reach, owners, forced);
        if (owner != null) {
            return owner;
        }
        List<Policy> letting = new ArrayList<>();
        for (Policy p : facts.policies(relation)) {
            q.step();
            q.work.steps(REASON + p.roles().size());
            Optional<Reason> applies = applies(p, q.request.command(), reach);
            if (applies == null) {
                letting.add(p);
            } else {
                applies.ifPresent(q::open);
            }
        }
        return q.open.isEmpty() ? q.noPath(limits(q, letting, owners, forced)) : q.undecided();
    }

    /** Relations whose rows are, or may be, those of others: what lets them be read is not observed. */
    private static Optional<String> elsewhere(String kind) {
        return switch (String.valueOf(kind)) {
            case "table", "partitioned-table" -> Optional.empty();
            case "view" -> Optional.of("view-definition-not-observed");
            case "materialized-view" -> Optional.of("materialized-view-state-not-observed");
            case "foreign-table" -> Optional.of("foreign-data-not-observed");
            case "sequence" -> Optional.of("no-such-request");
            default -> Optional.of("facts-not-readable");
        };
    }

    private static AccessResult confirmed(Question q, Item relation, List<Step> steps) {
        List<Step> all = new ArrayList<>(steps);
        // OD-06, as for the privileges: the role and the relation are not known to be of one moment.
        all.add(PostgresqlEvaluator.qualified(q.declared(relation.item(), q.ref(relation.item()), q.query.resource().ref()), PostgresqlEvaluator.CROSS_SCOPE));
        return q.confirmed(all);
    }

    /** The owner, and whoever has its privileges, is not subject to the policies unless the relation forces them. */
    private static AccessResult asOwner(Question q, Item role, Item relation, Reach reach, List<Link> owners, Boolean forced) {
        if (Boolean.TRUE.equals(forced)) {
            return null;
        }
        Link sole = Reach.soleOwner(owners);
        Path path = sole == null ? null : reach.sure.get(Reach.id(sole));
        if (path != null && Boolean.FALSE.equals(forced)) {
            EntityRef owner = new EntityRef(q.facts.source(), PostgresqlFacts.ROLE, path.role);
            List<Step> steps = new ArrayList<>(List.of(q.declared(role.item(), q.who, q.who)));
            q.work.steps(path.length);
            steps.addAll(path.steps());
            steps.add(q.declared(sole.item(), owner, q.ref(relation.item())));
            steps.add(Step.rule("owner-bypasses-row-security", q.ref(relation.item()), q.ref(relation.item())));
            return confirmed(q, relation, steps);
        }
        Reason nobody = Reach.noSoleOwner(owners, relation.item().name());
        if (nobody != null) {
            q.open(nobody);
        }
        for (Link o : owners) {
            if (reach.leadsTo(Reach.id(o))) {
                q.open(path != null || forced == null ? new Reason("facts-not-readable", relation.item().name())
                        : Optional.ofNullable(reach.doubt(Reach.id(o))).orElse(new Reason("premise-unknown", o.item().name())));
            }
        }
        return null;
    }

    /**
     * Whether a policy could let a row through for the role: empty if it cannot, a reason if it does or might, and {@code null}
     * if it would for other roles only.
     */
    private static Optional<Reason> applies(Policy p, Command command, Reach reach) {
        if (!p.item().usable() || p.on() != null && !p.on().item().usable()) {
            return Optional.of(new Reason("premise-unknown", p.item().usable() ? p.on().item().name() : p.item().name()));
        }
        if (p.on() == null) {
            return Optional.of(new Reason("facts-incomplete", p.item().name()));
        }
        String of = p.facts().get("command");
        Boolean permissive = PostgresqlFacts.bool(p.facts().get("permissive"));
        Boolean expression = expression(p, command);
        if (Boolean.FALSE.equals(permissive) || Boolean.FALSE.equals(expression)
                || Set.of("select", "insert", "update", "delete").contains(String.valueOf(of)) && !command.policy.equals(of)) {
            return Optional.empty(); // A restrictive policy only takes rows away from what a permissive one gives.
        }
        Boolean everybody = PostgresqlFacts.bool(p.facts().get("applies_to_public"));
        boolean readable = permissive != null && expression != null && everybody != null && (command.policy.equals(of) || "all".equals(of));
        Reason applied = new Reason(readable ? "policy-not-evaluated" : "facts-not-readable", p.item().name());
        if (!Boolean.FALSE.equals(everybody)) {
            return Optional.of(applied);
        }
        for (Link r : p.roles()) {
            if (!r.item().usable()) {
                return Optional.of(new Reason("premise-unknown", r.item().name()));
            }
            if (reach.sure.containsKey(Reach.id(r))) {
                return Optional.of(applied);
            }
            if (reach.leadsTo(Reach.id(r))) {
                return Optional.of(reach.doubt(Reach.id(r)));
            }
        }
        return p.complete() ? null : Optional.of(new Reason("facts-incomplete", p.item().name()));
    }

    /**
     * Whether the policy has an expression that can let a row through. One without {@code USING} gives no row to read, change or
     * delete; for an INSERT, {@code USING} counts if there is no {@code WITH CHECK}.
     */
    private static Boolean expression(Policy p, Command command) {
        Boolean using = PostgresqlFacts.bool(p.facts().get("has_using"));
        if (command != Command.INSERT_ROWS || Boolean.TRUE.equals(using)) {
            return using;
        }
        Boolean check = PostgresqlFacts.bool(p.facts().get("has_with_check"));
        return Boolean.TRUE.equals(check) ? check : using == null ? null : check;
    }

    /**
     * What the role could do about it by a statement of its own. A switch does what inheritance does not: it takes on BYPASSRLS
     * and SUPERUSER, and the policies of a role whose privileges are not inherited.
     */
    private static Set<Reason> limits(Question q, List<Policy> forOthers, List<Link> owners, Boolean forced) {
        Set<Reason> out = new TreeSet<>(Set.of(Reason.of(PostgresqlEvaluator.CROSS_SCOPE), Reason.of(PostgresqlEvaluator.INDIRECT)));
        Set<String> seeing = new TreeSet<>();
        forOthers.forEach(p -> p.roles().forEach(r -> seeing.add(Reach.id(r))));
        if (!Boolean.TRUE.equals(forced)) {
            owners.forEach(o -> seeing.add(Reach.id(o)));
        }
        boolean named = false;
        for (Through way : List.of(Through.SET, Through.ANY_OPTION)) {
            Reach as = new Reach(q.facts, List.of(q.who.nativeId()), way, q.request.privilege().database(), q::step, q.work);
            Optional<String> role = seesRows(q, as, seeing);
            if (role.isPresent() && !named) {
                out.add(new Reason(way == Through.SET ? "identity-switch-available" : "role-change-available", PostgresqlFacts.ROLE + "/" + role.get()));
                named = true;
            }
            if (way == Through.ANY_OPTION) {
                owners.stream().map(Reach::id).filter(as::leadsTo).findFirst()
                        .ifPresent(o -> out.add(new Reason("owner-can-change-row-security", PostgresqlFacts.ROLE + "/" + o)));
            }
        }
        return out;
    }

    /** One of the reached roles, other than the subject, for which row security could leave a row. */
    private static Optional<String> seesRows(Question q, Reach as, Set<String> seeing) {
        Set<String> roles = new TreeSet<>(as.sure.keySet());
        roles.addAll(as.possible.keySet());
        roles.remove(q.who.nativeId());
        for (String r : roles) {
            Item item = q.facts.item(PostgresqlFacts.ROLE, r);
            if (item == null || !"false".equals(item.facts().get("superuser")) || !"false".equals(item.facts().get("bypass_rls"))) {
                return Optional.of(r);
            }
        }
        if (roles.isEmpty()) {
            return Optional.empty();
        }
        Reach reach = new Reach(q.facts, roles, Through.INHERIT, q.request.privilege().database(), q::step, q.work);
        return seeing.stream().filter(reach::leadsTo).findFirst()
                .map(h -> reach.sure.containsKey(h) ? reach.sure.get(h).origin : roles.size() == 1 ? roles.iterator().next() : "any");
    }
}
