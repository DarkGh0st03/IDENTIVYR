package io.identivyr.access.postgresql;

import io.identivyr.access.AccessQuery;
import io.identivyr.access.AccessResult;
import io.identivyr.access.AccessResult.Outcome;
import io.identivyr.access.AccessResult.Unknown;
import io.identivyr.access.CompositeResult;
import io.identivyr.access.Reason;
import io.identivyr.access.Work;
import io.identivyr.access.postgresql.PostgresqlFacts.Grant;
import io.identivyr.access.postgresql.PostgresqlFacts.Link;
import io.identivyr.access.postgresql.Reach.Through;
import io.identivyr.access.postgresql.RowLayer.Question;
import io.identivyr.observation.projection.Projection.EvaluationContext;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.TreeSet;

/**
 * The answer to "can this role, logged in as itself, do this to the rows of this relation?" (M2-7, ADR-049 §10): the three
 * layers with their composition, and the three privileges L1 is made of, each with its own derivation.
 *
 * @param privileges CONNECT on the database, USAGE on the schema and the privilege on the relation
 * @param layers     L1 these privileges, L2 row security, L3 the login. Never more than its weakest layer
 * @param causes     for a layer that is DENIED, the rule or attribute that denies. They explain and do not weaken
 */
public record RowAccess(List<AccessResult> privileges, CompositeResult layers, Set<Reason> causes) {

    /** The version of the three evaluators, and what each of them takes as given about the server. */
    public static final String VERSION = RowLayer.VERSION;
    public static final Map<String, String> DOMAIN = RowLayer.DOMAIN;

    public RowAccess {
        privileges = List.copyOf(privileges);
        causes = Collections.unmodifiableSet(new TreeSet<>(causes));
    }

    /**
     * @param assumption what the question supposes about the login, or {@code null} for nothing: then the answer is never CONFIRMED
     */
    public static RowAccess evaluate(AccessQuery query, PostgresqlFacts facts, EvaluationContext context, LoginAssumption assumption) {
        return evaluate(query, facts, context, assumption, Work.unlimited());
    }

    /**
     * The same answer, as long as the work is enough.
     *
     * @param work shared by the three privileges and the layers
     * @throws Work.ExhaustedException if it is spent before there is an answer
     */
    public static RowAccess evaluate(AccessQuery query, PostgresqlFacts facts, EvaluationContext context, LoginAssumption assumption, Work work) {
        return evaluate(query, facts, context, assumption, PostgresqlEvaluator.DEFAULT_MAX_STEPS, work);
    }

    static RowAccess evaluate(AccessQuery query, PostgresqlFacts facts, EvaluationContext context, LoginAssumption assumption, int maxSteps, Work work) {
        RowPrivilegesEvaluator l1 = new RowPrivilegesEvaluator(maxSteps);
        RowSecurityEvaluator l2 = new RowSecurityEvaluator(maxSteps);
        LoginEvaluator l3 = new LoginEvaluator();
        String source = facts.source();
        var p1 = l1.provenance(context, source, assumption);
        var p3 = l3.provenance(context, source, assumption);
        List<AccessResult> privileges = l1.parts(query, facts, p1, work);
        AccessResult rows = l2.evaluate(query, facts, l2.provenance(context, source, assumption), work);
        AccessResult login = l3.evaluate(query, facts, p3, work);
        CompositeResult layers = new CompositeResult(l1.combined(query, privileges, p1), rows, login);
        // The server asks for the login and for CONNECT before it reads any setting: what is refused there stays refused.
        if (layers.outcome() == Outcome.DENIED && login.outcome() != Outcome.DENIED && privileges.getFirst().outcome() != Outcome.DENIED) {
            Reason why = startsAs(l1.question(query, facts, p1, work), privileges, rows);
            if (why != null) {
                return new RowAccess(privileges, new CompositeResult(undecided(layers.l1(), why), undecided(layers.l2(), why), login), Set.of());
            }
        }
        Set<Reason> causes = new TreeSet<>();
        privileges.stream().filter(p -> p.outcome() == Outcome.DENIED).forEach(p -> causes.add(new Reason("privilege-not-held", p.query().action().name())));
        if (rows.outcome() == Outcome.DENIED) {
            causes.add(Reason.of("no-policy-lets-a-row-through"));
        }
        if (login.outcome() == Outcome.DENIED) {
            causes.addAll(l3.refusals(query, facts, p3));
        }
        return new RowAccess(privileges, layers, causes);
    }

    /**
     * Why it is not certain that the role is refused, or {@code null} if it is: a session of it could begin as a role that is not.
     * {@code ALTER ROLE ... SET role} is not observed, and takes effect for every role that the session may switch to.
     *
     * <p>Each part that denies has to be one that such a role could have. That it is the same role for all of them is not asked: it would take
     * an evaluation for each role, and there can be thousands.
     */
    private static Reason startsAs(Question q, List<AccessResult> privileges, AccessResult rows) {
        Reason other = null;
        for (AccessResult part : List.of(privileges.get(1), privileges.get(2), rows)) {
            if (part.outcome() != Outcome.DENIED || RowPrivilegesEvaluator.perhapsByColumn(part)) {
                continue;
            }
            Optional<String> role = part.reasons().stream().filter(r -> r.code().equals("identity-switch-available")).map(Reason::detail).findFirst();
            if (role.isEmpty() && part == privileges.get(2)) {
                role = byColumn(q);
            }
            if (role.isEmpty()) {
                return null;
            }
            other = other == null ? new Reason("role-settings-not-observed", role.get()) : other;
        }
        return other;
    }

    /**
     * The role to switch to that holds the privilege on single columns, which may be all of them. The evaluator of the privilege does not name it.
     * A grant to PUBLIC, or to somebody who is not known, is not looked for: it could be the subject's own, and {@code perhapsByColumn} has it already.
     */
    private static Optional<String> byColumn(Question q) {
        PostgresqlRequest asked = q.request.privilege();
        Reach as = new Reach(q.facts, List.of(q.who.nativeId()), Through.SET, asked.database(), q::step, q.work);
        Set<String> roles = new TreeSet<>(as.sure.keySet());
        roles.addAll(as.possible.keySet());
        roles.remove(q.who.nativeId());
        if (roles.isEmpty()) {
            return Optional.empty();
        }
        Reach reach = new Reach(q.facts, roles, Through.INHERIT, asked.database(), q::step, q.work);
        for (Grant g : q.facts.grants(q.facts.item(PostgresqlFacts.RELATION, asked.object()))) {
            q.step();
            if (g.column() != 0 && (g.privileges() == null || g.privileges().contains(asked.privilege())) && Link.known(g.grantee()) && reach.leadsTo(Reach.id(g.grantee()))) {
                String holder = Reach.id(g.grantee());
                return Optional.of(PostgresqlFacts.ROLE + "/" + (reach.sure.containsKey(holder) ? reach.sure.get(holder).origin : "any"));
            }
        }
        return Optional.empty();
    }

    private static AccessResult undecided(AccessResult layer, Reason why) {
        return layer.outcome() == Outcome.DENIED ? new Unknown(layer.query(), layer.layer(), Set.of(why), Set.of(), layer.provenance()) : layer;
    }

    public Outcome outcome() {
        return layers.outcome();
    }
}
