package io.identivyr.access.postgresql;

import io.identivyr.access.AccessQuery;
import io.identivyr.access.AccessResult;
import io.identivyr.access.AccessResult.Outcome;
import io.identivyr.access.CompositeResult;
import io.identivyr.access.Reason;
import io.identivyr.access.Work;
import io.identivyr.observation.projection.Projection.EvaluationContext;
import java.util.Collections;
import java.util.List;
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

    public RowAccess {
        privileges = List.copyOf(privileges);
        causes = Collections.unmodifiableSet(new TreeSet<>(causes));
    }

    /**
     * @param assumption what the question supposes about the login, or {@code null} for nothing: then the answer is never CONFIRMED
     */
    public static RowAccess evaluate(AccessQuery query, PostgresqlFacts facts, EvaluationContext context, LoginAssumption assumption) {
        return evaluate(query, facts, context, assumption, PostgresqlEvaluator.DEFAULT_MAX_STEPS);
    }

    static RowAccess evaluate(AccessQuery query, PostgresqlFacts facts, EvaluationContext context, LoginAssumption assumption, int maxSteps) {
        RowPrivilegesEvaluator l1 = new RowPrivilegesEvaluator(maxSteps);
        RowSecurityEvaluator l2 = new RowSecurityEvaluator(maxSteps);
        LoginEvaluator l3 = new LoginEvaluator();
        String source = facts.source();
        var p1 = l1.provenance(context, source, assumption);
        var p3 = l3.provenance(context, source, assumption);
        List<AccessResult> privileges = l1.parts(query, facts, p1, Work.unlimited());
        AccessResult rows = l2.evaluate(query, facts, l2.provenance(context, source, assumption));
        AccessResult login = l3.evaluate(query, facts, p3);
        Set<Reason> causes = new TreeSet<>();
        privileges.stream().filter(p -> p.outcome() == Outcome.DENIED).forEach(p -> causes.add(new Reason("privilege-not-held", p.query().action().name())));
        if (rows.outcome() == Outcome.DENIED) {
            causes.add(Reason.of("no-policy-lets-a-row-through"));
        }
        if (login.outcome() == Outcome.DENIED) {
            causes.addAll(l3.refusals(query, facts, p3));
        }
        return new RowAccess(privileges, new CompositeResult(l1.combined(query, privileges, p1), rows, login), causes);
    }

    public Outcome outcome() {
        return layers.outcome();
    }
}
