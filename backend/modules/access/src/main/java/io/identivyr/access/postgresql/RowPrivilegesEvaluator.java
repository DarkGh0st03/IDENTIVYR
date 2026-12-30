package io.identivyr.access.postgresql;

import io.identivyr.access.AccessQuery;
import io.identivyr.access.AccessResult;
import io.identivyr.access.AccessResult.Confirmed;
import io.identivyr.access.AccessResult.Denied;
import io.identivyr.access.AccessResult.Layer;
import io.identivyr.access.AccessResult.Unknown;
import io.identivyr.access.DependencyRequest;
import io.identivyr.access.EvaluationProvenance;
import io.identivyr.access.Reason;
import io.identivyr.access.Witness;
import io.identivyr.access.Witness.Step;
import io.identivyr.access.Work;
import io.identivyr.access.postgresql.PostgresqlFacts.Item;
import io.identivyr.observation.projection.ProjectionEvidence.EntryKey;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;

/**
 * L1 of a question about rows: CONNECT on the database, USAGE on the schema and the privilege on the relation, each answered
 * by the {@link PostgresqlEvaluator}. All three are needed, so one DENIED is enough and nothing but three CONFIRMED is.
 */
public final class RowPrivilegesEvaluator extends RowLayer {

    public static final String NAME = "postgresql-row-privileges";

    private final PostgresqlEvaluator privileges;

    public RowPrivilegesEvaluator() {
        this(PostgresqlEvaluator.DEFAULT_MAX_STEPS);
    }

    /** @param maxSteps for each of the three questions */
    public RowPrivilegesEvaluator(int maxSteps) {
        super(NAME, maxSteps);
        this.privileges = new PostgresqlEvaluator(maxSteps);
    }

    @Override
    public Layer layer() {
        return Layer.L1;
    }

    @Override
    public DependencyRequest dependencies(AccessQuery query) {
        RowRequest q = RowRequest.of(query);
        String source = query.resource().ref().source();
        String role = query.subject().ref().nativeId();
        Set<EntryKey> all = new TreeSet<>();
        // The entries do not depend on which schema it is.
        for (PostgresqlRequest part : List.of(q.connect(), q.usage(q.privilege().database() + ".1"), q.privilege())) {
            all.addAll(privileges.dependencies(part.askedFor(source, role)).entries().get(source));
        }
        return new DependencyRequest(Map.of(source, all));
    }

    @Override
    AccessResult answer(Question q) {
        return combined(q.query, parts(q.query, q.facts, q.provenance, q.work), q.provenance);
    }

    /** CONNECT, USAGE and the privilege, in the order in which the server asks for them. Each is an answer of its own. */
    List<AccessResult> parts(AccessQuery query, PostgresqlFacts facts, EvaluationProvenance p, Work work) {
        RowRequest q = RowRequest.of(query);
        String role = query.subject().ref().nativeId();
        EvaluationProvenance own = new EvaluationProvenance(p.evaluatedAt(), p.configurationDigest(), p.epochs(), PostgresqlEvaluator.NAME,
                PostgresqlEvaluator.VERSION, PostgresqlEvaluator.DOMAIN, Map.of());
        List<Item> schemas = facts.schemas(q.schemas(), q.schemaName());
        AccessResult usage = schemas.size() == 1
                ? privileges.evaluate(q.usage(schemas.getFirst().item().id()).askedFor(facts.source(), role), facts, own, work)
                : new Unknown(q.usageOfUnknownSchema(facts.source(), role), layer(), Set.of(new Reason(schemas.isEmpty() ? "object-not-observed" : "ambiguous-name",
                        PostgresqlFacts.SCHEMA + "/" + q.schemas() + "/" + q.schemaName())), Set.of(), own);
        return List.of(privileges.evaluate(q.connect().askedFor(facts.source(), role), facts, own, work), usage,
                privileges.evaluate(q.privilege().askedFor(facts.source(), role), facts, own, work));
    }

    /** Not held on the relation, but perhaps on every one of its columns. */
    static boolean perhapsByColumn(AccessResult privilege) {
        return privilege.reasons().stream().map(Reason::code).anyMatch(Set.of("granted-on-columns", "columns-not-observed")::contains);
    }

    AccessResult combined(AccessQuery query, List<AccessResult> parts, EvaluationProvenance provenance) {
        Set<Reason> open = new TreeSet<>();
        AccessResult denied = null;
        List<Step> steps = new ArrayList<>();
        for (AccessResult part : parts) {
            switch (part) {
                case Denied d when perhapsByColumn(d) ->
                    // Every column could have been granted by itself: then the statement works without the privilege on the relation.
                    open.add(new Reason("columns-not-observed", query.resource().ref().type() + "/" + query.resource().ref().nativeId()));
                case Denied d -> {
                    if (denied == null) {
                        // A session that was not admitted to the database cannot switch to a role that would be.
                        Set<Reason> limits = part == parts.getFirst() ? without(d.limits(), "identity-switch-available") : d.limits();
                        denied = AccessResult.noPath(query, layer(), d.coverage(), limits, provenance);
                    }
                }
                case Confirmed c -> {
                    if (!steps.isEmpty()) {
                        steps.add(Step.rule("also-needed", steps.getLast().to(), query.subject().ref()));
                    }
                    steps.addAll(c.witness().steps());
                }
                default -> open.addAll(part.reasons());
            }
        }
        if (denied != null) {
            return denied;
        }
        return open.isEmpty() ? new Confirmed(query, layer(), new Witness(query, steps), provenance)
                : new Unknown(query, layer(), open, Set.of(), provenance);
    }
}
