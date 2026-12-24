package io.identivyr.access.postgresql;

import io.identivyr.access.AccessEvaluator;
import io.identivyr.access.AccessQuery;
import io.identivyr.access.AccessResult;
import io.identivyr.access.AccessResult.Confirmed;
import io.identivyr.access.AccessResult.Unknown;
import io.identivyr.access.Condition;
import io.identivyr.access.DependencyRequest;
import io.identivyr.access.DependencySet;
import io.identivyr.access.EntityRef;
import io.identivyr.access.EvaluationProvenance;
import io.identivyr.access.EvaluationRefusedException;
import io.identivyr.access.Reason;
import io.identivyr.access.Witness;
import io.identivyr.access.Witness.Step;
import io.identivyr.access.Witness.StepKind;
import io.identivyr.access.Work;
import io.identivyr.access.postgresql.PostgresqlFacts.Evidence;
import io.identivyr.access.postgresql.PostgresqlFacts.Item;
import io.identivyr.observation.projection.Projection.EvaluationContext;
import io.identivyr.observation.projection.ProjectionEvidence.EntryKey;
import io.identivyr.observation.projection.ProjectionEvidence.Kind;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.stream.Stream;

/** What the three evaluators of a question about rows have in common (M2-7, ADR-049 §10). */
abstract sealed class RowLayer implements AccessEvaluator<PostgresqlFacts> permits RowPrivilegesEvaluator, RowSecurityEvaluator, LoginEvaluator {

    static final String VERSION = "1";
    /** What is taken as given about the server, besides what the evaluator of single privileges does. */
    static final Map<String, String> DOMAIN = domain();

    private final String name;
    final int maxSteps;

    RowLayer(String name, int maxSteps) {
        if (maxSteps < 1) {
            throw new IllegalArgumentException("the bound of an evaluation must be positive");
        }
        this.name = name;
        this.maxSteps = maxSteps;
    }

    private static Map<String, String> domain() {
        Map<String, String> all = new TreeMap<>(PostgresqlEvaluator.DOMAIN);
        all.put("row-security-setting", "on");
        all.put("constraints-triggers-and-rules", "not considered");
        all.put("login-event-triggers", "none");
        // ALTER ROLE or ALTER DATABASE ... SET role makes the session another role from its start (pg_db_role_setting is not observed).
        all.put("role-and-database-settings", "none that changes the role or makes transactions read-only");
        all.put("server-state", "accepts writes, not in recovery");
        return Map.copyOf(all);
    }

    /** @param assumption {@code null} for none */
    EvaluationProvenance provenance(EvaluationContext context, String source, LoginAssumption assumption) {
        return EvaluationProvenance.of(context, List.of(source), name, VERSION, DOMAIN, LoginAssumption.assumptions(assumption));
    }

    @Override
    public final AccessResult evaluate(AccessQuery query, PostgresqlFacts facts, EvaluationProvenance provenance, Work work) {
        if (!provenance.evaluator().equals(name) || !provenance.evaluatorVersion().equals(VERSION) || !provenance.domain().equals(DOMAIN)) {
            throw new IllegalArgumentException("the provenance is not that of this evaluator");
        }
        LoginAssumption.in(provenance.assumptions());
        if (!query.resource().ref().source().equals(facts.source())) {
            throw new IllegalArgumentException("the facts are those of another source");
        }
        return answer(question(query, facts, provenance, work));
    }

    abstract AccessResult answer(Question q);

    final Question question(AccessQuery query, PostgresqlFacts facts, EvaluationProvenance provenance, Work work) {
        return new Question(this, query, RowRequest.of(query), facts, provenance, work);
    }

    static DependencyRequest entries(AccessQuery query, String partition, List<String> objects, List<String> relationships, Set<EntryKey> more) {
        Set<EntryKey> keys = new TreeSet<>(more);
        objects.forEach(t -> keys.add(new EntryKey(partition, Kind.OBJECT, t)));
        relationships.forEach(t -> keys.add(new EntryKey(partition, Kind.RELATIONSHIP, t)));
        return new DependencyRequest(Map.of(query.resource().ref().source(), keys));
    }

    /** One question at one layer, and what keeps it from being decided. */
    static final class Question {

        final AccessQuery query;
        final RowRequest request;
        final PostgresqlFacts facts;
        final EvaluationProvenance provenance;
        final EntityRef who;
        final Set<Reason> open = new TreeSet<>();
        final Work work;
        private final RowLayer layer;
        private int steps;

        private Question(RowLayer layer, AccessQuery query, RowRequest request, PostgresqlFacts facts, EvaluationProvenance provenance,
                Work work) {
            this.layer = layer;
            this.query = query;
            this.request = request;
            this.facts = facts;
            this.provenance = provenance;
            this.work = work;
            this.who = query.subject().ref();
        }

        void step() {
            work.step();
            if (++steps > layer.maxSteps) {
                throw new EvaluationRefusedException("postgresql-max-steps");
            }
        }

        void open(String code, String detail) {
            open(new Reason(code, detail));
        }

        void open(Reason why) {
            if (!open.contains(why)) {
                open.add(open.size() < PostgresqlEvaluator.MAX_NAMED ? why : Reason.of("more-reasons"));
            }
        }

        /** An item without which nothing is decided; {@code null}, with the reason, if it cannot be used. */
        Item needed(String missing, String type, String id) {
            Item item = facts.item(type, id);
            if (item == null) {
                open(missing, type + "/" + id);
            } else if (!item.item().usable()) {
                open("premise-unknown", item.item().name());
                return null;
            }
            return item;
        }

        /** An attribute; {@code null}, with the reason, if it cannot be read. */
        Boolean read(Item item, String fact) {
            Boolean value = PostgresqlFacts.bool(item.facts().get(fact));
            if (value == null) {
                open("facts-not-readable", item.item().name());
            }
            return value;
        }

        EntityRef ref(Evidence e) {
            return new EntityRef(facts.source(), e.type(), e.id());
        }

        Step declared(Evidence e, EntityRef from, EntityRef to) {
            return PostgresqlEvaluator.step(StepKind.DECLARATION, e.type(), from, to, e);
        }

        AccessResult confirmed(List<Step> derivation) {
            return new Confirmed(query, layer.layer(), new Witness(query, derivation), provenance);
        }

        AccessResult noPath(Set<Reason> limits) {
            return AccessResult.noPath(query, layer.layer(), coverage(), limits, provenance);
        }

        AccessResult undecided(Condition... residual) {
            Set<Reason> reasons = new TreeSet<>(coverage().blocking());
            reasons.addAll(open);
            return new Unknown(query, layer.layer(), reasons, Set.of(residual), provenance);
        }

        AccessResult unknown(String code, String detail) {
            return new Unknown(query, layer.layer(), Set.of(new Reason(code, detail)), Set.of(), provenance);
        }

        private DependencySet coverage() {
            return DependencySet.resolve(layer.dependencies(query), facts.entries());
        }
    }

    static Set<Reason> without(Set<Reason> reasons, String... codes) {
        Set<Reason> out = new TreeSet<>(reasons);
        out.removeIf(r -> Stream.of(codes).anyMatch(r.code()::equals));
        return out;
    }
}
