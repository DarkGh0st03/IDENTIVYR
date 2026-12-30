package io.identivyr.app.core.access;

import io.identivyr.access.AccessResult.Layer;
import io.identivyr.access.Condition;
import io.identivyr.access.EntityRef;
import io.identivyr.access.EvaluationProvenance;
import io.identivyr.access.Reason;
import io.identivyr.access.Witness;
import io.identivyr.access.kubernetes.KubernetesStepChains;
import io.identivyr.access.postgresql.PostgresqlStepChains;
import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Whom an identity could become, as {@code schemas/access-steps-evaluation-1.schema.json} describes it. Every line is POTENTIAL: there is
 * no other outcome in the format. A line names the one it starts from, so that a chain is written once however many go on from it.
 */
sealed interface StepChainsAnswer extends ListAnswer {

    String FORMAT = "access-steps-evaluation/1";

    record Kubernetes(KubernetesStepChains.Answer chains, EvaluationProvenance provenance) implements StepChainsAnswer {

        @Override
        public boolean complete() {
            return chains.complete();
        }

        @Override
        public boolean workLimit() {
            return AccessDocuments.workLimit(chains.why());
        }

        @Override
        public Map<String, Object> document(AskedQuestion question) {
            Map<String, Object> out = head(question, chains.observed());
            coverage(out, chains.complete(), chains.why(), KubernetesStepChains.MAX_LENGTH, KubernetesStepChains.NOT_SOUGHT);
            out.put("lines", chains.lines().stream().map(l -> {
                Map<String, Object> line = step(l.before(), l.step(), l.length());
                line.put("by", l.by());
                line.put("as", l.as().name());
                line.put("namespace", l.namespace());
                line.put("account", l.account());
                line.put("observed", l.observed());
                line.put("onlyNamed", l.onlyNamed());
                line.put("gaps", AccessDocuments.reasons(l.gaps()));
                return basis(line, l.enabling(), l.open());
            }).toList());
            out.put("undecided", chains.undecided().stream().map(d -> {
                Map<String, Object> doubt = new LinkedHashMap<>();
                doubt.put("step", d.step());
                doubt.put("namespace", d.namespace());
                doubt.put("account", d.account());
                doubt.put("by", d.by());
                doubt.put("reasons", AccessDocuments.reasons(d.reasons()));
                return doubt;
            }).toList());
            return foot(out, question, provenance, KubernetesDomain.STEPS_LIMITS);
        }
    }

    record Postgresql(PostgresqlStepChains.Answer chains, EvaluationProvenance provenance) implements StepChainsAnswer {

        @Override
        public boolean complete() {
            return chains.complete();
        }

        @Override
        public boolean workLimit() {
            return AccessDocuments.workLimit(chains.why());
        }

        @Override
        public Map<String, Object> document(AskedQuestion question) {
            Map<String, Object> out = head(question, chains.observed());
            out.put("superuser", chains.superuser());
            out.put("canLogin", chains.canLogin());
            out.put("reachesSuperuser", chains.reachesSuperuser());
            coverage(out, chains.complete(), chains.why(), PostgresqlStepChains.MAX_LENGTH, PostgresqlStepChains.NOT_SOUGHT);
            out.put("ofTheSession", PostgresqlStepChains.OF_THE_SESSION);
            out.put("lines", chains.lines().stream().map(l -> {
                Map<String, Object> line = step(l.before(), l.step(), l.length());
                line.put("by", role(l.by()));
                line.put("role", role(l.role()));
                line.put("superuser", l.superuser());
                return basis(line, l.enabling(), l.open());
            }).toList());
            out.put("undecided", chains.undecided().stream().map(d -> {
                Map<String, Object> doubt = new LinkedHashMap<>();
                doubt.put("step", d.step());
                doubt.put("role", d.role() == null ? null : role(d.role()));
                doubt.put("by", d.by());
                doubt.put("reasons", AccessDocuments.reasons(d.reasons()));
                return doubt;
            }).toList());
            return foot(out, question, provenance, PostgresqlDomain.STEPS_LIMITS);
        }

        private Map<String, Object> role(String oid) {
            return AccessDocuments.ref(new EntityRef(chains.subject().source(), chains.subject().type(), oid));
        }
    }

    private static Map<String, Object> head(AskedQuestion question, boolean observed) {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("format", FORMAT);
        out.put("question", question.normalised());
        out.put("layer", Layer.L1.name());
        out.put("subjectObserved", observed);
        return out;
    }

    /** What the lines can leave out comes before them. */
    private static void coverage(Map<String, Object> out, boolean complete, Set<Reason> why, int maxLength, List<String> notSought) {
        out.put("complete", complete);
        out.put("why", AccessDocuments.reasons(why));
        out.put("maxLength", maxLength);
        out.put("notSought", notSought);
    }

    /** @param before the place in the list of the line it starts from; negative for the subject itself */
    private static Map<String, Object> step(int before, String step, int length) {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("outcome", "POTENTIAL");
        out.put("before", before < 0 ? null : before);
        out.put("length", length);
        out.put("step", step);
        return out;
    }

    private static Map<String, Object> basis(Map<String, Object> line, List<Witness.Step> enabling, Collection<Condition> open) {
        line.put("path", enabling.stream().map(AccessDocuments::step).toList());
        line.put("residualConditions", AccessDocuments.conditions(open));
        return line;
    }

    private static Map<String, Object> foot(Map<String, Object> out, AskedQuestion question, EvaluationProvenance provenance, List<String> limits) {
        out.put("provenance", AccessDocuments.provenance(provenance));
        out.put("digests", Map.of("question", question.digest()));
        out.put("limits", limits);
        return out;
    }
}
