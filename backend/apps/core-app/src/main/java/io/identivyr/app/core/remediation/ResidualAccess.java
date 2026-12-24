package io.identivyr.app.core.remediation;

import io.identivyr.access.AccessResult;
import io.identivyr.access.EntityRef;
import io.identivyr.access.kubernetes.KubernetesFacts;
import io.identivyr.access.kubernetes.KubernetesRbacEvaluator;
import io.identivyr.access.kubernetes.KubernetesRequest;
import io.identivyr.app.core.access.SourceLoader;
import io.identivyr.app.core.access.SourceLoader.Loaded;
import io.identivyr.app.core.access.SourceLoader.SourceFacts;
import io.identivyr.approval.RoleBindingDeletion;
import io.identivyr.observation.projection.Projection.ObjectState;
import io.identivyr.remediation.AccessQuestion;
import java.util.Collection;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.TreeSet;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * Where an access that the cluster still gives comes from, according to our own evaluation of the observed bindings
 * (M2-4). It helps whoever reads the outcome and decides nothing: the cluster's answer stands, also when no path is found.
 */
final class ResidualAccess {

    static final int MAX_BINDINGS = 10;
    private static final int MAX_NAME = 512;
    private static final Logger LOG = LoggerFactory.getLogger(ResidualAccess.class);
    private static final KubernetesRbacEvaluator EVALUATOR = new KubernetesRbacEvaluator();
    private static final Map<String, String> BINDINGS = Map.of("k8s.role-binding", "RoleBinding ", "k8s.cluster-role-binding", "ClusterRoleBinding ");

    private final SourceLoader loader;

    ResidualAccess(SourceLoader loader) {
        this.loader = loader;
    }

    /** The bindings that give any of these permissions, at most {@value #MAX_BINDINGS}, in order; empty if none is known. */
    List<String> bindings(RoleBindingDeletion document, Collection<AccessQuestion> allowed) {
        String source = document.source();
        try {
            if (!(loader.load(List.of(source)) instanceof Loaded loaded)) {
                return List.of();
            }
            SourceFacts all = loaded.sources().get(source);
            KubernetesFacts facts = new KubernetesFacts(all.state(), all.objects(), all.relationships(), all.coverage());
            TreeSet<String> found = new TreeSet<>();
            for (AccessQuestion q : allowed) {
                request(q, document.namespace()).map(r -> EVALUATOR.evaluate(r.askedFor(source, "system:serviceaccount:"
                                + document.serviceAccountNamespace() + ":" + document.serviceAccountName()), facts,
                        KubernetesRbacEvaluator.provenance(loaded.context(), source, Optional.empty())))
                        .filter(AccessResult.Confirmed.class::isInstance).map(AccessResult.Confirmed.class::cast)
                        .ifPresent(c -> c.witness().steps().stream().map(s -> s.to()).filter(to -> BINDINGS.containsKey(to.type()))
                                .forEach(to -> found.add(name(to, all.objects()))));
            }
            return found.stream().limit(MAX_BINDINGS).toList();
        } catch (RuntimeException e) {
            LOG.warn("Remediation {}: the residual path could not be evaluated ({})", document.operationId(), e.getClass().getSimpleName());
            return List.of();
        }
    }

    /** Empty if the evaluator does not answer such a request. */
    private static Optional<KubernetesRequest> request(AccessQuestion q, String namespace) {
        try {
            return Optional.of(KubernetesRequest.resource(q.verb(), q.apiGroup(), q.resource(), given(q.subresource()), namespace, given(q.name())));
        } catch (IllegalArgumentException e) {
            return Optional.empty();
        }
    }

    private static String given(String value) {
        return value.isEmpty() ? null : value;
    }

    private static String name(EntityRef binding, List<ObjectState> objects) {
        Map<String, String> facts = objects.stream().filter(o -> o.type().equals(binding.type()) && o.nativeId().equals(binding.nativeId()))
                .findFirst().map(o -> o.applicableVersion().facts()).orElse(Map.of());
        String namespace = facts.getOrDefault("namespace", "");
        String name = BINDINGS.get(binding.type()) + (namespace.isEmpty() ? "" : namespace + "/") + facts.getOrDefault("name", binding.nativeId());
        return name.length() > MAX_NAME ? name.substring(0, MAX_NAME) : name;
    }
}
