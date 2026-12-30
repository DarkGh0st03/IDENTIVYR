package io.identivyr.access.kubernetes;

import java.util.Comparator;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.TreeSet;
import java.util.stream.Collectors;
import java.util.stream.Stream;

/**
 * Whether a resource of Kubernetes itself is namespaced. It is a fact about the API and not about a cluster: no version
 * changed it for a resource. The lists are the discovery documents of kube-apiserver 1.36.8 and 1.37.0 with
 * every API group and feature on, and the names that exist only for a check of the server ({@code users},
 * {@code groups}, {@code uids}, {@code userextras}, {@code signers}; constrained impersonation asks for users, groups,
 * nodes and ServiceAccounts of {@code authentication.k8s.io}). For any other resource, such as a custom one,
 * nothing observed says it.
 */
enum ResourceScope {
    NAMESPACED,
    CLUSTER,
    /** {@code namespaces}: a namespace is in itself, the collection is in none. */
    NAMESPACE,
    NOT_KNOWN;

    private static final String IN_A_NAMESPACE = """
            core: bindings configmaps endpoints events limitranges persistentvolumeclaims pods
            core: podtemplates replicationcontrollers resourcequotas secrets serviceaccounts services
            apps: controllerrevisions daemonsets deployments replicasets statefulsets
            authentication.k8s.io: serviceaccounts
            authorization.k8s.io: localsubjectaccessreviews
            autoscaling: horizontalpodautoscalers
            batch: cronjobs jobs
            certificates.k8s.io: podcertificaterequests
            coordination.k8s.io: leasecandidates leases
            discovery.k8s.io: endpointslices
            events.k8s.io: events
            lifecycle.k8s.io: evictionrequests evictions
            networking.k8s.io: ingresses networkpolicies
            policy: poddisruptionbudgets
            rbac.authorization.k8s.io: rolebindings roles
            resource.k8s.io: resourceclaims resourceclaimtemplates
            scheduling.k8s.io: compositepodgroups podgroups workloads
            storage.k8s.io: csistoragecapacities
            """;
    private static final String IN_THE_CLUSTER = """
            core: componentstatuses groups nodes persistentvolumes users
            admissionregistration.k8s.io: mutatingadmissionpolicies mutatingadmissionpolicybindings
            admissionregistration.k8s.io: mutatingwebhookconfigurations validatingadmissionpolicies
            admissionregistration.k8s.io: validatingadmissionpolicybindings validatingwebhookconfigurations
            apiextensions.k8s.io: customresourcedefinitions
            apiregistration.k8s.io: apiservices
            authentication.k8s.io: groups nodes selfsubjectreviews tokenreviews uids userextras users
            authorization.k8s.io: selfsubjectaccessreviews selfsubjectrulesreviews subjectaccessreviews
            certificates.k8s.io: certificatesigningrequests clustertrustbundles signers
            flowcontrol.apiserver.k8s.io: flowschemas prioritylevelconfigurations
            internal.apiserver.k8s.io: storageversions
            networking.k8s.io: ingressclasses ipaddresses servicecidrs
            node.k8s.io: runtimeclasses
            rbac.authorization.k8s.io: clusterrolebindings clusterroles
            resource.k8s.io: deviceclasses devicetaintrules resourcepoolstatusrequests resourceslices
            scheduling.k8s.io: priorityclasses
            storage.k8s.io: csidrivers csinodes storageclasses volumeattachments volumeattributesclasses
            storagemigration.k8s.io: storageversionmigrations
            """;
    private static final Map<String, ResourceScope> KNOWN = Stream.of(read(IN_A_NAMESPACE, NAMESPACED), read(IN_THE_CLUSTER, CLUSTER),
            Stream.of(Map.entry("/namespaces", NAMESPACE))).flatMap(s -> s)
            .collect(Collectors.toUnmodifiableMap(Map.Entry::getKey, Map.Entry::getValue));

    static ResourceScope of(String apiGroup, String resource) {
        return KNOWN.getOrDefault(apiGroup + "/" + resource, NOT_KNOWN);
    }

    /** The API groups in which Kubernetes itself has a resource of this name. */
    static Set<String> groupsOf(String resource) {
        return KNOWN.keySet().stream().filter(k -> k.substring(k.indexOf('/') + 1).equals(resource)).map(k -> k.substring(0, k.indexOf('/')))
                .collect(Collectors.toCollection(TreeSet::new));
    }

    /** One resource of Kubernetes itself of this scope in an API group, the first by name. */
    static Optional<String> anyOf(String apiGroup, ResourceScope scope) {
        return KNOWN.entrySet().stream().filter(e -> e.getValue() == scope && e.getKey().startsWith(apiGroup + "/"))
                .map(e -> e.getKey().substring(apiGroup.length() + 1)).min(Comparator.naturalOrder());
    }

    private static Stream<Map.Entry<String, ResourceScope>> read(String lines, ResourceScope scope) {
        return lines.lines().map(l -> l.split(": ")).flatMap(l -> Stream.of(l[1].split(" "))
                .map(r -> Map.entry((l[0].equals("core") ? "" : l[0]) + "/" + r, scope)));
    }
}
