package io.identivyr.access.kubernetes;

import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.TreeMap;

/**
 * A user name, and the groups that follow from it by a rule of the API server (ADR-048 §3): every authenticated
 * request is in {@code system:authenticated}, a ServiceAccount is in the groups of all ServiceAccounts and of its
 * namespace, and an anonymous request is in {@code system:unauthenticated}. For a ServiceAccount and for an anonymous request
 * these are all the groups there are. For a ServiceAccount this supposes that it authenticates with a token the API server
 * issued: a client certificate signed by the cluster's authority can carry the same name with other groups. For any other
 * user the authenticator can add more, and nothing observes which.
 *
 * @param derived the groups, with the name of the rule each follows from
 */
record KubernetesUser(String name, Map<String, String> derived, boolean allGroupsDerived, Optional<ServiceAccount> account) {

    record ServiceAccount(String namespace, String name) {
    }

    static final String MASTERS = "system:masters";
    static final String NODES = "system:nodes";
    private static final String ACCOUNT = "system:serviceaccount:";
    private static final String ACCOUNTS = "system:serviceaccounts";

    static KubernetesUser of(String name) {
        if (name.equals("system:anonymous")) {
            return new KubernetesUser(name, Map.of("system:unauthenticated", "k8s.anonymous-group"), true, Optional.empty());
        }
        Map<String, String> derived = new TreeMap<>(Map.of("system:authenticated", "k8s.authenticated-group"));
        if (!name.startsWith(ACCOUNT)) {
            return new KubernetesUser(name, derived, false, Optional.empty());
        }
        String[] parts = name.substring(ACCOUNT.length()).split(":", -1);
        if (parts.length != 2 || parts[0].isEmpty() || parts[1].isEmpty()) {
            throw new IllegalArgumentException("a ServiceAccount is named system:serviceaccount:<namespace>:<name>");
        }
        derived.put(ACCOUNTS, "k8s.service-account-group");
        derived.put(ACCOUNTS + ":" + parts[0], "k8s.service-account-group");
        return new KubernetesUser(name, derived, true, Optional.of(new ServiceAccount(parts[0], parts[1])));
    }

    /** Whether another authorizer than RBAC decides about the user, or decides as well. */
    Optional<String> outOfDomain(Set<String> declared) {
        if (declared.contains(MASTERS)) {
            return Optional.of("subject-in-system-masters");
        }
        return name.startsWith("system:node:") || declared.contains(NODES) ? Optional.of("subject-is-a-node") : Optional.empty();
    }

    /** Whether the user could be in all of these groups: the API server gives the reserved ones by its own rules. */
    boolean compatibleWith(Set<String> declared) {
        return declared.stream().allMatch(g -> derived.containsKey(g)
                || !allGroupsDerived && !g.equals("system:unauthenticated") && !g.equals(ACCOUNTS) && !g.startsWith(ACCOUNTS + ":"));
    }
}
