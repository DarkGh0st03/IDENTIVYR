package io.identivyr.app.executor;

import io.identivyr.approval.RoleBindingDeletion;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * What this executor never touches, whatever was approved (T28). The protected names are fixed in the code:
 * configuration can narrow the covered namespaces and protect more, never lift the protection. IDENTIVYR's own objects are
 * protected because removing the discovery's binding would blind the platform and make everything look clean.
 */
public final class TargetRules {

    private static final Pattern NAMESPACE = Pattern.compile("[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?");

    private final Set<String> namespaces;
    private final Set<String> protectedNamespaces;

    /**
     * @param namespaces the covered namespaces, listed one by one
     * @param protectedNamespaces more namespaces whose service accounts keep their access: where IDENTIVYR runs, if it
     *     is installed under another name
     */
    public TargetRules(Set<String> namespaces, Set<String> protectedNamespaces) {
        this.namespaces = Set.copyOf(namespaces);
        this.protectedNamespaces = Set.copyOf(protectedNamespaces);
        if (!this.protectedNamespaces.stream().allMatch(n -> NAMESPACE.matcher(n).matches())) {
            throw new IllegalArgumentException("a protected namespace is not valid");
        }
        if (this.namespaces.isEmpty()) {
            throw new IllegalArgumentException("at least one namespace must be covered");
        }
        for (String namespace : this.namespaces) {
            if (!NAMESPACE.matcher(namespace).matches() || isProtected(namespace) || this.protectedNamespaces.contains(namespace)) {
                throw new IllegalArgumentException("a covered namespace is not valid or is protected");
            }
        }
    }

    public boolean allows(RoleBindingDeletion operation) {
        // The subject decides, not only the binding's own name: a binding of any name may be the one IDENTIVYR reads with.
        return namespaces.contains(operation.namespace())
                && !protectedNamespaces.contains(operation.serviceAccountNamespace())
                && List.of(operation.name(), operation.roleName(), operation.serviceAccountNamespace(), operation.serviceAccountName())
                        .stream().noneMatch(TargetRules::isProtected);
    }

    private static boolean isProtected(String name) {
        String lower = name.toLowerCase(Locale.ROOT);
        return lower.startsWith("kube-") || lower.startsWith("identivyr");
    }
}
