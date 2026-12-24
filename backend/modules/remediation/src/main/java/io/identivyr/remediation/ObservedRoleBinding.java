package io.identivyr.remediation;

import java.util.List;
import java.util.Objects;

/**
 * A RoleBinding as just read from the target.
 *
 * @param clusterUid the UID of {@code kube-system} on the same connection, not from configuration
 * @param roleApiGroup {@code roleRef.apiGroup}, as read
 * @param roleKind {@code roleRef.kind}, as read
 * @param subjects every subject, in the order read, none left out
 */
public record ObservedRoleBinding(String clusterUid, String namespace, String name, String uid, String resourceVersion,
        String roleApiGroup, String roleKind, String roleName, List<Subject> subjects) {

    /** A subject as read. {@code namespace} is empty where Kubernetes gives none. */
    public record Subject(String apiGroup, String kind, String namespace, String name) {

        public Subject {
            Objects.requireNonNull(apiGroup, "apiGroup");
            Objects.requireNonNull(kind, "kind");
            Objects.requireNonNull(namespace, "namespace");
            Objects.requireNonNull(name, "name");
        }
    }

    public ObservedRoleBinding {
        Objects.requireNonNull(clusterUid, "clusterUid");
        Objects.requireNonNull(namespace, "namespace");
        Objects.requireNonNull(name, "name");
        Objects.requireNonNull(uid, "uid");
        Objects.requireNonNull(resourceVersion, "resourceVersion");
        Objects.requireNonNull(roleApiGroup, "roleApiGroup");
        Objects.requireNonNull(roleKind, "roleKind");
        Objects.requireNonNull(roleName, "roleName");
        subjects = List.copyOf(subjects);
    }
}
