package io.identivyr.approval;

import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.HexFormat;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.TreeMap;
import java.util.UUID;

/**
 * The operation {@value #TYPE}: delete one Kubernetes RoleBinding whose only subject is one ServiceAccount.
 *
 * <p>One subject only, because deleting a binding removes the access of every subject it has: a binding with
 * several subjects, or a user or group, cannot be expressed. The object is identified by the cluster and its
 * UID; the name, the role and the subject are part of the document because they are what an approver reads,
 * and the executor checks them again before it acts ({@code PreconditionCheck} in {@code remediation}).
 *
 * <p>{@link #canonicalBytes} is the only serialized form, and {@link #digest} (SHA-256 of those bytes) names
 * the operation in approvals and grants. Changing any field changes the digest.
 *
 * @param operationId names the operation across attempts
 * @param requester the stable subject identifier, at the administrative identity provider, of the person who
 *     requests it; the Approval Authority confirms it with that person, it never believes the core
 * @param executor the service identity of the only executor that may carry it out
 * @param finding reference of the governance finding it answers; informative, decides nothing
 * @param source the source system under which the cluster is observed
 * @param clusterUid the UID of the cluster's {@code kube-system} namespace
 * @param createdAt whole seconds, UTC
 * @param expiresAt nothing may start at or after this instant, whatever was approved
 */
public record RoleBindingDeletion(
        UUID operationId,
        String requester,
        String executor,
        String finding,
        String source,
        String clusterUid,
        String namespace,
        String name,
        String uid,
        RoleKind roleKind,
        String roleName,
        String serviceAccountNamespace,
        String serviceAccountName,
        Instant createdAt,
        Instant expiresAt) {

    public static final String TYPE = "kubernetes.role-binding.delete";
    static final String SCHEMA = "identivyr.operation/1";
    /** 9999-12-31T23:59:59Z. */
    static final long MAX_TIME = 253_402_300_799L;

    /** The kinds a RoleBinding's {@code roleRef} can name, always in {@code rbac.authorization.k8s.io}. */
    public enum RoleKind {
        ROLE("Role"), CLUSTER_ROLE("ClusterRole");

        private final String kubernetes;

        RoleKind(String kubernetes) {
            this.kubernetes = kubernetes;
        }

        /** The kind as Kubernetes writes it. */
        public String kubernetes() {
            return kubernetes;
        }

        static RoleKind of(String kubernetes) {
            for (RoleKind kind : values()) {
                if (kind.kubernetes.equals(kubernetes)) {
                    return kind;
                }
            }
            throw new IllegalArgumentException("role kind is not valid");
        }
    }

    private static final Set<String> KEYS = Set.of("schema", "type", "operationId", "requester", "executor", "finding",
            "source", "clusterUid", "namespace", "name", "uid", "roleKind", "roleName", "serviceAccountNamespace",
            "serviceAccountName", "createdAt", "expiresAt");

    public RoleBindingDeletion {
        Objects.requireNonNull(operationId, "operationId");
        Rules.match(requester, Rules.PERSON, "requester");
        Rules.match(executor, Rules.SERVICE_IDENTITY, "executor");
        Rules.match(finding, Rules.REFERENCE, "finding");
        Rules.match(source, Rules.SOURCE, "source");
        Rules.match(clusterUid, Rules.KUBERNETES_UID, "clusterUid");
        Rules.match(namespace, Rules.DNS_LABEL, "namespace");
        Rules.match(name, Rules.RBAC_NAME, "name");
        Rules.match(uid, Rules.KUBERNETES_UID, "uid");
        Objects.requireNonNull(roleKind, "roleKind");
        Rules.match(roleName, Rules.RBAC_NAME, "roleName");
        Rules.match(serviceAccountNamespace, Rules.DNS_LABEL, "serviceAccountNamespace");
        Rules.match(serviceAccountName, Rules.DNS_SUBDOMAIN, "serviceAccountName");
        requireSeconds(createdAt, "createdAt");
        requireSeconds(expiresAt, "expiresAt");
        if (!expiresAt.isAfter(createdAt)) {
            throw new IllegalArgumentException("expiresAt must follow createdAt");
        }
    }

    /** The canonical document: a new array at each call. */
    public byte[] canonicalBytes() {
        Map<String, Object> values = new TreeMap<>();
        values.put("schema", SCHEMA);
        values.put("type", TYPE);
        values.put("operationId", operationId.toString());
        values.put("requester", requester);
        values.put("executor", executor);
        values.put("finding", finding);
        values.put("source", source);
        values.put("clusterUid", clusterUid);
        values.put("namespace", namespace);
        values.put("name", name);
        values.put("uid", uid);
        values.put("roleKind", roleKind.kubernetes());
        values.put("roleName", roleName);
        values.put("serviceAccountNamespace", serviceAccountNamespace);
        values.put("serviceAccountName", serviceAccountName);
        values.put("createdAt", createdAt.getEpochSecond());
        values.put("expiresAt", expiresAt.getEpochSecond());
        return CanonicalJson.write(values);
    }

    /** SHA-256 of {@link #canonicalBytes}, 64 lower-case hexadecimal characters. */
    public String digest() {
        try {
            return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(canonicalBytes()));
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 is required by every Java platform", e);
        }
    }

    /**
     * Reads a canonical document.
     *
     * @throws IllegalArgumentException if it is not canonical, is of another schema or type, lacks a field, has
     *     one more, or a field is not valid; the message never quotes the document
     */
    public static RoleBindingDeletion parse(byte[] canonical) {
        Map<String, Object> v = CanonicalJson.read(canonical);
        if (!v.keySet().equals(KEYS) || !SCHEMA.equals(v.get("schema")) || !TYPE.equals(v.get("type"))) {
            throw new IllegalArgumentException("not a " + TYPE + " document of schema " + SCHEMA);
        }
        return new RoleBindingDeletion(Rules.uuid(text(v, "operationId"), "operationId"), text(v, "requester"),
                text(v, "executor"), text(v, "finding"), text(v, "source"), text(v, "clusterUid"), text(v, "namespace"),
                text(v, "name"), text(v, "uid"), RoleKind.of(text(v, "roleKind")), text(v, "roleName"),
                text(v, "serviceAccountNamespace"), text(v, "serviceAccountName"), time(v, "createdAt"), time(v, "expiresAt"));
    }

    static String text(Map<String, Object> values, String key) {
        if (values.get(key) instanceof String s) {
            return s;
        }
        throw new IllegalArgumentException(key + " is not valid");
    }

    static long number(Map<String, Object> values, String key) {
        if (values.get(key) instanceof Long n) {
            return n;
        }
        throw new IllegalArgumentException(key + " is not valid");
    }

    static Instant time(Map<String, Object> values, String key) {
        return Instant.ofEpochSecond(number(values, key));
    }

    static void requireSeconds(Instant value, String name) {
        Objects.requireNonNull(value, name);
        if (!value.equals(value.truncatedTo(ChronoUnit.SECONDS)) || value.getEpochSecond() < 0
                || value.getEpochSecond() > MAX_TIME) {
            throw new IllegalArgumentException(name + " is not valid");
        }
    }
}
