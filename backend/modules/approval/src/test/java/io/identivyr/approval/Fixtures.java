package io.identivyr.approval;

import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.time.Instant;
import java.util.HexFormat;
import java.util.UUID;

/**
 * An operation and a grant with their exact encodings, computed by an independent implementation: Python's
 * {@code json} (sorted keys, no whitespace) and {@code hashlib}, and the {@code cryptography} package for
 * Ed25519. The key pair is the published test key of RFC 8037, appendix A.
 */
final class Fixtures {

    static final String DOCUMENT = "{\"clusterUid\":\"c0a80001-0000-4000-8000-000000000001\",\"createdAt\":1798020000,\"executor\":\"spiffe:/"
            + "/identivyr.lab/executor/kubernetes\",\"expiresAt\":1798106400,\"finding\":\"G03:kind-lab:0001\",\"name\":"
            + "\"ci\\\"deploy\\\\<b>:admin\",\"namespace\":\"payments\",\"operationId\":\"6f1c2a34-5b6d-4e7f-8a90-b1c2d3e4f5"
            + "06\",\"requester\":\"11111111-aaaa-4bbb-8ccc-222222222222\",\"roleKind\":\"ClusterRole\",\"roleName\":\"syst"
            + "em:edit\",\"schema\":\"identivyr.operation/1\",\"serviceAccountName\":\"deployer.v2\",\"serviceAccountName"
            + "space\":\"ci\",\"source\":\"kubernetes-lab\",\"type\":\"kubernetes.role-binding.delete\",\"uid\":\"d0a80001-00"
            + "00-4000-8000-000000000002\"}";
    static final String DIGEST = "d80a26d119f7de2a36493a203a5e6aecdb37f23edc0d24b7a25e05f1ac514120";
    static final String GRANT = "eyJhbGciOiJFZDI1NTE5Iiwia2lkIjoiZ3JhbnQtMSIsInR5cCI6ImlkZW50aXZ5ci1ncmFudCtqd3QifQ.eyJhcHByb3Zlc"
            + "iI6IjMzMzMzMzMzLWRkZGQtNGVlZS04ZmZmLTQ0NDQ0NDQ0NDQ0NCIsImF0dGVtcHQiOjEsImF1ZCI6InNwaWZmZTovL2lkZ"
            + "W50aXZ5ci5sYWIvZXhlY3V0b3Iva3ViZXJuZXRlcyIsImV4cCI6MTc5ODAyMDY2MCwiaWF0IjoxNzk4MDIwNjAwLCJpc3MiO"
            + "iJzcGlmZmU6Ly9pZGVudGl2eXIubGFiL2FwcHJvdmFsLWF1dGhvcml0eSIsImp0aSI6IjBiOWU3YzUyLTExMTEtNDIyMi04M"
            + "zMzLTQ0NDQ1NTU1NjY2NiIsIm9wX2RpZ2VzdCI6ImQ4MGEyNmQxMTlmN2RlMmEzNjQ5M2EyMDNhNWU2YWVjZGIzN2YyM2VkY"
            + "zBkMjRiN2EyNWUwNWYxYWM1MTQxMjAiLCJvcF9pZCI6IjZmMWMyYTM0LTViNmQtNGU3Zi04YTkwLWIxYzJkM2U0ZjUwNiIsI"
            + "nJlcXVlc3RlciI6IjExMTExMTExLWFhYWEtNGJiYi04Y2NjLTIyMjIyMjIyMjIyMiJ9.bpsoKksukZalfq5tytUiGU8G9lrw"
            + "UAWfmty6CAcWlVgq3Z4og3oi3QAKmvMJaWfaEJNQShC5HYEJ3krPWe8uBA";

    static final String AUTHORITY = "spiffe://identivyr.lab/approval-authority";
    static final String EXECUTOR = "spiffe://identivyr.lab/executor/kubernetes";
    static final String APPROVER = "33333333-dddd-4eee-8fff-444444444444";
    static final Instant ISSUED = Instant.ofEpochSecond(1_798_020_600L);

    static final KeyPair KEY = key("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
            "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a");

    private Fixtures() {
    }

    static RoleBindingDeletion operation() {
        return operation("payments", "ci\"deploy\\<b>:admin", Instant.ofEpochSecond(1_798_106_400L));
    }

    static RoleBindingDeletion operation(String namespace, String name, Instant expiresAt) {
        return new RoleBindingDeletion(UUID.fromString("6f1c2a34-5b6d-4e7f-8a90-b1c2d3e4f506"),
                "11111111-aaaa-4bbb-8ccc-222222222222", EXECUTOR, "G03:kind-lab:0001", "kubernetes-lab",
                "c0a80001-0000-4000-8000-000000000001", namespace, name, "d0a80001-0000-4000-8000-000000000002",
                RoleBindingDeletion.RoleKind.CLUSTER_ROLE, "system:edit", "ci", "deployer.v2",
                Instant.ofEpochSecond(1_798_020_000L), expiresAt);
    }

    static ExecutionGrant grant() {
        return grant(AUTHORITY, EXECUTOR, DIGEST, ISSUED, ISSUED.plusSeconds(60));
    }

    static ExecutionGrant grant(String issuer, String executor, String digest, Instant issuedAt, Instant expiresAt) {
        return new ExecutionGrant(UUID.fromString("0b9e7c52-1111-4222-8333-444455556666"), issuer, executor,
                operation().operationId(), digest, operation().requester(), APPROVER, 1, issuedAt, expiresAt);
    }

    /** A key pair from raw RFC 8032 keys, wrapped in their fixed RFC 8410 prefixes. */
    private static KeyPair key(String seed, String point) {
        try {
            KeyFactory factory = KeyFactory.getInstance("Ed25519");
            PrivateKey secret = factory.generatePrivate(new PKCS8EncodedKeySpec(
                    HexFormat.of().parseHex("302e020100300506032b657004220420" + seed)));
            PublicKey open = factory.generatePublic(new X509EncodedKeySpec(
                    HexFormat.of().parseHex("302a300506032b6570032100" + point)));
            return new KeyPair(open, secret);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
    }
}
