package io.identivyr.approval;

import java.time.Duration;
import java.time.Instant;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.TreeMap;
import java.util.UUID;

/**
 * Permission for one attempt of one approved operation by one executor.
 *
 * <p>Carried as a JSON Web Signature in compact form (RFC 7515) with the algorithm {@code Ed25519} (RFC 9864),
 * see {@link GrantSigner} and {@link GrantVerifier}. Holding a value of this class proves nothing: only
 * {@link GrantVerifier#verify} does.
 *
 * @param grantId ({@code jti}) names the attempt; used once
 * @param issuer ({@code iss}) the Approval Authority's service identity
 * @param executor ({@code aud}) the only executor it is for
 * @param operationId the operation, the same across attempts
 * @param operationDigest {@link RoleBindingDeletion#digest} of exactly what was approved
 * @param requester who requested the operation, as the authority confirmed it
 * @param approver who approved it; never the requester
 * @param attempt the attempt's number, from 1
 * @param issuedAt whole seconds
 * @param expiresAt whole seconds, at most {@link #MAX_LIFETIME} after {@code issuedAt}
 */
public record ExecutionGrant(
        UUID grantId,
        String issuer,
        String executor,
        UUID operationId,
        String operationDigest,
        String requester,
        String approver,
        int attempt,
        Instant issuedAt,
        Instant expiresAt) {

    public static final Duration MAX_LIFETIME = Duration.ofSeconds(60);
    public static final int MAX_ATTEMPTS = 10;

    private static final Set<String> CLAIMS =
            Set.of("jti", "iss", "aud", "op_id", "op_digest", "requester", "approver", "attempt", "iat", "exp");

    public ExecutionGrant {
        Objects.requireNonNull(grantId, "grantId");
        Rules.match(issuer, Rules.SERVICE_IDENTITY, "issuer");
        Rules.match(executor, Rules.SERVICE_IDENTITY, "executor");
        Objects.requireNonNull(operationId, "operationId");
        Rules.match(operationDigest, Rules.DIGEST, "operationDigest");
        Rules.match(requester, Rules.PERSON, "requester");
        Rules.match(approver, Rules.PERSON, "approver");
        if (approver.equals(requester)) {
            throw new IllegalArgumentException("the requester cannot be the approver");
        }
        if (attempt < 1 || attempt > MAX_ATTEMPTS) {
            throw new IllegalArgumentException("attempt is not valid");
        }
        RoleBindingDeletion.requireSeconds(issuedAt, "issuedAt");
        RoleBindingDeletion.requireSeconds(expiresAt, "expiresAt");
        if (!expiresAt.isAfter(issuedAt) || Duration.between(issuedAt, expiresAt).compareTo(MAX_LIFETIME) > 0) {
            throw new IllegalArgumentException("a grant lasts between 1 and " + MAX_LIFETIME.toSeconds() + " seconds");
        }
    }

    byte[] claims() {
        Map<String, Object> values = new TreeMap<>();
        values.put("jti", grantId.toString());
        values.put("iss", issuer);
        values.put("aud", executor);
        values.put("op_id", operationId.toString());
        values.put("op_digest", operationDigest);
        values.put("requester", requester);
        values.put("approver", approver);
        values.put("attempt", (long) attempt);
        values.put("iat", issuedAt.getEpochSecond());
        values.put("exp", expiresAt.getEpochSecond());
        return CanonicalJson.write(values);
    }

    static ExecutionGrant ofClaims(byte[] claims) {
        Map<String, Object> v = CanonicalJson.read(claims);
        if (!v.keySet().equals(CLAIMS)) {
            throw new IllegalArgumentException("the claims are not those of a grant");
        }
        return new ExecutionGrant(Rules.uuid(RoleBindingDeletion.text(v, "jti"), "jti"), RoleBindingDeletion.text(v, "iss"),
                RoleBindingDeletion.text(v, "aud"), Rules.uuid(RoleBindingDeletion.text(v, "op_id"), "op_id"),
                RoleBindingDeletion.text(v, "op_digest"), RoleBindingDeletion.text(v, "requester"),
                RoleBindingDeletion.text(v, "approver"), (int) Math.min(RoleBindingDeletion.number(v, "attempt"), Integer.MAX_VALUE),
                RoleBindingDeletion.time(v, "iat"), RoleBindingDeletion.time(v, "exp"));
    }
}
