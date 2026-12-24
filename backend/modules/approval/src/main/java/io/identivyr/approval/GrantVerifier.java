package io.identivyr.approval;

import io.identivyr.approval.GrantRejectedException.Reason;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.PublicKey;
import java.security.Signature;
import java.security.interfaces.EdECPublicKey;
import java.security.spec.NamedParameterSpec;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Arrays;
import java.util.Base64;
import java.util.Map;

/**
 * The executor's own check of a grant, against keys pinned in the executor's configuration.
 *
 * <p>It answers "may this executor start this operation now", and nothing else. The caller must still claim
 * the attempt in its own ledger, so that a grant is used once, and check the preconditions on the target.
 * Every failure is a refusal.
 */
public final class GrantVerifier {

    static final Duration MAX_CLOCK_SKEW = Duration.ofSeconds(10);
    private static final int MAX_LENGTH = 4096;

    private final String issuer;
    private final String executor;
    private final Map<String, PublicKey> keys;
    private final Clock clock;
    private final Duration clockSkew;

    /**
     * @param issuer the Approval Authority's service identity
     * @param executor this executor's own service identity
     * @param keys the authority's public keys by key identifier (the current one and, during a rotation, the next)
     * @param clockSkew how far this clock may be from the authority's. {@code iat} may be that far in the future, and
     *     every end counts that much earlier: a clock that is late by no more than this never uses a grant past its end
     */
    public GrantVerifier(String issuer, String executor, Map<String, PublicKey> keys, Clock clock, Duration clockSkew) {
        this.issuer = Rules.match(issuer, Rules.SERVICE_IDENTITY, "issuer");
        this.executor = Rules.match(executor, Rules.SERVICE_IDENTITY, "executor");
        this.keys = Map.copyOf(keys);
        if (this.keys.isEmpty()) {
            throw new IllegalArgumentException("at least one key must be pinned");
        }
        this.keys.forEach((id, key) -> {
            Rules.match(id, Rules.KEY_ID, "key id");
            if (!(key instanceof EdECPublicKey ed) || !ed.getParams().getName().equals(NamedParameterSpec.ED25519.getName())) {
                throw new IllegalArgumentException("a pinned key must be an Ed25519 key");
            }
        });
        if (clockSkew.isNegative() || clockSkew.compareTo(MAX_CLOCK_SKEW) > 0) {
            throw new IllegalArgumentException("clock skew must be between 0 and " + MAX_CLOCK_SKEW.toSeconds() + " seconds");
        }
        this.clock = clock;
        this.clockSkew = clockSkew;
    }

    /** Checks the grant for exactly this operation, now. */
    public ExecutionGrant verify(String token, RoleBindingDeletion operation) throws GrantRejectedException {
        ExecutionGrant grant = authenticate(token);
        if (!grant.issuer().equals(issuer)) {
            throw new GrantRejectedException(Reason.WRONG_ISSUER);
        }
        if (!grant.executor().equals(executor) || !operation.executor().equals(executor)) {
            throw new GrantRejectedException(Reason.WRONG_EXECUTOR);
        }
        Instant now = clock.instant();
        // The authority's clock may already show this.
        Instant latest = now.plus(clockSkew);
        if (grant.issuedAt().isAfter(latest)) {
            throw new GrantRejectedException(Reason.NOT_YET_VALID);
        }
        if (!latest.isBefore(grant.expiresAt())) {
            throw new GrantRejectedException(Reason.EXPIRED);
        }
        // The digest covers the identifier and the requester too; they are compared as well so that a grant whose
        // own claims disagree with each other is refused.
        if (!grant.operationDigest().equals(operation.digest()) || !grant.operationId().equals(operation.operationId())
                || !grant.requester().equals(operation.requester())) {
            throw new GrantRejectedException(Reason.OPERATION_MISMATCH);
        }
        if (!latest.isBefore(operation.expiresAt())) {
            throw new GrantRejectedException(Reason.OPERATION_EXPIRED);
        }
        return grant;
    }

    private ExecutionGrant authenticate(String token) throws GrantRejectedException {
        if (token == null || token.length() > MAX_LENGTH) {
            throw new GrantRejectedException(Reason.MALFORMED);
        }
        String[] parts = token.split("\\.", -1);
        if (parts.length != 3) {
            throw new GrantRejectedException(Reason.MALFORMED);
        }
        String keyId;
        byte[] signature;
        try {
            byte[] header = decode(parts[0]);
            keyId = RoleBindingDeletion.text(CanonicalJson.read(header), "kid");
            // The whole header is fixed but for the key: the algorithm is ours to choose, never the token's.
            if (!Arrays.equals(header, GrantSigner.header(Rules.match(keyId, Rules.KEY_ID, "key id")))) {
                throw new GrantRejectedException(Reason.MALFORMED);
            }
            signature = decode(parts[2]);
        } catch (IllegalArgumentException e) {
            throw new GrantRejectedException(Reason.MALFORMED);
        }
        PublicKey key = keys.get(keyId);
        if (key == null) {
            throw new GrantRejectedException(Reason.UNKNOWN_KEY);
        }
        if (!verify(key, (parts[0] + "." + parts[1]).getBytes(StandardCharsets.US_ASCII), signature)) {
            throw new GrantRejectedException(Reason.BAD_SIGNATURE);
        }
        try {
            return ExecutionGrant.ofClaims(decode(parts[1]));
        } catch (IllegalArgumentException e) {
            throw new GrantRejectedException(Reason.MALFORMED);
        }
    }

    static boolean verify(PublicKey key, byte[] input, byte[] signature) {
        try {
            Signature verifier = Signature.getInstance(GrantSigner.ALGORITHM);
            verifier.initVerify(key);
            verifier.update(input);
            return verifier.verify(signature);
        } catch (GeneralSecurityException e) {
            return false;
        }
    }

    /** Base64url without padding, in its one form: the JDK decoder alone also accepts padding and stray low bits. */
    private static byte[] decode(String part) {
        byte[] bytes = Base64.getUrlDecoder().decode(part);
        if (!GrantSigner.encode(bytes).equals(part)) {
            throw new IllegalArgumentException("not canonical base64url");
        }
        return bytes;
    }
}
