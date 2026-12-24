package io.identivyr.approval;

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.PrivateKey;
import java.security.Signature;
import java.security.interfaces.EdECPrivateKey;
import java.security.spec.NamedParameterSpec;
import java.util.Base64;
import java.util.Map;

/**
 * Signs grants: a compact JWS (RFC 7515) with {@code alg} {@code Ed25519} (RFC 9864), made with the JDK's own
 * implementation. Only the Approval Authority holds a key to construct one.
 */
public final class GrantSigner {

    static final String ALGORITHM = "Ed25519";
    static final String TYPE = "identivyr-grant+jwt";

    private final String keyId;
    private final PrivateKey key;

    public GrantSigner(String keyId, PrivateKey key) {
        this.keyId = Rules.match(keyId, Rules.KEY_ID, "key id");
        if (!(key instanceof EdECPrivateKey ed) || !ed.getParams().getName().equals(NamedParameterSpec.ED25519.getName())) {
            throw new IllegalArgumentException("the signing key must be an Ed25519 key");
        }
        this.key = key;
    }

    public String keyId() {
        return keyId;
    }

    public String sign(ExecutionGrant grant) {
        String input = encode(header(keyId)) + "." + encode(grant.claims());
        try {
            return input + "." + encode(sign(key, input.getBytes(StandardCharsets.US_ASCII)));
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("the grant could not be signed", e);
        }
    }

    static byte[] sign(PrivateKey key, byte[] input) throws GeneralSecurityException {
        Signature signature = Signature.getInstance(ALGORITHM);
        signature.initSign(key);
        signature.update(input);
        return signature.sign();
    }

    static byte[] header(String keyId) {
        return CanonicalJson.write(Map.of("alg", ALGORITHM, "kid", keyId, "typ", TYPE));
    }

    static String encode(byte[] bytes) {
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }
}
