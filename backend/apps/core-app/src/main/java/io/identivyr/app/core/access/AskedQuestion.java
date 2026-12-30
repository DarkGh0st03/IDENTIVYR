package io.identivyr.app.core.access;

import io.identivyr.access.Reads;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.HexFormat;
import java.util.Map;
import java.util.Optional;
import tools.jackson.databind.json.JsonMapper;

/**
 * A question that was read and is well formed, not yet answered: about one subject, about everybody, or about all that one subject
 * reaches or could become.
 */
public sealed interface AskedQuestion permits AccessQuestion, InverseQuestion, ReachQuestion, StepsQuestion {

    /** The evaluator's domain, as the capabilities name it. */
    AccessDomain domain();

    String source();

    /** The kind of source the domain can be asked about. */
    String connectorType();

    /** What its evaluator reads of the source; empty if it can look at any item. */
    Optional<Reads> reads();

    /** The question as it was understood, every field present, in a fixed order. */
    Map<String, Object> normalised();

    default String domainName() {
        return domain().name();
    }

    /**
     * Identifies the question in the audit without telling it: SHA-256 of a fixed prefix and the normalised question as
     * compact JSON. Not a secret: who can guess a question can check the guess (ADR-056 §4).
     */
    default String digest() {
        try {
            MessageDigest sha = MessageDigest.getInstance("SHA-256");
            sha.update("idv-access-question/1\n".getBytes(StandardCharsets.US_ASCII));
            return HexFormat.of().formatHex(sha.digest(JsonMapper.shared().writeValueAsBytes(normalised())));
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 unavailable", e);
        }
    }
}
