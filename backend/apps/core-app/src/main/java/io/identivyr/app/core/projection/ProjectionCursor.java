package io.identivyr.app.core.projection;

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.time.Duration;
import java.time.Instant;
import java.time.format.DateTimeParseException;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.Optional;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import tools.jackson.core.JacksonException;
import tools.jackson.databind.json.JsonMapper;

/**
 * The continuation token of a page of the projection (M1.4b): the evaluation time, the source, the view,
 * the source's epoch and the position after which the next page starts, signed with a key that exists
 * only in this process. A token expires after {@link #MAX_AGE} and with the process (a restart refuses
 * it). A caller cannot forge a position, a time or an epoch.
 *
 * <p>What a continuation guarantees (ADR-042 §11, M1.4b review R03): each page is read in its own
 * database transaction, never in the first page's; a later page re-evaluates the latest stored evidence
 * at the first page's evaluation time, and is accepted only while the source's epoch (its configuration,
 * and the number and latest close of its closed runs) is unchanged. Every input of an object or a
 * relationship is covered by the epoch or by the evaluation time: publication (which closes a run),
 * failure, rejection, abandonment and configuration change are detected (409); an open run starting or
 * reporting activity is not, and changes no object or relationship. So the pages of one listing evaluate
 * the same evidence at the same time. Source health and open-run activity are not paginated and not
 * covered.
 */
public final class ProjectionCursor {

    static final Duration MAX_AGE = Duration.ofMinutes(10);
    private static final int MAX_LENGTH = 4096;
    private static final JsonMapper JSON = JsonMapper.builder().build();
    private static final Base64.Encoder ENCODER = Base64.getUrlEncoder().withoutPadding();
    private static final Base64.Decoder DECODER = Base64.getUrlDecoder();

    private final byte[] key = new byte[32];

    public ProjectionCursor() {
        new SecureRandom().nextBytes(key);
    }

    /** Where a listing stands. */
    public record Position(Instant evaluatedAt, String source, String view, String epoch, List<String> after) {

        public Position {
            after = List.copyOf(after);
        }
    }

    /** The token is not one this process issued, or not for this listing. */
    public static final class InvalidCursorException extends RuntimeException {

        InvalidCursorException(String message) {
            super(message);
        }
    }

    /**
     * The view of a listing that depends on what was asked: {@code name} with a digest of {@code parts}. The token
     * is signed and not encrypted, so it repeats no question.
     */
    public static String view(String name, List<String> parts) {
        return name + ":" + JdbcCurrentStateProjection.digest(JSON.writeValueAsString(parts));
    }

    public String encode(Position p) {
        List<String> parts = new ArrayList<>(List.of("1", p.evaluatedAt().toString(), p.source(), p.view(), p.epoch()));
        parts.addAll(p.after());
        byte[] payload = JSON.writeValueAsBytes(parts);
        return ENCODER.encodeToString(payload) + "." + ENCODER.encodeToString(mac(payload));
    }

    /**
     * The position of a token issued for this source and view, no older than {@link #MAX_AGE} at {@code now};
     * otherwise {@link InvalidCursorException}.
     */
    public Position decode(String token, String source, String view, Instant now) {
        if (token == null || token.length() > MAX_LENGTH) {
            throw new InvalidCursorException("invalid cursor");
        }
        int dot = token.indexOf('.');
        if (dot <= 0) {
            throw new InvalidCursorException("invalid cursor");
        }
        byte[] payload;
        byte[] signature;
        try {
            payload = DECODER.decode(token.substring(0, dot));
            signature = DECODER.decode(token.substring(dot + 1));
        } catch (IllegalArgumentException e) {
            throw new InvalidCursorException("invalid cursor");
        }
        if (!MessageDigest.isEqual(mac(payload), signature)) {
            throw new InvalidCursorException("invalid cursor");
        }
        List<String> parts = parts(payload).orElseThrow(() -> new InvalidCursorException("invalid cursor"));
        if (parts.size() < 5 || !parts.get(0).equals("1") || !parts.get(2).equals(source) || !parts.get(3).equals(view)) {
            throw new InvalidCursorException("cursor of another listing");
        }
        Instant at;
        try {
            at = Instant.parse(parts.get(1));
        } catch (DateTimeParseException e) {
            throw new InvalidCursorException("invalid cursor");
        }
        if (at.isAfter(now) || Duration.between(at, now).compareTo(MAX_AGE) > 0) {
            throw new InvalidCursorException("cursor expired");
        }
        return new Position(at, source, view, parts.get(4), parts.subList(5, parts.size()));
    }

    private static Optional<List<String>> parts(byte[] payload) {
        try {
            List<?> raw = JSON.readValue(payload, List.class);
            List<String> out = new ArrayList<>();
            for (Object o : raw) {
                if (!(o instanceof String s)) {
                    return Optional.empty();
                }
                out.add(s);
            }
            return Optional.of(out);
        } catch (JacksonException e) {
            return Optional.empty();
        }
    }

    private byte[] mac(byte[] payload) {
        try {
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(key, "HmacSHA256"));
            mac.update("identivyr.projection-cursor.v1".getBytes(StandardCharsets.UTF_8));
            return mac.doFinal(payload);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
    }
}
