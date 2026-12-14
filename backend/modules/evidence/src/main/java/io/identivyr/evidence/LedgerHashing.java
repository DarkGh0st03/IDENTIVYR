package io.identivyr.evidence;

import java.io.ByteArrayOutputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Instant;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.List;
import java.util.UUID;

/**
 * Hash-chain encoding of ledger events, version 1.
 *
 * <p>{@code hash = SHA-256(input)}, where {@code input} is the following byte sequence. Every
 * variable-length field carries its length, so no two different events have the same input, and
 * the domain tag keeps ledger hashes apart from any other SHA-256 use.
 *
 * <pre>
 *   "IDENTIVYR/ledger-event/v1" 0x00          domain tag
 *   u64  sequence                             big-endian
 *   str  event id                             lower-case canonical UUID
 *   str  record class                         AUDIT | EVIDENCE
 *   str  event type
 *   u32  schema version
 *   str  occurred at                          UTC, yyyy-MM-ddTHH:mm:ss.SSSSSSZ (always 6 fraction digits)
 *   str  actor type, str actor id
 *   str  correlation id
 *   str  provenance component, str provenance channel
 *   opt  target: 0x00, or 0x01 str type str id
 *   str  outcome
 *   str  payload                              canonical JSON ({@link Payload})
 *   u32  number of related event ids, then str each id, in recorded order
 *   32 bytes previous hash
 *
 *   str = u32 length in bytes (big-endian), then the UTF-8 bytes
 * </pre>
 *
 * <p>Uses only the JDK's SHA-256 ({@link MessageDigest}); no custom cryptography.
 */
public final class LedgerHashing {

    /** The current and only encoding version. */
    public static final int VERSION = 1;

    private static final byte[] DOMAIN = "IDENTIVYR/ledger-event/v1\0".getBytes(StandardCharsets.US_ASCII);
    private static final DateTimeFormatter TIMESTAMP =
            DateTimeFormatter.ofPattern("uuuu-MM-dd'T'HH:mm:ss.SSSSSS'Z'").withZone(ZoneOffset.UTC);

    private LedgerHashing() {
    }

    /** The hash of {@code content} at the given chain position. */
    public static LedgerHash hash(int version, long sequence, LedgerHash prevHash, LedgerEventContent content) {
        return LedgerHash.of(sha256(input(version, sequence, prevHash, content)));
    }

    /** Recomputes the hash of a stored event from its fields (its stored hash is ignored). */
    public static LedgerHash recompute(LedgerEvent event) {
        return hash(event.hashVersion(), event.sequence(), event.prevHash(), event);
    }

    /** The canonical text form of a timestamp, as hashed. */
    public static String timestamp(Instant instant) {
        return TIMESTAMP.format(instant);
    }

    /** The exact bytes that are hashed. Exposed for tests and independent verifiers. */
    public static byte[] input(int version, long sequence, LedgerHash prevHash, LedgerEventContent content) {
        if (version != VERSION) {
            throw new IllegalArgumentException("unsupported hash version " + version);
        }
        var buffer = new ByteArrayOutputStream(256 + content.payloadJson().length());
        try (var out = new DataOutputStream(buffer)) {
            out.write(DOMAIN);
            out.writeLong(sequence);
            str(out, content.eventId().toString());
            str(out, content.recordClass().name());
            str(out, content.eventType());
            out.writeInt(content.schemaVersion());
            str(out, timestamp(content.occurredAt()));
            str(out, content.actor().type().name());
            str(out, content.actor().id());
            str(out, content.correlationId());
            str(out, content.provenance().component());
            str(out, content.provenance().channel());
            Target target = content.target();
            if (target == null) {
                out.writeByte(0);
            } else {
                out.writeByte(1);
                str(out, target.type());
                str(out, target.id());
            }
            str(out, content.outcome().name());
            str(out, content.payloadJson());
            List<UUID> related = content.relatedEventIds();
            out.writeInt(related.size());
            for (UUID id : related) {
                str(out, id.toString());
            }
            out.write(prevHash.toBytes());
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
        return buffer.toByteArray();
    }

    private static void str(DataOutputStream out, String value) throws IOException {
        byte[] bytes = value.getBytes(StandardCharsets.UTF_8);
        out.writeInt(bytes.length);
        out.write(bytes);
    }

    private static byte[] sha256(byte[] input) {
        try {
            return MessageDigest.getInstance("SHA-256").digest(input);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 is required by every Java platform", e);
        }
    }
}
