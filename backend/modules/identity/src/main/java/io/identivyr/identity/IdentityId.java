package io.identivyr.identity;

import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Objects;

/**
 * The identifier of an organizational identity, derived from its anchor (ADR-043 §2, review R05).
 *
 * <p>Canonical encoding, version 1: the ASCII tag {@code idv-identity-anchor}, one byte {@code 0x00}, one
 * byte {@code 0x01} (the encoding version), then the anchor's source key, object type and native id, in
 * that order, each as its length in bytes (unsigned 32-bit, big-endian) followed by its UTF-8 bytes. The
 * identifier is {@code idv-identity:v1:} followed by the first 20 bytes of the SHA-256 of that encoding, in
 * the RFC 4648 Base32 alphabet, lower case, without padding (32 characters).
 *
 * <p>This is a stable, fixed-length key, <b>not</b> anonymization: an employee number is enumerable.
 */
public final class IdentityId {

    public static final String PREFIX = "idv-identity:v1:";
    static final byte[] TAG = "idv-identity-anchor".getBytes(StandardCharsets.US_ASCII);
    static final byte VERSION = 1;
    static final int TRUNCATED_BYTES = 20;
    private static final char[] BASE32 = "abcdefghijklmnopqrstuvwxyz234567".toCharArray();

    private IdentityId() {
    }

    /** The identifier of the identity anchored on {@code anchor}. */
    public static String of(PrincipalRef anchor) {
        return of(anchor.source(), anchor.type(), anchor.nativeId());
    }

    public static String of(String source, String type, String nativeId) {
        return PREFIX + base32(truncate(sha256(encode(source, type, nativeId))));
    }

    /** The canonical encoding (exposed for the test vectors). */
    static byte[] encode(String source, String type, String nativeId) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        out.writeBytes(TAG);
        out.write(0x00);
        out.write(VERSION);
        for (String field : new String[] {source, type, nativeId}) {
            byte[] b = Objects.requireNonNull(field, "anchor field").getBytes(StandardCharsets.UTF_8);
            out.write((b.length >>> 24) & 0xff);
            out.write((b.length >>> 16) & 0xff);
            out.write((b.length >>> 8) & 0xff);
            out.write(b.length & 0xff);
            out.writeBytes(b);
        }
        return out.toByteArray();
    }

    static byte[] sha256(byte[] data) {
        try {
            return MessageDigest.getInstance("SHA-256").digest(data);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 unavailable", e);
        }
    }

    private static byte[] truncate(byte[] digest) {
        byte[] out = new byte[TRUNCATED_BYTES];
        System.arraycopy(digest, 0, out, 0, TRUNCATED_BYTES);
        return out;
    }

    /** RFC 4648 Base32, lower case, no padding. */
    static String base32(byte[] data) {
        StringBuilder sb = new StringBuilder((data.length * 8 + 4) / 5);
        int buffer = 0;
        int bits = 0;
        for (byte b : data) {
            buffer = (buffer << 8) | (b & 0xff);
            bits += 8;
            while (bits >= 5) {
                sb.append(BASE32[(buffer >>> (bits - 5)) & 31]);
                bits -= 5;
            }
        }
        if (bits > 0) {
            sb.append(BASE32[(buffer << (5 - bits)) & 31]);
        }
        return sb.toString();
    }

    /** Whether {@code value} has the form of a version-1 identity identifier. */
    public static boolean isWellFormed(String value) {
        if (value == null || value.length() != PREFIX.length() + 32 || !value.startsWith(PREFIX)) {
            return false;
        }
        for (int i = PREFIX.length(); i < value.length(); i++) {
            char c = value.charAt(i);
            if (!(c >= 'a' && c <= 'z' || c >= '2' && c <= '7')) {
                return false;
            }
        }
        return true;
    }
}
