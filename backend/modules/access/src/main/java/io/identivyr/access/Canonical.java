package io.identivyr.access;

import java.nio.ByteBuffer;
import java.nio.CharBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Collection;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;

/**
 * An unambiguous encoding fed into SHA-256: every value is tagged and length-prefixed, so no field boundary
 * can be forged by content, and every digest starts with its domain, so digests with different meanings
 * never coincide. The caller gives lists in their meaningful order and maps in any order.
 */
final class Canonical {

    private final MessageDigest digest;

    Canonical(String domain) {
        try {
            digest = MessageDigest.getInstance("SHA-256");
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 unavailable", e);
        }
        text('D', domain);
    }

    /** A value by its text, or an absent one. */
    Canonical value(Object v) {
        if (v == null) {
            text('N', "");
        } else {
            text('V', v.toString());
        }
        return this;
    }

    /** A list of rows, in this order. */
    Canonical rows(Collection<? extends List<?>> rows) {
        text('R', String.valueOf(rows.size()));
        for (List<?> row : rows) {
            text('C', String.valueOf(row.size()));
            row.forEach(this::value);
        }
        return this;
    }

    Canonical map(Map<String, String> map) {
        return rows(new TreeMap<>(map).entrySet().stream().map(e -> List.of(e.getKey(), e.getValue())).toList());
    }

    String hex() {
        return HexFormat.of().formatHex(digest.digest());
    }

    private void text(char tag, String s) {
        ByteBuffer encoded;
        try {
            // String.getBytes would replace an unpaired surrogate by '?', and two different texts would coincide.
            encoded = StandardCharsets.UTF_8.newEncoder().encode(CharBuffer.wrap(s));
        } catch (CharacterCodingException e) {
            throw new InvalidAccessResultException("text that is not valid Unicode has no digest");
        }
        byte[] b = new byte[encoded.remaining()];
        encoded.get(b);
        digest.update((tag + Integer.toString(b.length) + ":").getBytes(StandardCharsets.US_ASCII));
        digest.update(b);
    }
}
