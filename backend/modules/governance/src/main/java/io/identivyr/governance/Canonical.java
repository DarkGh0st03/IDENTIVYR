package io.identivyr.governance;

import io.identivyr.access.EntityRef;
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
 * An unambiguous encoding fed into SHA-256, as in {@code access}: every value is tagged and carries its length,
 * and every digest starts with its domain, so no content can imitate a field boundary or another digest.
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

    Canonical value(Object v) {
        if (v == null) {
            text('N', "");
        } else {
            text('V', v.toString());
        }
        return this;
    }

    Canonical ref(EntityRef ref) {
        return ref == null ? value(null) : values(List.of(ref.source(), ref.type(), ref.nativeId()));
    }

    Canonical values(Collection<?> values) {
        text('L', Integer.toString(values.size()));
        values.forEach(this::value);
        return this;
    }

    /** A generic document of maps, lists and scalars. The order of a list counts, the order of a map does not. */
    Canonical tree(Object node) {
        if (node instanceof Map<?, ?> map) {
            text('M', Integer.toString(map.size()));
            Map<String, Object> sorted = new TreeMap<>();
            map.forEach((k, v) -> sorted.put((String) k, v));
            sorted.forEach((k, v) -> value(k).tree(v));
        } else if (node instanceof List<?> list) {
            text('L', Integer.toString(list.size()));
            list.forEach(this::tree);
        } else {
            value(node);
        }
        return this;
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
            throw new IllegalArgumentException("text that is not valid Unicode has no digest");
        }
        byte[] b = new byte[encoded.remaining()];
        encoded.get(b);
        digest.update((tag + Integer.toString(b.length) + ":").getBytes(StandardCharsets.US_ASCII));
        digest.update(b);
    }
}
