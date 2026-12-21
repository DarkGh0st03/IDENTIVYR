package io.identivyr.identity;

import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.RecordComponent;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Collection;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.SortedSet;
import java.util.UUID;

/**
 * An unambiguous canonical encoding fed into SHA-256, for the result digests (R05): every value is
 * tagged and length-prefixed, so no field boundary can be forged by content. Records are encoded component
 * by component; lists in order; unordered sets and maps sorted by the encoding of their elements, so that
 * neither iteration order nor hash seeds can change a digest.
 */
final class Canonical {

    private final MessageDigest digest;

    Canonical(String domain) {
        try {
            digest = MessageDigest.getInstance("SHA-256");
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 unavailable", e);
        }
        bytes('D', domain.getBytes(StandardCharsets.UTF_8));
    }

    Canonical value(Object v) {
        digest.update(encode(v));
        return this;
    }

    /**
     * Feeds a list element by element, running {@code checkpoint} every {@code 1 << 8} elements: the
     * digest of a large result is never built as one encoding, and the time bound is checked while it is
     * computed. Encoding: a {@code Q} frame holding the element count, then each element's encoding
     * (self-delimiting); distinct from {@link #value(Object)}'s {@code L} frame.
     */
    Canonical sequence(List<?> items, Runnable checkpoint) {
        bytes('Q', Integer.toString(items.size()).getBytes(StandardCharsets.UTF_8));
        int i = 0;
        for (Object x : items) {
            if ((i++ & 255) == 0) {
                checkpoint.run();
            }
            digest.update(encode(x));
        }
        return this;
    }

    String hex() {
        return HexFormat.of().formatHex(digest.digest());
    }

    private void bytes(char tag, byte[] b) {
        digest.update(frame(tag, b));
    }

    static byte[] encode(Object v) {
        if (v == null) {
            return frame('N', new byte[0]);
        }
        if (v instanceof String s) {
            return frame('S', s.getBytes(StandardCharsets.UTF_8));
        }
        if (v instanceof Boolean || v instanceof Integer || v instanceof Long) {
            return frame('I', v.toString().getBytes(StandardCharsets.UTF_8));
        }
        if (v instanceof Enum<?> e) {
            return frame('E', (e.getDeclaringClass().getSimpleName() + "." + e.name()).getBytes(StandardCharsets.UTF_8));
        }
        if (v instanceof Instant || v instanceof Duration || v instanceof UUID) {
            return frame('T', v.toString().getBytes(StandardCharsets.UTF_8));
        }
        if (v instanceof Optional<?> o) {
            return frame('O', encode(o.orElse(null)));
        }
        if (v instanceof Record r) {
            List<byte[]> parts = new ArrayList<>();
            parts.add(encode(r.getClass().getSimpleName()));
            for (RecordComponent c : r.getClass().getRecordComponents()) {
                try {
                    parts.add(encode(c.getAccessor().invoke(r)));
                } catch (IllegalAccessException | InvocationTargetException e) {
                    throw new IllegalStateException("cannot encode " + r.getClass().getSimpleName(), e);
                }
            }
            return frame('R', concat(parts));
        }
        if (v instanceof List<?> l) {
            List<byte[]> parts = new ArrayList<>();
            l.forEach(x -> parts.add(encode(x)));
            return frame('L', concat(parts));
        }
        if (v instanceof Collection<?> c) {
            List<byte[]> parts = new ArrayList<>();
            c.forEach(x -> parts.add(encode(x)));
            if (!(c instanceof SortedSet<?>) && !(c instanceof java.util.EnumSet<?>)) {
                parts.sort(java.util.Arrays::compare);
            }
            return frame('C', concat(parts));
        }
        if (v instanceof Map<?, ?> m) {
            List<byte[]> parts = new ArrayList<>();
            m.forEach((k, x) -> parts.add(concat(List.of(encode(k), encode(x)))));
            parts.sort(java.util.Arrays::compare);
            return frame('M', concat(parts));
        }
        throw new IllegalArgumentException("no canonical encoding for " + v.getClass().getName());
    }

    private static byte[] frame(char tag, byte[] body) {
        byte[] out = new byte[5 + body.length];
        out[0] = (byte) tag;
        out[1] = (byte) (body.length >>> 24);
        out[2] = (byte) (body.length >>> 16);
        out[3] = (byte) (body.length >>> 8);
        out[4] = (byte) body.length;
        System.arraycopy(body, 0, out, 5, body.length);
        return out;
    }

    private static byte[] concat(List<byte[]> parts) {
        int n = 0;
        for (byte[] p : parts) {
            n += p.length;
        }
        byte[] out = new byte[n];
        int i = 0;
        for (byte[] p : parts) {
            System.arraycopy(p, 0, out, i, p.length);
            i += p.length;
        }
        return out;
    }
}
