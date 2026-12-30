package io.identivyr.identity;

import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.lang.reflect.RecordComponent;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Duration;
import java.time.Instant;
import java.util.Arrays;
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

    /** The components of a record type, looked up once. */
    private static final ClassValue<Method[]> COMPONENTS = new ClassValue<>() {
        @Override
        protected Method[] computeValue(Class<?> type) {
            return Arrays.stream(type.getRecordComponents()).map(RecordComponent::getAccessor).toArray(Method[]::new);
        }
    };

    private final MessageDigest digest;
    private final Buffer buffer = new Buffer();

    Canonical(String domain) {
        try {
            digest = MessageDigest.getInstance("SHA-256");
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 unavailable", e);
        }
        bytes('D', domain.getBytes(StandardCharsets.UTF_8));
    }

    Canonical value(Object v) {
        feed(v);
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
            feed(x);
        }
        return this;
    }

    String hex() {
        return HexFormat.of().formatHex(digest.digest());
    }

    private void bytes(char tag, byte[] b) {
        buffer.length = 0;
        buffer.frame(tag, b);
        digest.update(buffer.bytes, 0, buffer.length);
    }

    private void feed(Object v) {
        buffer.length = 0;
        write(v, buffer);
        digest.update(buffer.bytes, 0, buffer.length);
    }

    static byte[] encode(Object v) {
        Buffer out = new Buffer();
        write(v, out);
        return Arrays.copyOf(out.bytes, out.length);
    }

    /** Appends the frame of {@code v}: a tag, the length of the body in four bytes, the body. Nested values are written in place. */
    private static void write(Object v, Buffer out) {
        switch (v) {
            case null -> out.frame('N', new byte[0]);
            case String s -> out.frame('S', s.getBytes(StandardCharsets.UTF_8));
            case Boolean b -> out.frame('I', b.toString().getBytes(StandardCharsets.UTF_8));
            case Integer i -> out.frame('I', i.toString().getBytes(StandardCharsets.UTF_8));
            case Long l -> out.frame('I', l.toString().getBytes(StandardCharsets.UTF_8));
            case Enum<?> e -> out.frame('E', (e.getDeclaringClass().getSimpleName() + "." + e.name()).getBytes(StandardCharsets.UTF_8));
            case Instant t -> out.frame('T', t.toString().getBytes(StandardCharsets.UTF_8));
            case Duration d -> out.frame('T', d.toString().getBytes(StandardCharsets.UTF_8));
            case UUID u -> out.frame('T', u.toString().getBytes(StandardCharsets.UTF_8));
            case Optional<?> o -> {
                int start = out.open('O');
                write(o.orElse(null), out);
                out.close(start);
            }
            case Record r -> {
                int start = out.open('R');
                write(r.getClass().getSimpleName(), out);
                for (Method c : COMPONENTS.get(r.getClass())) {
                    try {
                        write(c.invoke(r), out);
                    } catch (IllegalAccessException | InvocationTargetException e) {
                        throw new IllegalStateException("cannot encode " + r.getClass().getSimpleName(), e);
                    }
                }
                out.close(start);
            }
            case List<?> l -> {
                int start = out.open('L');
                l.forEach(x -> write(x, out));
                out.close(start);
            }
            case Collection<?> c -> {
                int start = out.open('C');
                if (c instanceof SortedSet<?> || c instanceof java.util.EnumSet<?>) {
                    c.forEach(x -> write(x, out));
                } else {
                    c.stream().map(Canonical::encode).sorted(Arrays::compare).forEach(out::append);
                }
                out.close(start);
            }
            case Map<?, ?> m -> {
                int start = out.open('M');
                m.entrySet().stream().map(e -> {
                    Buffer entry = new Buffer();
                    write(e.getKey(), entry);
                    write(e.getValue(), entry);
                    return Arrays.copyOf(entry.bytes, entry.length);
                }).sorted(Arrays::compare).forEach(out::append);
                out.close(start);
            }
            default -> throw new IllegalArgumentException("no canonical encoding for " + v.getClass().getName());
        }
    }

    /** The bytes written so far, in an array that grows. */
    private static final class Buffer {

        private byte[] bytes = new byte[256];
        private int length;

        private void room(int more) {
            if (bytes.length - length < more) {
                bytes = Arrays.copyOf(bytes, Math.max(Math.addExact(length, more), (int) Math.min(Integer.MAX_VALUE - 8, 2L * bytes.length)));
            }
        }

        void append(byte[] b) {
            room(b.length);
            System.arraycopy(b, 0, bytes, length, b.length);
            length += b.length;
        }

        void frame(char tag, byte[] body) {
            int start = open(tag);
            append(body);
            close(start);
        }

        /** Begins a frame; its length is written when it is closed. */
        int open(char tag) {
            room(5);
            bytes[length] = (byte) tag;
            length += 5;
            return length;
        }

        void close(int start) {
            int n = length - start;
            bytes[start - 4] = (byte) (n >>> 24);
            bytes[start - 3] = (byte) (n >>> 16);
            bytes[start - 2] = (byte) (n >>> 8);
            bytes[start - 1] = (byte) n;
        }
    }
}
