package io.identivyr.identity;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatIllegalArgumentException;

import java.io.ByteArrayOutputStream;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collection;
import java.util.HashMap;
import java.util.HexFormat;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Random;
import java.util.SortedSet;
import java.util.TreeSet;
import java.util.UUID;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/** The encoding under every digest of an evaluation, compared with one written to be read and not to be fast. */
class CanonicalTest {

    private enum Letter {
        A, B
    }

    private record Pair(Object left, Object right) {
    }

    private record Alone(Object left) {
    }

    /** A tag, the length of the body in four bytes, the body. */
    private static byte[] plain(Object v) {
        return switch (v) {
            case null -> frame('N');
            case String s -> frame('S', text(s));
            case Boolean b -> frame('I', text("" + b));
            case Number n -> frame('I', text("" + n));
            case Letter e -> frame('E', text("Letter." + e));
            case Instant t -> frame('T', text("" + t));
            case Duration d -> frame('T', text("" + d));
            case UUID u -> frame('T', text("" + u));
            case Optional<?> o -> frame('O', plain(o.orElse(null)));
            case Pair p -> frame('R', plain("Pair"), plain(p.left()), plain(p.right()));
            case Alone a -> frame('R', plain("Alone"), plain(a.left()));
            case List<?> l -> frame('L', l.stream().map(CanonicalTest::plain).toArray(byte[][]::new));
            case SortedSet<?> s -> frame('C', s.stream().map(CanonicalTest::plain).toArray(byte[][]::new));
            case Collection<?> c -> frame('C', c.stream().map(CanonicalTest::plain).sorted(Arrays::compare).toArray(byte[][]::new));
            case Map<?, ?> m -> frame('M', m.entrySet().stream().map(e -> join(plain(e.getKey()), plain(e.getValue()))).sorted(Arrays::compare).toArray(byte[][]::new));
            default -> throw new IllegalArgumentException();
        };
    }

    private static byte[] text(String s) {
        return s.getBytes(StandardCharsets.UTF_8);
    }

    private static byte[] join(byte[]... parts) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        Arrays.stream(parts).forEach(out::writeBytes);
        return out.toByteArray();
    }

    private static byte[] frame(char tag, byte[]... parts) {
        byte[] body = join(parts);
        return ByteBuffer.allocate(5 + body.length).put((byte) tag).putInt(body.length).put(body).array();
    }

    private static Object any(Random r, int depth) {
        int n = r.nextInt(depth > 0 ? 15 : 8);
        return switch (n) {
            case 0 -> null;
            case 1 -> "é".repeat(r.nextInt(200));
            case 2 -> r.nextBoolean();
            case 3 -> r.nextInt();
            case 4 -> r.nextLong();
            case 5 -> Letter.values()[r.nextInt(2)];
            case 6 -> r.nextBoolean() ? Instant.ofEpochSecond(r.nextInt(), r.nextInt(1_000_000_000)) : Duration.ofMillis(r.nextInt());
            case 7 -> new UUID(r.nextLong(), r.nextLong());
            case 8 -> Optional.ofNullable(any(r, depth - 1));
            case 9 -> new Pair(any(r, depth - 1), any(r, depth - 1));
            case 10 -> new Alone(any(r, depth - 1));
            case 11 -> some(r, depth);
            case 12 -> new LinkedHashSet<>(some(r, depth));
            case 13 -> new TreeSet<>(some(r, 1).stream().map(String::valueOf).toList());
            default -> {
                Map<Object, Object> m = new HashMap<>();
                some(r, depth).forEach(k -> m.put(k, any(r, depth - 1)));
                yield m;
            }
        };
    }

    private static List<Object> some(Random r, int depth) {
        List<Object> out = new ArrayList<>();
        for (int i = r.nextInt(5); i > 0; i--) {
            out.add(any(r, depth - 1));
        }
        return out;
    }

    @Test
    @DisplayName("Every value has the bytes of the plain encoding, and a digest is the one of those bytes")
    void sameBytes() throws Exception {
        for (int seed = 0; seed < 3_000; seed++) {
            Random r = new Random(seed);
            Object a = any(r, 4);
            List<Object> b = some(r, 3);
            assertThat(Canonical.encode(a)).as("seed " + seed).isEqualTo(plain(a));
            MessageDigest sha = MessageDigest.getInstance("SHA-256");
            sha.update(frame('D', text("test/1")));
            sha.update(plain(a));
            sha.update(frame('Q', text("" + b.size())));
            b.forEach(x -> sha.update(plain(x)));
            assertThat(new Canonical("test/1").value(a).sequence(b, () -> { }).hex()).isEqualTo(HexFormat.of().formatHex(sha.digest()));
        }
        assertThatIllegalArgumentException().isThrownBy(() -> Canonical.encode(new Object()));
    }
}
