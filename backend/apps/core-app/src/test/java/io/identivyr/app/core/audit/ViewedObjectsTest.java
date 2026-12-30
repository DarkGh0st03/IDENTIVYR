package io.identivyr.app.core.audit;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.identivyr.evidence.Target;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.stream.IntStream;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/** The names of viewed objects in the ledger, and the file of their keys (ADR-065). */
class ViewedObjectsTest {

    private static final String KEY = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";
    private static final String OTHER = "f0e1d2c3b4a5968778695a4b3c2d1e0ff0e1d2c3b4a5968778695a4b3c2d1e0f";
    private static final String IDENTITY = "idv-identity:v1:" + "a".repeat(32);

    @TempDir
    private Path directory;

    private Path file(String content) throws IOException {
        return Files.writeString(directory.resolve("keys"), content);
    }

    private ViewedObjects keys(String... keys) throws IOException {
        return ViewedObjects.read(file(String.join("\n", keys) + "\n"));
    }

    @Test
    @DisplayName("The names are those that another program computes from the definition")
    void vectors() throws IOException {
        // Computed with Python's hmac: "idv-viewed/1/<what>\n", then every part with its length in four bytes before it.
        ViewedObjects viewed = keys(KEY);
        assertThat(viewed.object("corp-ad", "ad.user", "Zoë\0/ü"))
                .isEqualTo(new Target("observed_object", "v1.f07f7f86c441c561.cd00437d143cbfadd61f581ced622013e56d7908b5f1801931b57dbf066b6e41"));
        assertThat(viewed.identity(IDENTITY))
                .isEqualTo(new Target("observed_identity", "v1.f07f7f86c441c561.43f444591d3525c7fd6bd2ed548c58e473cd2f0b2b06a0589b27d8f6cecdae74"));
    }

    @Test
    @DisplayName("The same object has one name; another source, type or identifier, or text moved between them, has another")
    void distinct() throws IOException {
        ViewedObjects viewed = keys(KEY);
        List<Target> names = List.of(viewed.object("a", "b", "cd"), viewed.object("ab", "b", "cd"), viewed.object("a", "bc", "d"), viewed.object("ab", "c", "d"),
                viewed.object("a", "b", "CD"), viewed.object("a", "b", "cd "), viewed.object("x", "b", "cd"), viewed.object("a", "x", "cd"),
                viewed.object("a", "b", "x".repeat(512)), viewed.object("a", "b", "\uFFFD"), viewed.object("a", "b", "?"));
        assertThat(new HashSet<>(names)).hasSameSizeAs(names);
        assertThat(keys(KEY).object("a", "b", "cd")).isEqualTo(names.getFirst());
        assertThat(keys(OTHER).object("a", "b", "cd")).isNotEqualTo(names.getFirst());
        assertThat(names).allSatisfy(n -> assertThat(n.id()).matches("v1\\.[0-9a-f]{16}\\.[0-9a-f]{64}"));
    }

    @Test
    @DisplayName("A text that is not valid Unicode is refused, because two of them would have one name")
    void invalidUnicode() throws IOException {
        ViewedObjects viewed = keys(KEY);
        for (String broken : List.of("a\uD800", "a\uD801", "\uDC00a")) {
            assertThatThrownBy(() -> viewed.object("a", "b", broken)).isInstanceOf(IllegalArgumentException.class).message().doesNotContain(broken);
        }
    }

    @Test
    @DisplayName("The first key writes, and every key searches")
    void severalKeys() throws IOException {
        Target old = keys(KEY).object("a", "b", "c");
        Target now = keys(OTHER).object("a", "b", "c");
        ViewedObjects both = keys(OTHER, KEY);
        assertThat(both.object("a", "b", "c")).isEqualTo(now);
        assertThat(both.namesOfObject("a", "b", "c")).containsExactly(now, old);
        assertThat(both.prefixes()).hasSize(2).allSatisfy(p -> assertThat(p).matches("v1\\.[0-9a-f]{16}\\."));
        assertThat(now.id()).startsWith(both.prefixes().getFirst());
        assertThat(old.id()).startsWith(both.prefixes().getLast());
        assertThat(both.namesOfIdentity(IDENTITY)).containsExactly(keys(OTHER).identity(IDENTITY), keys(KEY).identity(IDENTITY),
                new Target("identity", IDENTITY));
    }

    @Test
    @DisplayName("A file that is missing or wrong is refused with its name and the line, never what is in it")
    void refused() throws IOException {
        assertThatThrownBy(() -> ViewedObjects.read(directory.resolve("none"))).isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("none").hasMessageContaining("is missing");
        for (String[] wrong : new String[][] {{"", "is empty"}, {"\n", "line 1"}, {KEY + "\n\n" + OTHER, "line 2"}, {KEY + "\n\n", "line 2"}, {KEY + "\n" + KEY, "line 2"},
                {KEY.substring(1), "line 1"}, {KEY + "0", "line 1"}, {KEY.toUpperCase(java.util.Locale.ROOT), "line 1"}, {" " + KEY, "line 1"}, {KEY + "\r\n", "line 1"},
                {KEY + "\n" + "hunter2".repeat(9) + "x", "line 2"}, {"a".repeat(64), "line 1"}, {"0123456".repeat(9) + "0", "line 1"},
                {"\uFEFF" + KEY, "line 1"}, {(KEY + "\n").repeat(9), "more than 8"}}) {
            assertThatThrownBy(() -> ViewedObjects.read(file(wrong[0]))).as(wrong[0]).isInstanceOf(IllegalStateException.class).hasNoCause()
                    .message().contains(wrong[1]).contains(directory.toString()).doesNotContain(KEY.substring(1, 20), "hunter2", "aaaa", "0123456");
        }
        assertThat(keys(KEY).prefixes()).hasSize(1);
        assertThat(ViewedObjects.read(file(KEY)).prefixes()).as("without a newline at the end").isEqualTo(keys(KEY).prefixes());
    }

    @Test
    @DisplayName("Eight keys at most")
    void eight() throws IOException {
        List<String> keys = IntStream.range(0, 9).mapToObj(i -> KEY.substring(1) + i).toList();
        Set<String> prefixes = Set.copyOf(keys(keys.subList(0, 8).toArray(String[]::new)).prefixes());
        assertThat(prefixes).hasSize(8);
        Path nine = file(String.join("\n", keys));
        assertThatThrownBy(() -> ViewedObjects.read(nine)).hasMessageContaining("more than 8");
    }
}
