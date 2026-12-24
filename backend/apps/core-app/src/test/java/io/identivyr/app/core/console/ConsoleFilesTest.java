package io.identivyr.app.core.console;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class ConsoleFilesTest {

    @TempDir
    Path directory;

    @BeforeEach
    void build() throws IOException {
        write("index.html", "<html><script src=\"main-ABCDEFGH.js\"></script><script>alert(1)</script></html>");
        write("main-ABCDEFGH.js", "1");
        write("media/icon.svg", "<svg/>");
    }

    private void write(String name, String content) throws IOException {
        Path file = directory.resolve(name);
        Files.createDirectories(file.getParent());
        Files.writeString(file, content);
    }

    @Test
    void readsABuild() throws IOException {
        ConsoleFiles read = ConsoleFiles.read(directory);
        assertThat(read.files()).containsOnlyKeys("/index.html", "/main-ABCDEFGH.js", "/media/icon.svg");
        assertThat(read.files().get("/main-ABCDEFGH.js").unchanging()).isTrue();
        assertThat(read.files().get("/index.html").unchanging()).isFalse();
        // printf 'alert(1)' | openssl dgst -sha256 -binary | base64
        assertThat(read.scripts()).containsExactly("'sha256-bhHHL3z2vDgxUt0W3dWQOrprscmda2Y5pLsLg4GF+pI='");
    }

    @Test
    void refusesWhatIsNotAProductionBuild() throws IOException {
        write("main-ABCDEFGH.js", "1\n//# sourceMappingURL=main.js.map");
        refused("names a source map");
        write("main-ABCDEFGH.js", "1");
        for (String name : new String[] {"main-ABCDEFGH.js.map", "main.ts", ".env", "proxy.conf.json"}) {
            write(name, "{}");
            refused("it contains /" + name);
            Files.delete(directory.resolve(name));
        }
        Path outside = Files.createTempFile("outside", ".js");
        Files.createSymbolicLink(directory.resolve("link.js"), outside);
        refused("it contains /link.js");
        Files.delete(directory.resolve("link.js"));
        Files.delete(outside);
        Files.delete(directory.resolve("index.html"));
        refused("has no index.html");
    }

    private void refused(String text) {
        assertThatThrownBy(() -> ConsoleFiles.read(directory)).isInstanceOf(IllegalStateException.class).hasMessageContaining(text);
    }
}
