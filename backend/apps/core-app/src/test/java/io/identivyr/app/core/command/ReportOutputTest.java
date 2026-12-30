package io.identivyr.app.core.command;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatCode;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.io.BufferedOutputStream;
import java.io.IOException;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/** A report command never says that it wrote what the disk or the reader did not take. */
class ReportOutputTest {

    private static final byte[] DOCUMENT = "{\"name\": \"Zoë\"}".getBytes(StandardCharsets.UTF_8);

    @TempDir
    private Path directory;

    /** Standard output as the JVM builds it: a buffer, and a stream that remembers an error instead of throwing it. */
    private static void write(LimitedOutput output, byte[] document, String file) throws IOException {
        PrintStream before = System.out;
        try {
            System.setOut(new PrintStream(new BufferedOutputStream(output, 8192), false, StandardCharsets.UTF_8));
            ReportOutput.write(document, file);
        } finally {
            System.setOut(before);
        }
    }

    @Test
    @DisplayName("Standard output: the whole document and a line end, or a failure wherever the space ends")
    void standardOutput() throws IOException {
        for (byte[] document : new byte[][] {DOCUMENT, new byte[100_000]}) {
            int needed = document.length + 1;
            for (String none : new String[] {null, "", " "}) {
                LimitedOutput enough = new LimitedOutput(needed);
                write(enough, document, none);
                assertThat(enough.taken()).hasSize(needed).startsWith(document).endsWith('\n');
            }
            for (int space : new int[] {0, 1, needed / 2, needed - 1}) {
                assertThatThrownBy(() -> write(new LimitedOutput(space), document, null)).as("%s of %s bytes", space, needed)
                        .isInstanceOf(IOException.class);
            }
        }
    }

    @Test
    @DisplayName("A named file: the document alone, whatever happens to standard output, and a failure if it cannot be written")
    void namedFile() throws IOException {
        Path file = directory.resolve("report.json");
        LimitedOutput output = new LimitedOutput(0);
        assertThatCode(() -> write(output, DOCUMENT, file.toString())).doesNotThrowAnyException();
        assertThat(Files.readAllBytes(file)).isEqualTo(DOCUMENT);
        assertThatThrownBy(() -> write(new LimitedOutput(1_000), DOCUMENT, directory.resolve("absent/report.json").toString()))
                .isInstanceOf(IOException.class);
    }
}
