package io.identivyr.app.core.remediation;

import static org.assertj.core.api.Assertions.assertThat;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.stream.Stream;
import org.junit.jupiter.api.Test;

/**
 * The cluster's own answers must not reach our evaluators, which they are used to check (ADR-054, amendment of M2-R-33).
 * The architecture tests exclude it in the code; this excludes the other way, a query on the tables of V10.
 */
class VerificationIsolationTest {

    @Test
    void onlyTheRemediationStoreReadsItsTables() throws IOException {
        Path sources = Path.of("src/main/java");
        try (Stream<Path> files = Files.walk(sources)) {
            List<String> readers = files.filter(f -> f.toString().endsWith(".java")).filter(f -> {
                try {
                    return Files.readString(f).matches("(?s).*\\bremediation(_event|_access_review)\\b.*|.*(FROM|JOIN|INTO|UPDATE)\\s+(identivyr\\.)?remediation\\b.*");
                } catch (IOException e) {
                    throw new UncheckedIOException(e);
                }
            }).map(f -> f.getFileName().toString()).toList();
            assertThat(readers).containsExactly("JdbcRemediationStore.java");
        }
    }
}
