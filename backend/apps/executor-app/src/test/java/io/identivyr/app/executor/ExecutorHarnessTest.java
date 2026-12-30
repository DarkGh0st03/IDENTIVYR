package io.identivyr.app.executor;

import static org.assertj.core.api.Assertions.assertThat;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Properties;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.stream.IntStream;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class ExecutorHarnessTest {

    @TempDir
    private Path directory;

    /** The harness writes the file at every start: a process that was started just before may be reading it. */
    @Test
    @DisplayName("Whoever reads the configuration while it is written again finds all of it")
    void theConfigurationIsNeverSeenInPart() throws Exception {
        Properties configuration = new Properties();
        IntStream.range(0, 20).forEach(i -> configuration.setProperty("name." + i, "value " + i));
        Path file = directory.resolve("executor.properties");
        ExecutorHarness.store(configuration, file);
        AtomicBoolean enough = new AtomicBoolean();
        Thread writer = Thread.ofPlatform().start(() -> {
            try {
                while (!enough.get()) {
                    ExecutorHarness.store(configuration, file);
                }
            } catch (IOException e) {
                throw new UncheckedIOException(e);
            }
        });
        int inPart = 0;
        try {
            for (int i = 0; i < 5_000; i++) {
                Properties read = new Properties();
                try (var in = Files.newBufferedReader(file)) {
                    read.load(in);
                }
                inPart += read.equals(configuration) ? 0 : 1;
            }
            assertThat(writer.isAlive()).isTrue();
        } finally {
            enough.set(true);
            writer.join();
        }
        assertThat(inPart).as("of 5,000 readings").isZero();
        try (var files = Files.list(directory)) {
            assertThat(files.toList()).isEqualTo(List.of(file));
        }
    }
}
