package io.identivyr.testsupport;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.io.PrintStream;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.function.ToIntFunction;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

class CommandStreamsTest {

    private final PrintStream outOfTheProcess = System.out;
    private final PrintStream errOfTheProcess = System.err;
    private final ByteArrayOutputStream elsewhere = new ByteArrayOutputStream();
    private final PrintStream before = new PrintStream(elsewhere, true);
    private final ByteArrayOutputStream out = new ByteArrayOutputStream();
    private final ByteArrayOutputStream err = new ByteArrayOutputStream();

    @BeforeEach
    void replace() {
        System.setOut(before);
        System.setErr(before);
    }

    @AfterEach
    void restore() {
        System.setOut(outOfTheProcess);
        System.setErr(errOfTheProcess);
    }

    @Test
    @DisplayName("The log of a thread that was there before is not what the command wrote")
    void anotherThread() throws Exception {
        try (ExecutorService other = Executors.newSingleThreadExecutor()) {
            other.submit(() -> { }).get();
            int status = CommandStreams.run(out, err, () -> {
                System.out.print("{");
                try {
                    other.submit(() -> {
                        System.out.print("log ");
                        System.err.print("trace");
                    }).get();
                } catch (Exception e) {
                    throw new IllegalStateException(e);
                }
                System.out.print("}");
                System.err.print("said");
                return 3;
            });
            assertThat(status).isEqualTo(3);
        }
        assertThat(out).hasToString("{}");
        assertThat(err).hasToString("said");
        assertThat(elsewhere).hasToString("log trace");
    }

    @Test
    @DisplayName("What a thread of the command writes is taken, and in the next run that thread is a stranger")
    void aThreadOfTheCommand() throws Exception {
        try (ExecutorService own = Executors.newSingleThreadExecutor()) {
            ToIntFunction<String> print = text -> {
                try {
                    own.submit(() -> System.out.print(text)).get();
                } catch (Exception e) {
                    throw new IllegalStateException(e);
                }
                return 0;
            };
            CommandStreams.run(out, err, () -> print.applyAsInt("first"));
            assertThat(out).hasToString("first");
            CommandStreams.run(out, err, () -> print.applyAsInt("second"));
            assertThat(out).hasToString("first");
            assertThat(elsewhere).hasToString("second");
        }
    }

    @Test
    @DisplayName("A destination that is full is an error of the stream, and a failed command gives the streams back")
    void fullAndFailed() throws Exception {
        OutputStream full = new OutputStream() {
            @Override
            public void write(int b) throws IOException {
                throw new IOException("full");
            }
        };
        CommandStreams.run(full, err, () -> {
            assertThat(System.out.checkError()).isFalse();
            System.out.print("x");
            assertThat(System.out.checkError()).isTrue();
            return 1;
        });
        assertThatThrownBy(() -> CommandStreams.run(out, err, () -> {
            throw new IllegalStateException("failed");
        })).hasMessage("failed");
        assertThat(System.out).isSameAs(before);
        assertThat(System.err).isSameAs(before);
        Thread later = new Thread(() -> System.out.print("later"));
        later.start();
        later.join();
        assertThat(elsewhere).hasToString("later");
    }
}
