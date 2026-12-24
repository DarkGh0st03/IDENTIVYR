package io.identivyr.testsupport;

import java.io.BufferedInputStream;
import java.io.ByteArrayOutputStream;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.EOFException;
import java.io.IOException;
import java.io.InputStream;
import java.io.PrintStream;
import java.lang.reflect.Constructor;
import java.lang.reflect.Method;
import java.net.URISyntaxException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;

/**
 * Runs many {@code keytool} commands in one child JVM instead of starting a JVM for each. A test PKI needs
 * six commands per certificate, and starting {@code keytool} costs far more than its work: about 0.4 s
 * against 0.02 s.
 *
 * <p>The commands, the code that runs them and their exit status are those of the {@code keytool}
 * executable: the child calls the class that the executable starts. That class is internal to the JDK, so
 * the child alone opens its package; the test JVM keeps the flags it has. If a JDK update moves the class,
 * the first command fails with the child's error: nothing is skipped.
 *
 * <p>Arguments, passwords included, travel over the child's standard input, not its command line. The child
 * ends when that input closes, at the latest with the JVM that started it.
 */
final class KeytoolWorker {

    private static final String PACKAGE = "sun.security.tools.keytool";
    private static final int TIMEOUT_SECONDS = 60;
    private static KeytoolWorker shared;

    private final Process process;
    private final DataOutputStream requests;
    private final DataInputStream answers;

    private KeytoolWorker() throws IOException {
        process = new ProcessBuilder(Path.of(System.getProperty("java.home"), "bin", "java").toString(),
                "-XX:TieredStopAtLevel=1", "-XX:+UseSerialGC", "--add-opens", "java.base/" + PACKAGE + "=ALL-UNNAMED",
                "-cp", classPath(), KeytoolWorker.class.getName())
                .redirectError(ProcessBuilder.Redirect.INHERIT).start();
        requests = new DataOutputStream(process.getOutputStream());
        answers = new DataInputStream(new BufferedInputStream(process.getInputStream()));
    }

    /** Runs one command; fails unless {@code keytool} exits with 0. */
    static synchronized void run(String... args) throws IOException {
        if (shared == null || !shared.process.isAlive()) {
            shared = new KeytoolWorker();
        }
        shared.execute(args);
    }

    private void execute(String[] args) throws IOException {
        requests.writeInt(args.length);
        for (String arg : args) {
            requests.writeUTF(arg);
        }
        requests.flush();
        CompletableFuture<Answer> answer = new CompletableFuture<>();
        Thread.ofVirtual().start(() -> {
            try {
                answer.complete(new Answer(answers.readInt(), answers.readUTF()));
            } catch (IOException e) {
                answer.completeExceptionally(e);
            }
        });
        try {
            Answer result = answer.get(TIMEOUT_SECONDS, TimeUnit.SECONDS);
            if (result.status() != 0) {
                throw new IOException("keytool " + args[0] + " failed: " + result.output());
            }
        } catch (ExecutionException | TimeoutException e) {
            process.destroyForcibly();
            throw new IOException("keytool " + args[0] + " gave no answer", e);
        } catch (InterruptedException e) {
            process.destroyForcibly();
            Thread.currentThread().interrupt();
            throw new IOException("keytool interrupted", e);
        }
    }

    private static String classPath() throws IOException {
        try {
            return Path.of(KeytoolWorker.class.getProtectionDomain().getCodeSource().getLocation().toURI()).toString();
        } catch (URISyntaxException e) {
            throw new IOException(e);
        }
    }

    private record Answer(int status, String output) { }

    /** The child: reads commands from standard input until it closes. */
    public static void main(String[] ignored) throws Exception {
        Class<?> keytool = Class.forName(PACKAGE + ".Main");
        Constructor<?> constructor = keytool.getDeclaredConstructor();
        constructor.setAccessible(true);
        Method run = keytool.getMethod("run", String[].class, PrintStream.class);
        var in = new DataInputStream(new BufferedInputStream(System.in));
        var out = new DataOutputStream(System.out);
        // keytool finds its standard input closed, so a prompt cannot take the next command for its answer.
        System.setIn(InputStream.nullInputStream());
        // Only answers may reach the pipe: whatever keytool prints on its own goes to standard error.
        System.setOut(System.err);
        while (true) {
            String[] args;
            try {
                args = new String[in.readInt()];
            } catch (EOFException e) {
                return;
            }
            for (int i = 0; i < args.length; i++) {
                args[i] = in.readUTF();
            }
            var output = new ByteArrayOutputStream();
            int status;
            try (var print = new PrintStream(output, true, StandardCharsets.UTF_8)) {
                status = (int) run.invoke(constructor.newInstance(), args, print);
            }
            out.writeInt(status);
            out.writeUTF(output.toString(StandardCharsets.UTF_8));
            out.flush();
        }
    }
}
