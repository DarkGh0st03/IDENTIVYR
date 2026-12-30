package io.identivyr.testsupport;

import java.io.IOException;
import java.io.OutputStream;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.util.function.IntSupplier;

/**
 * The standard streams of the process, as one command writes them. They belong to the whole JVM, where the contexts of other
 * test classes may still be running and logging. What is taken is what the command's thread writes, and every thread that
 * starts from it: a line of log that the command adds to its report is still a failure. What any other thread writes goes where
 * it went before.
 */
public final class CommandStreams {

    /** The run that a thread belongs to. A thread that outlives its run is a stranger to the next one. */
    private static final InheritableThreadLocal<Object> RUN = new InheritableThreadLocal<>();

    private CommandStreams() {
    }

    /** Runs the command and returns its status. A destination that refuses a write is, for the command, a standard stream that does. */
    public static int run(OutputStream out, OutputStream err, IntSupplier command) {
        PrintStream outBefore = System.out;
        PrintStream errBefore = System.err;
        Object runBefore = RUN.get();
        Object run = new Object();
        RUN.set(run);
        try {
            System.setOut(new PrintStream(new Split(run, out, outBefore), false, StandardCharsets.UTF_8));
            System.setErr(new PrintStream(new Split(run, err, errBefore), false, StandardCharsets.UTF_8));
            return command.getAsInt();
        } finally {
            System.setOut(outBefore);
            System.setErr(errBefore);
            RUN.set(runBefore);
        }
    }

    private static final class Split extends OutputStream {

        private final Object run;
        private final OutputStream taken;
        private final OutputStream others;

        Split(Object run, OutputStream taken, OutputStream others) {
            this.run = run;
            this.taken = taken;
            this.others = others;
        }

        private OutputStream destination() {
            return RUN.get() == run ? taken : others;
        }

        @Override
        public void write(int b) throws IOException {
            destination().write(b);
        }

        @Override
        public void write(byte[] bytes, int offset, int length) throws IOException {
            destination().write(bytes, offset, length);
        }

        @Override
        public void flush() throws IOException {
            destination().flush();
        }
    }
}
