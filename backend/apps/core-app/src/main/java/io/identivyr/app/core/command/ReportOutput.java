package io.identivyr.app.core.command;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;

/** Where a report command writes its document: the file that its environment variable names, or standard output. */
public final class ReportOutput {

    private ReportOutput() {
    }

    /**
     * Returns only if the whole document was written. A file that a failed write leaves behind is not a report.
     *
     * @param file the value of the variable of the command; null or blank for standard output
     */
    public static void write(byte[] document, String file) throws IOException {
        if (file != null && !file.isBlank()) {
            Files.write(Path.of(file), document);
            return;
        }
        System.out.write(document);
        System.out.write('\n');
        // A PrintStream does not throw: a full disk or a closed pipe is known only by asking. The question also flushes.
        if (System.out.checkError()) {
            throw new IOException("standard output did not take the whole report");
        }
    }
}
