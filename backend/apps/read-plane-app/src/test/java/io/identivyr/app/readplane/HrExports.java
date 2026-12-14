package io.identivyr.app.readplane;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.TimeUnit;

/**
 * Real HR exports for tests: the synthetic-organization generator creates a dataset, then exports
 * its HR source system ({@code generate.py export-hr}), exactly as the lab does. Python 3 is
 * required; without it the tests fail rather than skip.
 */
public final class HrExports {

    public static final Path REPOSITORY = repositoryRoot();
    private static final Path GENERATOR = REPOSITORY.resolve("tools/synthetic-org/generate.py");

    private HrExports() {
    }

    /**
     * Generates a dataset in {@code work/dataset} and exports its HR files to {@code work/hr}.
     *
     * @return the HR export directory (two read-only CSV files, no ground truth)
     */
    public static Path export(Path work, int seed) throws IOException, InterruptedException {
        Path dataset = work.resolve("dataset");
        Path hr = work.resolve("hr");
        python("generate", "--seed", Integer.toString(seed), "--output", dataset.toString());
        python("export-hr", dataset.toString(), "--output", hr.toString());
        return hr;
    }

    private static void python(String... arguments) throws IOException, InterruptedException {
        List<String> command = new ArrayList<>();
        command.add(System.getProperty("os.name").startsWith("Windows") ? "python" : "python3");
        command.add("-I");
        command.add("-B");
        command.add(GENERATOR.toString());
        command.addAll(List.of(arguments));
        Process process = new ProcessBuilder(command).redirectErrorStream(true).start();
        String output = new String(process.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
        if (!process.waitFor(2, TimeUnit.MINUTES) || process.exitValue() != 0) {
            process.destroyForcibly();
            throw new IllegalStateException("generator failed: " + output);
        }
    }

    private static Path repositoryRoot() {
        Path dir = Path.of("").toAbsolutePath();
        while (dir != null && !Files.isRegularFile(dir.resolve("tools/synthetic-org/generate.py"))) {
            dir = dir.getParent();
        }
        if (dir == null) {
            throw new IllegalStateException("repository root not found");
        }
        return dir;
    }
}
