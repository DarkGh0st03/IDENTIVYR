package io.identivyr.testsupport;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.regex.Pattern;

/**
 * The PostgreSQL image of the integration tests: the one the labs deploy, built from {@code
 * infra/postgresql-image} and named in {@code infra/admin-plane/built-images.env}. It is built here with the
 * Docker command line, like the labs do, once per JVM and from the build cache after the first time.
 *
 * <p>With {@code IDV_LAB_PREBUILT_IMAGES=1} (a container that cannot reach the package mirrors from a build)
 * the image must already exist and is not built.
 */
public final class PostgresTestImage {

    private static final Pattern NAME = Pattern.compile("(?m)^POSTGRESQL_IMAGE=(identivyr-[a-z0-9-]+:[a-z0-9.-]+)\\r?$");
    private static String ready;

    private PostgresTestImage() {
    }

    /** The name of the image, after building it. */
    public static synchronized String build(Path repository) {
        if (ready == null) {
            String image = name(repository);
            if ("1".equals(System.getenv("IDV_LAB_PREBUILT_IMAGES"))) {
                docker("image", "inspect", "--format", "{{.Id}}", image);
            } else {
                docker("build", "-q", "-t", image, repository.resolve("infra/postgresql-image").toString());
            }
            ready = image;
        }
        return ready;
    }

    private static String name(Path repository) {
        try {
            var matcher = NAME.matcher(Files.readString(repository.resolve("infra/admin-plane/built-images.env")));
            if (!matcher.find()) {
                throw new IllegalStateException("No POSTGRESQL_IMAGE in infra/admin-plane/built-images.env");
            }
            return matcher.group(1);
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }

    private static void docker(String... arguments) {
        var command = new ArrayList<String>();
        command.add("docker");
        command.addAll(List.of(arguments));
        try {
            Process process = new ProcessBuilder(command).redirectErrorStream(true).start();
            String output = new String(process.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
            if (process.waitFor() != 0) {
                throw new IllegalStateException(String.join(" ", command) + " failed: " + output);
            }
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new IllegalStateException(e);
        }
    }
}
