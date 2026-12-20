package io.identivyr.app.core.identity;

import static org.assertj.core.api.Assertions.assertThat;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Locale;
import java.util.regex.Pattern;
import java.util.stream.Stream;
import org.junit.jupiter.api.Test;

/**
 * M1.4c §11.1: correlation reads only the projection and its configuration. No production class or resource of
 * the core or of the {@code identity} module names the laboratory's ground truth (its files, its owner mapping or
 * its seeded identity cases), so the ground truth cannot reach the evaluation it is used to judge.
 */
class GroundTruthSeparationTest {

    static final Pattern GROUND_TRUTH = Pattern.compile(
            "ground.?truth|account_owners|identity_cases|evaluation\\.json|synthetic-org", Pattern.CASE_INSENSITIVE);

    @Test
    void noProductionSourceOrResourceNamesTheGroundTruth() throws IOException {
        // Surefire runs with the module directory (apps/core-app) as the working directory.
        List<Path> roots = List.of(Path.of("src", "main"), Path.of("..", "..", "modules", "identity", "src", "main"));
        for (Path root : roots) {
            assertThat(root).as("production tree " + root).isDirectory();
            try (Stream<Path> files = Files.walk(root)) {
                List<String> offending = files.filter(Files::isRegularFile)
                        .filter(f -> GROUND_TRUTH.matcher(f.getFileName().toString()).find() || GROUND_TRUTH.matcher(
                                read(f)).find())
                        .map(Path::toString).toList();
                assertThat(offending).as("ground-truth names in " + root).isEmpty();
            }
        }
    }

    @Test
    void thePatternRecognisesTheLaboratoryNames() {
        for (String name : List.of("dataset/ground-truth.json", "account_owners", "identity_cases",
                "evaluation.json", "GROUND_TRUTH", "tools/synthetic-org")) {
            assertThat(GROUND_TRUTH.matcher(name.toLowerCase(Locale.ROOT)).find()).as(name).isTrue();
        }
    }

    private static String read(Path f) {
        try {
            return new String(Files.readAllBytes(f), StandardCharsets.ISO_8859_1);
        } catch (IOException e) {
            throw new IllegalStateException(e);
        }
    }
}
