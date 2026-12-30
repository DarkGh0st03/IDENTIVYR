package io.identivyr.testsupport;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/** The limits on requests as the product has them, for a test whose configuration has raised them. */
public final class ProductLimits {

    private ProductLimits() {
    }

    /** From the {@code application.yml} of the program that runs. By full name of the property. */
    public static Map<String, String> read() {
        List<String> lines;
        try (var file = ProductLimits.class.getResourceAsStream("/application.yml")) {
            lines = new String(file.readAllBytes(), StandardCharsets.UTF_8).lines().toList();
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
        Map<String, String> found = new LinkedHashMap<>();
        for (String line : lines.subList(lines.indexOf("    limits:") + 1, lines.size())) {
            if (!line.startsWith("      ")) {
                break;
            }
            String[] setting = line.strip().split(": ", 2);
            if (line.strip().startsWith("#")) {
                continue;
            }
            String name = "identivyr.requests.limits." + setting[0];
            if (setting[1].startsWith("{")) {
                Arrays.stream(setting[1].substring(1, setting[1].length() - 1).split(", ")).map(v -> v.split(": "))
                        .forEach(v -> found.put(name + "." + v[0], v[1]));
            } else {
                found.put(name, setting[1]);
            }
        }
        if (found.size() != 12) {
            throw new IllegalStateException("not the twelve limits: " + found);
        }
        return found;
    }
}
