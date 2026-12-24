package io.identivyr.app.core.access;

import io.identivyr.app.core.access.SourceLoader.Bounds;
import java.time.Duration;
import org.springframework.boot.context.properties.ConfigurationProperties;

/**
 * The bounds of a source load (M2-1, ADR-045 §5), under {@code identivyr.access.loading}. The defaults are
 * <b>laboratory values</b>, above the Medium synthetic profile (62,500 items); operational values are open (OD-14).
 *
 * @param maxSources the sources one load can name
 * @param maxItems objects and relationships, all sources of the load together
 * @param maxCoverageEntries coverage entries, all sources of the load together
 * @param pageSize items asked for per page (the projection may return fewer)
 * @param maxDuration after which the load is refused; it is checked after every read and interrupts none
 */
@ConfigurationProperties("identivyr.access.loading")
public record SourceLoadingProperties(Integer maxSources, Integer maxItems, Integer maxCoverageEntries, Integer pageSize,
        Duration maxDuration) {

    public SourceLoadingProperties {
        maxSources = maxSources == null ? 10 : maxSources;
        maxItems = maxItems == null ? 100_000 : maxItems;
        maxCoverageEntries = maxCoverageEntries == null ? 10_000 : maxCoverageEntries;
        pageSize = pageSize == null ? 500 : pageSize;
        maxDuration = maxDuration == null ? Duration.ofSeconds(60) : maxDuration;
        check("max-sources", maxSources >= 1 && maxSources <= 100, "between 1 and 100");
        check("max-items", maxItems >= 1 && maxItems <= 1_000_000, "between 1 and 1000000");
        check("max-coverage-entries", maxCoverageEntries >= 1 && maxCoverageEntries <= 100_000, "between 1 and 100000");
        check("page-size", pageSize >= 1 && pageSize <= 1000, "between 1 and 1000");
        check("max-duration", maxDuration.compareTo(Duration.ofSeconds(1)) >= 0
                && maxDuration.compareTo(Duration.ofMinutes(10)) <= 0, "between 1 second and 10 minutes");
    }

    public Bounds bounds() {
        return new Bounds(maxSources, maxItems, maxCoverageEntries, pageSize, maxDuration);
    }

    private static void check(String name, boolean valid, String range) {
        if (!valid) {
            throw new IllegalArgumentException("identivyr.access.loading." + name + " must be " + range);
        }
    }
}
