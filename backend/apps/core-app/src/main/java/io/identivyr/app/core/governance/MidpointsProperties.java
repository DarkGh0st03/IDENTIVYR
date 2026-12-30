package io.identivyr.app.core.governance;

import io.identivyr.app.core.access.SourceLoader.Bounds;
import org.springframework.boot.context.properties.ConfigurationProperties;

/**
 * The bound on the midPoints that the declarations entrust groups to (ADR-051 point 23), under
 * {@code identivyr.governance.midpoints}. The evaluation reads them whole, apart from the other sources. The default is a
 * <b>laboratory value</b>, like the ones of {@code identivyr.access.loading}, whose other bounds this reading keeps.
 *
 * @param maxItems objects and relationships, all these midPoints together: about fifteen for each person with three roles
 */
@ConfigurationProperties("identivyr.governance.midpoints")
public record MidpointsProperties(Integer maxItems) {

    public MidpointsProperties {
        maxItems = maxItems == null ? 300_000 : maxItems;
        if (maxItems < 1 || maxItems > 1_000_000) {
            throw new IllegalArgumentException("identivyr.governance.midpoints.max-items must be between 1 and 1000000");
        }
    }

    Bounds bounds(Bounds others) {
        return new Bounds(others.maxSources(), maxItems, others.maxCoverageEntries(), others.pageSize(), others.maxDuration());
    }
}
