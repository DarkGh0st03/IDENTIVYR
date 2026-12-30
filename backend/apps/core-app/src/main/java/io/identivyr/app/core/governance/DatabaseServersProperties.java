package io.identivyr.app.core.governance;

import io.identivyr.app.core.access.SourceLoader.Bounds;
import org.springframework.boot.context.properties.ConfigurationProperties;

/**
 * The bound on the PostgreSQL servers that the declarations list in full (ADR-051 point 19), under
 * {@code identivyr.governance.database-servers}. The evaluation reads them whole, apart from the other sources. The default is a
 * <b>laboratory value</b>, like the ones of {@code identivyr.access.loading}, whose other bounds this second reading keeps.
 *
 * @param maxItems objects and relationships, all these servers together
 */
@ConfigurationProperties("identivyr.governance.database-servers")
public record DatabaseServersProperties(Integer maxItems) {

    public DatabaseServersProperties {
        maxItems = maxItems == null ? 100_000 : maxItems;
        if (maxItems < 1 || maxItems > 1_000_000) {
            throw new IllegalArgumentException("identivyr.governance.database-servers.max-items must be between 1 and 1000000");
        }
    }

    Bounds bounds(Bounds others) {
        return new Bounds(others.maxSources(), maxItems, others.maxCoverageEntries(), others.pageSize(), others.maxDuration());
    }
}
