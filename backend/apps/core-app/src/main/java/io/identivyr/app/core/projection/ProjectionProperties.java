package io.identivyr.app.core.projection;

import java.time.Duration;
import java.util.Map;
import java.util.TreeMap;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.boot.context.properties.bind.Name;

/**
 * Configuration of the current-state projection (M1.4b, ADR-042 §5), under {@code identivyr.projection}.
 *
 * <p>Freshness thresholds are resolved per source, then per connector type, then the default. The
 * built-in values are <b>lab defaults</b>, chosen for the scheduled discoveries of the lab scenarios,
 * not enterprise standards: an operator sets them from the cadence at which each source is actually
 * discovered. Every threshold is bounded to [1 minute, 30 days].
 *
 * @param freshness the freshness thresholds
 * @param maxPageSize the largest page of objects or relationships one request can ask for
 * @param maxRunsPerSource how many of a source's most recent runs are listed (a presentation bound only: every
 *     conclusion rests on evidence selected from the whole history, M1.4b review R02)
 */
@ConfigurationProperties("identivyr.projection")
public record ProjectionProperties(Freshness freshness, Integer maxPageSize, Integer maxRunsPerSource) {

    static final Duration MIN_THRESHOLD = Duration.ofMinutes(1);
    static final Duration MAX_THRESHOLD = Duration.ofDays(30);

    /**
     * Lab defaults per connector type: an HR export is daily; a Kubernetes cluster changes within the
     * hour; database and directory discovery in the lab runs a few times a day.
     */
    static final Map<String, Duration> LAB_DEFAULTS = Map.of(
            "hr-csv", Duration.ofDays(1),
            "kubernetes", Duration.ofHours(1),
            "postgresql", Duration.ofHours(6),
            "active-directory", Duration.ofHours(6),
            "keycloak", Duration.ofHours(6),
            "midpoint", Duration.ofHours(6));

    static final Duration LAB_DEFAULT = Duration.ofDays(1);

    public ProjectionProperties {
        freshness = freshness == null ? new Freshness(null, null, null) : freshness;
        maxPageSize = maxPageSize == null ? 500 : maxPageSize;
        maxRunsPerSource = maxRunsPerSource == null ? 200 : maxRunsPerSource;
        if (maxPageSize < 1 || maxPageSize > 1000) {
            throw new IllegalArgumentException("identivyr.projection.max-page-size must be between 1 and 1000");
        }
        if (maxRunsPerSource < 1 || maxRunsPerSource > 1000) {
            throw new IllegalArgumentException("identivyr.projection.max-runs-per-source must be between 1 and 1000");
        }
    }

    /** The thresholds, resolved: source, then connector type, then the default. */
    public Duration threshold(String source, String connectorType) {
        Duration bySource = freshness.sources().get(source);
        if (bySource != null) {
            return bySource;
        }
        Duration byType = freshness.connectorTypes().get(connectorType);
        return byType != null ? byType : freshness.defaultThreshold();
    }

    /**
     * @param defaultThreshold the threshold for a source whose type has none ({@code default})
     * @param connectorTypes thresholds per connector type, over the lab defaults
     * @param sources thresholds per source system
     */
    public record Freshness(@Name("default") Duration defaultThreshold, Map<String, Duration> connectorTypes,
            Map<String, Duration> sources) {

        public Freshness {
            defaultThreshold = defaultThreshold == null ? LAB_DEFAULT : defaultThreshold;
            Map<String, Duration> types = new TreeMap<>(LAB_DEFAULTS);
            if (connectorTypes != null) {
                types.putAll(connectorTypes);
            }
            connectorTypes = Map.copyOf(types);
            sources = sources == null ? Map.of() : Map.copyOf(sources);
            check("default", defaultThreshold);
            connectorTypes.forEach((k, v) -> check("connector-types." + k, v));
            sources.forEach((k, v) -> check("sources." + k, v));
        }

        private static void check(String name, Duration value) {
            if (value == null || value.compareTo(MIN_THRESHOLD) < 0 || value.compareTo(MAX_THRESHOLD) > 0) {
                throw new IllegalArgumentException(
                        "identivyr.projection.freshness." + name + " must be between 1 minute and 30 days");
            }
        }
    }
}
