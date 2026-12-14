package io.identivyr.observation;

import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.TreeSet;
import java.util.regex.Pattern;

/**
 * Opens a discovery run: who observes what, how, and from where in the change stream.
 *
 * @param run the run's identifier
 * @param source the source system observed
 * @param instance the connector instance observing it
 * @param connectorType the connector implementation, for example {@code hr-csv}
 * @param connectorVersion the implementation's version, for provenance
 * @param mode full or incremental
 * @param fromCursor the cursor an incremental run starts after; present exactly for incremental runs
 * @param boundary the requested coverage: partitions and their types; the completion reports
 *     coverage for exactly these entries
 * @param capabilities the capabilities the connector claims to use (names of the SPI's
 *     {@code Capability}); a claim, never authority: the core checks it against its own
 *     authorization of the connector instance
 * @param startedAt when the connector started reading
 */
public record RunStart(RunId run, SourceSystemKey source, ConnectorInstanceId instance, String connectorType,
        String connectorVersion, DiscoveryMode mode, Optional<Cursor> fromCursor, CoverageBoundary boundary,
        Set<String> capabilities, Instant startedAt) {

    public static final int MAX_SCOPE = 32;
    public static final int MAX_CAPABILITIES = 16;
    static final Pattern CONNECTOR_TYPE = Pattern.compile("[a-z][a-z0-9-]{0,62}");
    static final Pattern VERSION = Pattern.compile("[0-9A-Za-z][0-9A-Za-z.+-]{0,63}");
    static final Pattern CAPABILITY = Pattern.compile("[A-Z][A-Z_]{0,39}");

    public RunStart {
        Checks.present(run, "run id");
        Checks.present(source, "source system");
        Checks.present(instance, "connector instance");
        Checks.match(connectorType, CONNECTOR_TYPE, "connector type");
        Checks.match(connectorVersion, VERSION, "connector version");
        Checks.present(mode, "discovery mode");
        Checks.present(fromCursor, "from cursor");
        Checks.present(boundary, "boundary");
        Checks.present(capabilities, "capabilities");
        Checks.present(startedAt, "started at");
        if ((mode == DiscoveryMode.INCREMENTAL) != fromCursor.isPresent()) {
            throw new InvalidObservationException("an incremental run, and only an incremental run, starts from a cursor");
        }
        if (!boundary.source().equals(source)) {
            throw new InvalidObservationException("the boundary belongs to another source system");
        }
        Checks.atMost(capabilities, MAX_CAPABILITIES, "capabilities");
        capabilities.forEach(c -> Checks.match(c, CAPABILITY, "capability"));
        capabilities = Set.copyOf(new TreeSet<>(capabilities));
    }

    /** The distinct types the run attempts, over all partitions. */
    public List<ObservedType> scope() {
        return boundary.types();
    }
}
