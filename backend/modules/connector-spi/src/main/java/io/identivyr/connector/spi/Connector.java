package io.identivyr.connector.spi;

import io.identivyr.observation.CoverageBoundary;
import io.identivyr.observation.Cursor;
import io.identivyr.observation.ObjectType;
import io.identivyr.observation.ObservedType;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * A read-only connector to one source system (SPI version 1).
 *
 * <p>Contract, checked by {@link ConnectorConformance}:
 *
 * <ul>
 *   <li>It only reads. There is no write operation in this interface, and a connector's target
 *       identity must have no write privilege (verified per target, for example E-02a).
 *   <li>Every {@link Capability} is declared; an unsupported capability is declared as such and its
 *       operation fails with {@link io.identivyr.observation.ErrorClass#UNSUPPORTED}. Nothing is
 *       simulated (an unsupported incremental discovery never returns "no changes").
 *   <li>Discovery emits only the declared types, and for objects only the declared attributes, all
 *       in the configured source system. Secret values are never emitted.
 *   <li>Every observation names a partition of the declared {@link #boundary() boundary} that covers
 *       its type, and the result reports coverage for exactly the boundary's partitions and types,
 *       each with the consistency the connector can show for it. A failure that stops discovery
 *       is thrown as a classified {@link ConnectorException}; a record that cannot be read is
 *       rejected and reported as a problem, and the coverage of its type is partial.
 * </ul>
 */
public interface Connector {

    ConnectorDescriptor descriptor();

    CapabilityDeclaration capabilities();

    /**
     * What this instance is configured to observe: its source system, partitions and their types.
     * Every run requests exactly this boundary; the core authorizes it against its own policy for the
     * connector instance, never on the connector's word.
     */
    CoverageBoundary boundary();

    /** The distinct types of the boundary. */
    default List<ObservedType> scope() {
        return boundary().types();
    }

    /** For each object type in scope, the attributes it may emit. */
    Map<ObjectType, Set<String>> attributes();

    /** Checks that the source is reachable and readable. Never throws. */
    HealthReport health();

    /** Enumerates the whole scope. */
    DiscoveryResult discoverFull(DiscoveryRequest request, ObservationSink sink) throws ConnectorException;

    /**
     * Reads only the changes after {@code after}. Connectors that do not declare
     * {@link Capability#INCREMENTAL_DISCOVERY} keep this default, which refuses.
     */
    default DiscoveryResult discoverIncremental(DiscoveryRequest request, Cursor after, ObservationSink sink)
            throws ConnectorException {
        throw ConnectorException.unsupported(Capability.INCREMENTAL_DISCOVERY);
    }
}
