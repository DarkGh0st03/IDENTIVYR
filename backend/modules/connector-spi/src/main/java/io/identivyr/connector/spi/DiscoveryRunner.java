package io.identivyr.connector.spi;

import io.identivyr.observation.ConnectorInstanceId;
import io.identivyr.observation.ConsistencyClass;
import io.identivyr.observation.Coverage;
import io.identivyr.observation.CoverageBoundary;
import io.identivyr.observation.CoverageStatus;
import io.identivyr.observation.Cursor;
import io.identivyr.observation.DiscoveryMode;
import io.identivyr.observation.Problem;
import io.identivyr.observation.RunCompletion;
import io.identivyr.observation.RunId;
import io.identivyr.observation.RunOutcome;
import io.identivyr.observation.RunStart;
import io.identivyr.observation.SourceSystemKey;
import java.time.Clock;
import java.time.Duration;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.TreeSet;

/**
 * Runs one discovery end to end: announce the run, stream its batches, then close it with coverage.
 *
 * <ul>
 *   <li>A connector failure ({@link ConnectorException}) still closes the run, with the failure as a
 *       classified problem. Types that had already delivered observations get partial coverage, the
 *       others failed coverage, so the run is partial (what was delivered is still a true
 *       observation, and no absence may be concluded from it) or failed (nothing is published).
 *       Neither moves a cursor.
 *   <li>A delivery failure ({@link DeliveryException}) stops the run without closing it: the core
 *       keeps it open and unpublished, and later abandons it.
 *   <li>A connector that breaks its contract (emissions outside its declaration, coverage that does
 *       not match what it emitted) is a defect: the run is left unclosed, so it is never published,
 *       and {@link ConnectorContractException} is thrown.
 * </ul>
 */
public final class DiscoveryRunner {

    private final Clock clock;
    private final int batchSize;
    private final Duration timeout;

    public DiscoveryRunner(Clock clock, int batchSize, Duration timeout) {
        this.clock = clock;
        this.batchSize = batchSize;
        this.timeout = timeout;
    }

    /** Runs a full discovery and returns the completion that was delivered. */
    public RunCompletion runFull(Connector connector, ConnectorInstanceId instance, SourceSystemKey source,
            Delivery delivery) throws DeliveryException {
        return run(connector, instance, source, Optional.empty(), delivery);
    }

    /** Runs an incremental discovery after {@code cursor}; the connector must support it. */
    public RunCompletion runIncremental(Connector connector, ConnectorInstanceId instance, SourceSystemKey source,
            Cursor cursor, Delivery delivery) throws DeliveryException {
        return run(connector, instance, source, Optional.of(cursor), delivery);
    }

    private RunCompletion run(Connector connector, ConnectorInstanceId instance, SourceSystemKey source,
            Optional<Cursor> cursor, Delivery delivery) throws DeliveryException {
        RunId run = RunId.random();
        CoverageBoundary boundary = connector.boundary();
        if (!boundary.source().equals(source)) {
            throw new ConnectorContractException(run, new IllegalStateException("the boundary names another source system"));
        }
        ConnectorDescriptor descriptor = connector.descriptor();
        RunStart start = new RunStart(run, source, instance, descriptor.type(), descriptor.version(),
                cursor.isPresent() ? DiscoveryMode.INCREMENTAL : DiscoveryMode.FULL, cursor, boundary,
                claimed(connector.capabilities()), clock.instant());
        delivery.start(start);
        BatchingSink sink = new BatchingSink(run, source, boundary, connector.attributes(), batchSize, delivery);
        DiscoveryRequest request = new DiscoveryRequest(run, clock.instant().plus(timeout));
        DiscoveryResult result;
        try {
            result = cursor.isPresent()
                    ? connector.discoverIncremental(request, cursor.get(), sink)
                    : connector.discoverFull(request, sink);
            sink.flush();
            checkCoverage(result, boundary, connector.capabilities(), sink);
        } catch (DeliveryInterruptedException e) {
            throw e.delivery();
        } catch (ConnectorException e) {
            sink.flush();
            return close(delivery, failed(run, boundary, sink, Problem.general(e.errorClass(), e.code())));
        } catch (IllegalStateException | IllegalArgumentException e) {
            throw new ConnectorContractException(run, e);
        }
        RunOutcome outcome = RunOutcome.of(result.coverage());
        return close(delivery, new RunCompletion(run, outcome, result.consistency(), sink.batchesDelivered(),
                sink.objectCount(), sink.relationshipCount(), result.coverage(), result.problems(),
                outcome == RunOutcome.COMPLETE ? result.nextCursor() : Optional.empty(), result.sourceVersion(),
                result.sourceIdentity(), clock.instant()));
    }

    /** The capabilities a run claims: those the connector declares usable. A claim, checked by the core. */
    static Set<String> claimed(CapabilityDeclaration declaration) {
        Set<String> names = new TreeSet<>();
        declaration.declared().forEach((capability, support) -> {
            if (support.usable()) {
                names.add(capability.name());
            }
        });
        return names;
    }

    /**
     * Coverage reports exactly the boundary's entries, with the counts the sink saw, and claims no
     * consistency the connector has not declared the capability for.
     */
    private static void checkCoverage(DiscoveryResult result, CoverageBoundary boundary, CapabilityDeclaration capabilities,
            BatchingSink sink) {
        List<CoverageBoundary.Entry> reported = result.coverage().stream().map(Coverage::entry).toList();
        if (reported.size() != boundary.entries().size() || !reported.containsAll(boundary.entries())) {
            throw new IllegalStateException("coverage does not match the declared boundary");
        }
        for (Coverage c : result.coverage()) {
            if (c.observed() != sink.count(c.entry())) {
                throw new IllegalStateException("coverage counts do not match the emitted observations");
            }
            if (c.consistency() == ConsistencyClass.POINT_IN_TIME && !capabilities.usable(Capability.POINT_IN_TIME_READ)) {
                throw new IllegalStateException("point-in-time consistency claimed without the capability");
            }
            if (c.consistency() == ConsistencyClass.BRACKETED && !capabilities.usable(Capability.CHANGE_BRACKETING)) {
                throw new IllegalStateException("bracketed consistency claimed without the capability");
            }
        }
    }

    private RunCompletion failed(RunId run, CoverageBoundary boundary, BatchingSink sink, Problem problem) {
        List<Coverage> coverage = boundary.entries().stream()
                .map(e -> sink.count(e) > 0
                        ? new Coverage(e.partition(), e.type(), CoverageStatus.PARTIAL, ConsistencyClass.FUZZY, sink.count(e), 0)
                        : new Coverage(e.partition(), e.type(), CoverageStatus.FAILED, ConsistencyClass.FUZZY, 0, 0))
                .toList();
        return new RunCompletion(run, RunOutcome.of(coverage), ConsistencyClass.FUZZY,
                sink.batchesDelivered(), sink.objectCount(), sink.relationshipCount(), coverage, List.of(problem),
                Optional.empty(), Optional.empty(), Optional.empty(), clock.instant());
    }

    private static RunCompletion close(Delivery delivery, RunCompletion completion) throws DeliveryException {
        delivery.complete(completion);
        return completion;
    }
}
