package io.identivyr.connector.spi;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.identivyr.observation.ConnectorInstanceId;
import io.identivyr.observation.ConsistencyClass;
import io.identivyr.observation.Coverage;
import io.identivyr.observation.CoverageBoundary;
import io.identivyr.observation.CoverageStatus;
import io.identivyr.observation.Cursor;
import io.identivyr.observation.ErrorClass;
import io.identivyr.observation.Facts;
import io.identivyr.observation.ObjectObservation;
import io.identivyr.observation.ObjectType;
import io.identivyr.observation.ObservationBatch;
import io.identivyr.observation.ObservationId;
import io.identivyr.observation.RunCompletion;
import io.identivyr.observation.RunOutcome;
import io.identivyr.observation.Partition;
import io.identivyr.observation.RunStart;
import io.identivyr.observation.SourceLocator;
import io.identivyr.observation.SourceObjectRef;
import io.identivyr.observation.SourceSystemKey;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.EnumMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

class ConnectorSpiTest {

    static final Instant T = Instant.parse("2026-12-07T10:00:00Z");
    static final ObjectType THING = new ObjectType("test.thing");
    static final SourceSystemKey SOURCE = new SourceSystemKey("test");
    static final ConnectorInstanceId INSTANCE = new ConnectorInstanceId("test-1");
    static final ConnectorConfiguration CONFIG = new ConnectorConfiguration(INSTANCE, SOURCE, Map.of("path", "/x"));

    /** A configurable fake connector. */
    static class Fake implements Connector {
        int objects = 3;
        String sourceOfEmissions = "test";
        String attribute = "name";
        long reportedCount = -1;
        ConnectorException failAfter;
        int failAfterCount;
        boolean simulateIncremental;
        Partition partition = Partition.SOURCE;
        ConsistencyClass claimed = ConsistencyClass.FUZZY;
        String boundarySource = "test";

        @Override
        public ConnectorDescriptor descriptor() {
            return new ConnectorDescriptor("fake", "1.0.0");
        }

        @Override
        public CapabilityDeclaration capabilities() {
            Map<Capability, Support> m = new EnumMap<>(Capability.class);
            for (Capability c : Capability.values()) {
                m.put(c, Support.unsupported("not in the fake"));
            }
            m.put(Capability.FULL_DISCOVERY, Support.supported("enumerates everything"));
            return new CapabilityDeclaration(m);
        }

        @Override
        public CoverageBoundary boundary() {
            return CoverageBoundary.wholeSource(new SourceSystemKey(boundarySource), List.of(THING));
        }

        @Override
        public Map<ObjectType, Set<String>> attributes() {
            return Map.of(THING, Set.of("name"));
        }

        @Override
        public HealthReport health() {
            return HealthReport.up(T);
        }

        @Override
        public DiscoveryResult discoverFull(DiscoveryRequest request, ObservationSink sink) throws ConnectorException {
            for (int i = 0; i < objects; i++) {
                if (failAfter != null && i == failAfterCount) {
                    throw failAfter;
                }
                sink.object(new ObjectObservation(ObservationId.random(),
                        SourceObjectRef.of(sourceOfEmissions, "test.thing", "id-" + i), Facts.of(Map.of(attribute, "v" + i)),
                        new SourceLocator("line " + i), T, Set.of(), partition));
            }
            long count = reportedCount >= 0 ? reportedCount : objects;
            // Fuzzy, but its objects lack the uncertainty: a conformance violation (see Conforming).
            return new DiscoveryResult(List.of(Coverage.of(THING, CoverageStatus.COMPLETE, claimed, count, 0)),
                    List.of(), Optional.empty(), Optional.empty(), Optional.empty());
        }

        @Override
        public DiscoveryResult discoverIncremental(DiscoveryRequest request, Cursor after, ObservationSink sink)
                throws ConnectorException {
            if (simulateIncremental) {
                return new DiscoveryResult(List.of(Coverage.of(THING, CoverageStatus.COMPLETE, ConsistencyClass.FUZZY, 0, 0)),
                        List.of(), Optional.empty(), Optional.empty(), Optional.empty());
            }
            return Connector.super.discoverIncremental(request, after, sink);
        }
    }

    /** Fake whose objects carry the fuzzy-read uncertainty, so it conforms. */
    static class Conforming extends Fake {
        @Override
        public DiscoveryResult discoverFull(DiscoveryRequest request, ObservationSink sink) throws ConnectorException {
            for (int i = 0; i < objects; i++) {
                if (failAfter != null && i == failAfterCount) {
                    throw failAfter;
                }
                sink.object(new ObjectObservation(ObservationId.random(),
                        SourceObjectRef.of(sourceOfEmissions, "test.thing", "id-" + i), Facts.of(Map.of(attribute, "v" + i)),
                        new SourceLocator("line " + i), T,
                        Set.of(io.identivyr.observation.Uncertainty.CONCURRENT_CHANGE_POSSIBLE), partition));
            }
            long count = reportedCount >= 0 ? reportedCount : objects;
            return new DiscoveryResult(List.of(Coverage.of(THING, CoverageStatus.COMPLETE, claimed, count, 0)),
                    List.of(), Optional.empty(), Optional.empty(), Optional.empty());
        }
    }

    /** Records deliveries; can fail on a chosen batch. */
    static class Recording implements Delivery {
        final List<RunStart> starts = new ArrayList<>();
        final List<ObservationBatch> batches = new ArrayList<>();
        final List<RunCompletion> completions = new ArrayList<>();
        int failOnBatch = -1;

        @Override
        public void start(RunStart start) {
            starts.add(start);
        }

        @Override
        public void batch(ObservationBatch batch) throws DeliveryException {
            if (batch.sequence() == failOnBatch) {
                throw new DeliveryException("delivery.unavailable", true);
            }
            batches.add(batch);
        }

        @Override
        public void complete(RunCompletion completion) {
            completions.add(completion);
        }
    }

    final DiscoveryRunner runner = new DiscoveryRunner(Clock.fixed(T, ZoneOffset.UTC), 10, Duration.ofMinutes(5));

    @Test
    void capabilityDeclarationsAreTotalAndRequireFullDiscovery() {
        Map<Capability, Support> partial = new EnumMap<>(Capability.class);
        partial.put(Capability.FULL_DISCOVERY, Support.supported("x"));
        assertThatThrownBy(() -> new CapabilityDeclaration(partial)).hasMessageContaining("not declared");
        Map<Capability, Support> noFull = new EnumMap<>(Capability.class);
        for (Capability c : Capability.values()) {
            noFull.put(c, Support.unsupported("x"));
        }
        assertThatThrownBy(() -> new CapabilityDeclaration(noFull)).hasMessageContaining("full discovery");
    }

    @Test
    void credentialsAreNeverConnectorSettings() {
        assertThatThrownBy(() -> new ConnectorConfiguration(INSTANCE, SOURCE, Map.of("bind_password", "x")))
                .hasMessageContaining("by reference");
        assertThat(new ConnectorConfiguration(INSTANCE, SOURCE, Map.of("path", "/very/private")).toString())
                .doesNotContain("/very/private");
    }

    @Test
    void aConformingConnectorPasses() {
        assertThat(ConnectorConformance.check(new Conforming(), CONFIG)).isEmpty();
    }

    @Test
    void conformanceCatchesSimulatedCapabilitiesAndBadEmissions() {
        Conforming simulating = new Conforming();
        simulating.simulateIncremental = true;
        assertThat(ConnectorConformance.check(simulating, CONFIG))
                .anyMatch(v -> v.contains("declared unsupported but returned"));

        Conforming undeclared = new Conforming();
        undeclared.attribute = "title";
        assertThat(ConnectorConformance.check(undeclared, CONFIG)).anyMatch(v -> v.contains("undeclared attribute"));

        Conforming otherSource = new Conforming();
        otherSource.sourceOfEmissions = "other";
        assertThat(ConnectorConformance.check(otherSource, CONFIG)).anyMatch(v -> v.contains("another source system"));

        Conforming miscounted = new Conforming();
        miscounted.reportedCount = 2;
        assertThat(ConnectorConformance.check(miscounted, CONFIG)).anyMatch(v -> v.contains("were emitted"));

        assertThat(ConnectorConformance.check(new Fake(), CONFIG)).anyMatch(v -> v.contains("CONCURRENT_CHANGE_POSSIBLE"));
    }

    @Test
    void runsAreAnnouncedBatchedAndClosed() throws Exception {
        Conforming connector = new Conforming();
        connector.objects = 25;
        Recording delivery = new Recording();

        RunCompletion completion = runner.runFull(connector, INSTANCE, SOURCE, delivery);

        assertThat(delivery.starts).hasSize(1);
        assertThat(delivery.batches).extracting(ObservationBatch::sequence).containsExactly(0, 1, 2);
        assertThat(delivery.batches).extracting(ObservationBatch::size).containsExactly(10, 10, 5);
        assertThat(delivery.batches).allMatch(b -> b.run().equals(delivery.starts.getFirst().run()));
        assertThat(completion.outcome()).isEqualTo(RunOutcome.COMPLETE);
        assertThat(completion.batchCount()).isEqualTo(3);
        assertThat(completion.objectCount()).isEqualTo(25);
        assertThat(delivery.completions).containsExactly(completion);
        RunStart start = delivery.starts.getFirst();
        assertThat(start.boundary()).isEqualTo(connector.boundary());
        assertThat(start.capabilities()).containsExactly("FULL_DISCOVERY");
    }

    @Test
    @DisplayName("Emissions outside the boundary, unbacked consistency claims and a foreign boundary are contract violations")
    void boundaryAndConsistencyClaimsAreEnforced() {
        Conforming outside = new Conforming();
        outside.partition = Partition.CLUSTER;
        Recording delivery = new Recording();
        assertThatThrownBy(() -> runner.runFull(outside, INSTANCE, SOURCE, delivery))
                .isInstanceOf(ConnectorContractException.class);
        assertThat(delivery.completions).isEmpty();
        assertThat(ConnectorConformance.check(outside, CONFIG)).anyMatch(v -> v.contains("outside the boundary"));

        Conforming overclaiming = new Conforming();
        overclaiming.claimed = ConsistencyClass.POINT_IN_TIME;
        Recording other = new Recording();
        assertThatThrownBy(() -> runner.runFull(overclaiming, INSTANCE, SOURCE, other))
                .isInstanceOf(ConnectorContractException.class);
        assertThat(other.completions).isEmpty();
        assertThat(ConnectorConformance.check(overclaiming, CONFIG)).anyMatch(v -> v.contains("without the capability"));

        Conforming foreign = new Conforming();
        foreign.boundarySource = "elsewhere";
        Recording third = new Recording();
        assertThatThrownBy(() -> runner.runFull(foreign, INSTANCE, SOURCE, third))
                .isInstanceOf(ConnectorContractException.class);
        assertThat(third.starts).isEmpty();
    }

    @Test
    void aConnectorFailureClosesTheRunAsPartialOrFailed() throws Exception {
        Conforming late = new Conforming();
        late.objects = 25;
        late.failAfter = new ConnectorException(ErrorClass.UNAVAILABLE, "source.unavailable");
        late.failAfterCount = 12;
        RunCompletion partial = runner.runFull(late, INSTANCE, SOURCE, new Recording());
        assertThat(partial.outcome()).isEqualTo(RunOutcome.PARTIAL);
        assertThat(partial.objectCount()).isEqualTo(12);
        assertThat(partial.nextCursor()).isEmpty();
        assertThat(partial.problems()).singleElement().satisfies(p -> {
            assertThat(p.errorClass()).isEqualTo(ErrorClass.UNAVAILABLE);
            assertThat(p.code()).isEqualTo("source.unavailable");
        });

        Conforming early = new Conforming();
        early.failAfter = new ConnectorException(ErrorClass.AUTHENTICATION, "source.authentication");
        early.failAfterCount = 0;
        RunCompletion failed = runner.runFull(early, INSTANCE, SOURCE, new Recording());
        assertThat(failed.outcome()).isEqualTo(RunOutcome.FAILED);
        assertThat(failed.coverage()).allMatch(c -> c.status() == CoverageStatus.FAILED);
    }

    @Test
    void unsupportedIncrementalDiscoveryIsReportedNotSimulated() throws Exception {
        Recording delivery = new Recording();
        RunCompletion completion = runner.runIncremental(new Conforming(), INSTANCE, SOURCE, new Cursor("c"), delivery);
        assertThat(completion.outcome()).isEqualTo(RunOutcome.FAILED);
        assertThat(completion.problems()).singleElement()
                .satisfies(p -> assertThat(p.errorClass()).isEqualTo(ErrorClass.UNSUPPORTED));
        assertThat(delivery.batches).isEmpty();
    }

    @Test
    void aDeliveryFailureLeavesTheRunUnclosed() {
        Conforming connector = new Conforming();
        connector.objects = 25;
        Recording delivery = new Recording();
        delivery.failOnBatch = 1;
        assertThatThrownBy(() -> runner.runFull(connector, INSTANCE, SOURCE, delivery))
                .isInstanceOf(DeliveryException.class);
        assertThat(delivery.completions).isEmpty();
    }

    @Test
    void aContractViolationLeavesTheRunUnclosed() {
        Conforming connector = new Conforming();
        connector.attribute = "title";
        Recording delivery = new Recording();
        assertThatThrownBy(() -> runner.runFull(connector, INSTANCE, SOURCE, delivery))
                .isInstanceOf(ConnectorContractException.class);
        assertThat(delivery.completions).isEmpty();

        Conforming miscounted = new Conforming();
        miscounted.reportedCount = 1;
        Recording other = new Recording();
        assertThatThrownBy(() -> runner.runFull(miscounted, INSTANCE, SOURCE, other))
                .isInstanceOf(ConnectorContractException.class);
        assertThat(other.completions).isEmpty();
    }
}
