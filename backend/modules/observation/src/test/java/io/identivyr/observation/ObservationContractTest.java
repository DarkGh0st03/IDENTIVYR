package io.identivyr.observation;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.time.Duration;
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

class ObservationContractTest {

    static final Instant T = Instant.parse("2026-12-07T10:00:00Z");
    static final ObjectType EMPLOYEE = new ObjectType("hr.employee");
    static final RelationshipType REPORTS_TO = new RelationshipType("hr.reports-to");

    static ObjectObservation employee(String number, Map<String, String> facts) {
        return new ObjectObservation(ObservationId.random(), SourceObjectRef.of("hr", "hr.employee", number),
                Facts.of(facts), new SourceLocator("employees.csv#L2"), T, Set.of());
    }

    @Nested
    @DisplayName("Identifiers and source separation")
    class Identifiers {

        @ParameterizedTest
        @ValueSource(strings = {"", "HR", "1hr", "hr_system", "hr system"})
        void sourceKeysAreSlugs(String key) {
            assertThatThrownBy(() -> new SourceSystemKey(key)).isInstanceOf(InvalidObservationException.class);
        }

        @ParameterizedTest
        @ValueSource(strings = {"employee", "hr.", "HR.employee", "hr.employee.a.b"})
        void objectTypesAreQualified(String type) {
            assertThatThrownBy(() -> new ObjectType(type)).isInstanceOf(InvalidObservationException.class);
        }

        @Test
        void nativeIdsAreVerbatimButBounded() {
            assertThat(new NativeId("CN=x,OU=y {a}").value()).isEqualTo("CN=x,OU=y {a}");
            assertThatThrownBy(() -> new NativeId(" E1")).isInstanceOf(InvalidObservationException.class);
            assertThatThrownBy(() -> new NativeId("E1\u0000")).isInstanceOf(InvalidObservationException.class);
            assertThatThrownBy(() -> new NativeId("x".repeat(NativeId.MAX_LENGTH + 1)))
                    .isInstanceOf(InvalidObservationException.class);
        }

        @Test
        void theSameNativeIdInAnotherSourceOrTypeIsAnotherObject() {
            SourceObjectRef hr = SourceObjectRef.of("hr", "hr.employee", "E000001");
            assertThat(hr).isEqualTo(SourceObjectRef.of("hr", "hr.employee", "E000001"));
            assertThat(hr).isNotEqualTo(SourceObjectRef.of("ad", "ad.user", "E000001"));
            assertThat(hr).isNotEqualTo(SourceObjectRef.of("hr", "hr.org-unit", "E000001"));
        }

        @Test
        void observedRelationshipsStayWithinOneSourceSystem() {
            assertThatThrownBy(() -> new RelationshipObservation(ObservationId.random(), REPORTS_TO,
                    SourceObjectRef.of("hr", "hr.employee", "E1"), SourceObjectRef.of("ad", "hr.employee", "E2"),
                    new SourceLocator("x"), T, Set.of()))
                    .isInstanceOf(InvalidObservationException.class).hasMessageContaining("one source system");
        }

        @Test
        void cursorsAreOpaqueAndNotPrinted() {
            assertThat(new Cursor("usn:4442@dc1").toString()).doesNotContain("4442");
        }
    }

    @Nested
    @DisplayName("Facts and secret-value denial")
    class FactsAndSecrets {

        @ParameterizedTest
        @ValueSource(strings = {"password", "user_password", "api_key", "unicodepwd", "client_secret", "access_token",
            "credentials", "private_key", "kerberos_keytab"})
        void secretAttributeNamesAreRefused(String name) {
            assertThatThrownBy(() -> Facts.of(Map.of(name, "harmless")))
                    .isInstanceOf(InvalidObservationException.class).hasMessageContaining("secret");
        }

        @Test
        void secretShapedValuesAreRefusedWithoutEchoingThem() {
            String pem = "-----BEGIN PRIVATE KEY-----MIIEv";
            String jwt = "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJ4In0.c2lnbmF0dXJl";
            assertThatThrownBy(() -> Facts.of(Map.of("note", pem)))
                    .isInstanceOf(InvalidObservationException.class).hasMessageNotContaining("MIIEv");
            assertThatThrownBy(() -> Facts.of(Map.of("note", jwt)))
                    .isInstanceOf(InvalidObservationException.class).hasMessageNotContaining(jwt);
        }

        @Test
        void validationMessagesNeverContainTheValue() {
            assertThatThrownBy(() -> Facts.of(Map.of("display_name", "Secret\u0007Value")))
                    .hasMessageNotContaining("Secret");
        }

        @Test
        void canonicalFormIsOrderIndependentAndUnambiguous() {
            Map<String, String> a = new LinkedHashMap<>();
            a.put("b", "2");
            a.put("a", "1");
            Map<String, String> b = new LinkedHashMap<>();
            b.put("a", "1");
            b.put("b", "2");
            assertThat(Facts.of(a).canonicalBytes()).isEqualTo(Facts.of(b).canonicalBytes());
            // A value that contains what looks like a following attribute stays one value.
            assertThat(Facts.of(Map.of("a", "1\u2028b=1:2")).canonicalBytes())
                    .isNotEqualTo(Facts.of(Map.of("a", "1", "b", "2")).canonicalBytes());
            assertThat(new String(Facts.of(Map.of("a", "xy")).canonicalBytes())).isEqualTo("a=2:xy\n");
        }

        @Test
        void factsAreBounded() {
            Map<String, String> many = new LinkedHashMap<>();
            for (int i = 0; i <= Facts.MAX_ATTRIBUTES; i++) {
                many.put("a" + i, "v");
            }
            assertThatThrownBy(() -> Facts.of(many)).isInstanceOf(InvalidObservationException.class);
            assertThatThrownBy(() -> Facts.of(Map.of("a", "v".repeat(Facts.MAX_VALUE_LENGTH + 1))))
                    .isInstanceOf(InvalidObservationException.class);
        }
    }

    @Nested
    @DisplayName("Batches")
    class Batches {

        @Test
        void anObjectAppearsAtMostOncePerBatch() {
            var a = employee("E1", Map.of("display_name", "A"));
            var b = employee("E1", Map.of("display_name", "B"));
            assertThatThrownBy(() -> new ObservationBatch(RunId.random(), 0, List.of(a, b), List.of()))
                    .isInstanceOf(InvalidObservationException.class);
        }

        @Test
        void batchesAreBoundedAndNotEmpty() {
            assertThatThrownBy(() -> new ObservationBatch(RunId.random(), 0, List.of(), List.of()))
                    .isInstanceOf(InvalidObservationException.class);
            var objects = java.util.stream.IntStream.rangeClosed(0, ObservationBatch.MAX_ITEMS)
                    .mapToObj(i -> employee("E" + i, Map.of())).toList();
            assertThatThrownBy(() -> new ObservationBatch(RunId.random(), 0, objects, List.of()))
                    .isInstanceOf(InvalidObservationException.class);
            assertThatThrownBy(() -> new ObservationBatch(RunId.random(), -1, objects.subList(0, 1), List.of()))
                    .isInstanceOf(InvalidObservationException.class);
        }
    }

    @Nested
    @DisplayName("Runs, coverage and outcomes")
    class Runs {

        @Test
        void onlyIncrementalRunsStartFromACursor() {
            assertThatThrownBy(() -> start(DiscoveryMode.FULL, Optional.of(new Cursor("c"))))
                    .isInstanceOf(InvalidObservationException.class);
            assertThatThrownBy(() -> start(DiscoveryMode.INCREMENTAL, Optional.empty()))
                    .isInstanceOf(InvalidObservationException.class);
            assertThat(start(DiscoveryMode.FULL, Optional.empty()).mode()).isEqualTo(DiscoveryMode.FULL);
        }

        @Test
        void coverageInvariants() {
            assertThatThrownBy(() -> Coverage.of(EMPLOYEE, CoverageStatus.COMPLETE, ConsistencyClass.BRACKETED, 5, 1))
                    .isInstanceOf(InvalidObservationException.class);
            assertThatThrownBy(() -> Coverage.of(EMPLOYEE, CoverageStatus.FAILED, ConsistencyClass.FUZZY, 1, 0))
                    .isInstanceOf(InvalidObservationException.class);
            assertThatThrownBy(() -> Coverage.of(EMPLOYEE, CoverageStatus.UNSUPPORTED, ConsistencyClass.FUZZY, 0, 1))
                    .isInstanceOf(InvalidObservationException.class);
        }

        @Test
        void outcomeFollowsFromCoverage() {
            var complete = Coverage.of(EMPLOYEE, CoverageStatus.COMPLETE, ConsistencyClass.BRACKETED, 3, 0);
            var unsupported = Coverage.of(REPORTS_TO, CoverageStatus.UNSUPPORTED, ConsistencyClass.FUZZY, 0, 0);
            var partial = Coverage.of(REPORTS_TO, CoverageStatus.PARTIAL, ConsistencyClass.BRACKETED, 2, 1);
            var emptyPartial = Coverage.of(REPORTS_TO, CoverageStatus.PARTIAL, ConsistencyClass.BRACKETED, 0, 4);
            var failed = Coverage.of(EMPLOYEE, CoverageStatus.FAILED, ConsistencyClass.FUZZY, 0, 0);
            assertThat(RunOutcome.of(List.of(complete, unsupported))).isEqualTo(RunOutcome.COMPLETE);
            assertThat(RunOutcome.of(List.of(complete, partial))).isEqualTo(RunOutcome.PARTIAL);
            assertThat(RunOutcome.of(List.of(failed, partial))).isEqualTo(RunOutcome.PARTIAL);
            assertThat(RunOutcome.of(List.of(failed, emptyPartial))).isEqualTo(RunOutcome.FAILED);
            assertThat(RunOutcome.of(List.of(failed, unsupported))).isEqualTo(RunOutcome.FAILED);
        }

        @Test
        void completionsAreConsistent() {
            var complete = List.of(Coverage.of(EMPLOYEE, CoverageStatus.COMPLETE, ConsistencyClass.BRACKETED, 3, 0));
            var partial = List.of(Coverage.of(EMPLOYEE, CoverageStatus.PARTIAL, ConsistencyClass.BRACKETED, 3, 1));
            assertThat(completion(RunOutcome.COMPLETE, complete, 3, Optional.of(new Cursor("c"))).outcome())
                    .isEqualTo(RunOutcome.COMPLETE);
            assertThatThrownBy(() -> completion(RunOutcome.COMPLETE, partial, 3, Optional.empty()))
                    .hasMessageContaining("outcome");
            assertThatThrownBy(() -> completion(RunOutcome.PARTIAL, partial, 3, Optional.of(new Cursor("c"))))
                    .hasMessageContaining("cursor");
            assertThatThrownBy(() -> completion(RunOutcome.COMPLETE, complete, 4, Optional.empty()))
                    .hasMessageContaining("add up");
        }

        @Test
        @DisplayName("Only full, complete, point-in-time or bracketed runs may record negative observations")
        void negativeObservationsNeedAFullCompleteConsistentRun() {
            for (DiscoveryMode mode : DiscoveryMode.values()) {
                for (RunOutcome outcome : RunOutcome.values()) {
                    for (ConsistencyClass consistency : ConsistencyClass.values()) {
                        boolean eligible = mode == DiscoveryMode.FULL && outcome == RunOutcome.COMPLETE
                                && consistency != ConsistencyClass.FUZZY;
                        assertThat(NegativeObservationPolicy.assess(mode, outcome, consistency) == NegativeObservationPolicy.Eligibility.ELIGIBLE)
                                .as(mode + " " + outcome + " " + consistency).isEqualTo(eligible);
                    }
                }
            }
            assertThat(NegativeObservationPolicy.assess(DiscoveryMode.INCREMENTAL, RunOutcome.COMPLETE, ConsistencyClass.POINT_IN_TIME))
                    .isEqualTo(NegativeObservationPolicy.Eligibility.INCREMENTAL_RUN);
            assertThat(NegativeObservationPolicy.assess(DiscoveryMode.FULL, RunOutcome.PARTIAL, ConsistencyClass.BRACKETED))
                    .isEqualTo(NegativeObservationPolicy.Eligibility.INCOMPLETE_RUN);
            assertThat(NegativeObservationPolicy.assess(DiscoveryMode.FULL, RunOutcome.FAILED, ConsistencyClass.POINT_IN_TIME))
                    .isEqualTo(NegativeObservationPolicy.Eligibility.INCOMPLETE_RUN);
            assertThat(NegativeObservationPolicy.assess(DiscoveryMode.FULL, RunOutcome.COMPLETE, ConsistencyClass.FUZZY))
                    .isEqualTo(NegativeObservationPolicy.Eligibility.INSUFFICIENT_CONSISTENCY);
            assertThatThrownBy(() -> NegativeObservationPolicy.assess(DiscoveryMode.FULL, RunOutcome.COMPLETE, (ConsistencyClass) null))
                    .isInstanceOf(InvalidObservationException.class);
        }

        @Test
        @DisplayName("A coverage entry is eligible only if the run is full and complete and the entry complete and consistent")
        void negativeObservationsAreAssessedPerEntry() {
            Partition ns = Partition.namespace("payments");
            var pit = new Coverage(ns, EMPLOYEE, CoverageStatus.COMPLETE, ConsistencyClass.POINT_IN_TIME, 3, 0);
            var fuzzy = new Coverage(ns, REPORTS_TO, CoverageStatus.COMPLETE, ConsistencyClass.FUZZY, 2, 0);
            var unsupported = new Coverage(Partition.CLUSTER, REPORTS_TO, CoverageStatus.UNSUPPORTED, ConsistencyClass.FUZZY, 0, 0);
            assertThat(NegativeObservationPolicy.assess(DiscoveryMode.FULL, RunOutcome.COMPLETE, pit))
                    .isEqualTo(NegativeObservationPolicy.Eligibility.ELIGIBLE);
            assertThat(NegativeObservationPolicy.assess(DiscoveryMode.FULL, RunOutcome.COMPLETE, fuzzy))
                    .isEqualTo(NegativeObservationPolicy.Eligibility.INSUFFICIENT_CONSISTENCY);
            assertThat(NegativeObservationPolicy.assess(DiscoveryMode.FULL, RunOutcome.COMPLETE, unsupported))
                    .isEqualTo(NegativeObservationPolicy.Eligibility.ENTRY_NOT_COMPLETE);
            assertThat(NegativeObservationPolicy.assess(DiscoveryMode.FULL, RunOutcome.PARTIAL, pit))
                    .isEqualTo(NegativeObservationPolicy.Eligibility.INCOMPLETE_RUN);
            assertThat(NegativeObservationPolicy.assess(DiscoveryMode.INCREMENTAL, RunOutcome.COMPLETE, pit))
                    .isEqualTo(NegativeObservationPolicy.Eligibility.INCREMENTAL_RUN);
            assertThat(NegativeObservationPolicy.summarize(DiscoveryMode.FULL, RunOutcome.COMPLETE, List.of(fuzzy, pit)))
                    .isEqualTo(NegativeObservationPolicy.Eligibility.ELIGIBLE);
            assertThat(NegativeObservationPolicy.summarize(DiscoveryMode.FULL, RunOutcome.COMPLETE, List.of(fuzzy, unsupported)))
                    .isEqualTo(NegativeObservationPolicy.Eligibility.INSUFFICIENT_CONSISTENCY);
        }

        @Test
        @DisplayName("A run's consistency is the weakest of its observing entries, never asserted independently")
        void runConsistencyFollowsFromEntries() {
            Partition ns = Partition.namespace("payments");
            var pit = new Coverage(ns, EMPLOYEE, CoverageStatus.COMPLETE, ConsistencyClass.POINT_IN_TIME, 3, 0);
            var fuzzy = new Coverage(ns, REPORTS_TO, CoverageStatus.COMPLETE, ConsistencyClass.FUZZY, 0, 0);
            var failed = new Coverage(Partition.CLUSTER, EMPLOYEE, CoverageStatus.FAILED, ConsistencyClass.FUZZY, 0, 0);
            assertThat(RunCompletion.consistencyOf(List.of(pit))).isEqualTo(ConsistencyClass.POINT_IN_TIME);
            assertThat(RunCompletion.consistencyOf(List.of(pit, fuzzy))).isEqualTo(ConsistencyClass.FUZZY);
            assertThat(RunCompletion.consistencyOf(List.of(failed))).isEqualTo(ConsistencyClass.FUZZY);
            assertThatThrownBy(() -> new RunCompletion(RunId.random(), RunOutcome.COMPLETE, ConsistencyClass.POINT_IN_TIME, 1,
                    3, 0, List.of(pit, fuzzy), List.of(), Optional.empty(), Optional.empty(), Optional.empty(), T))
                    .hasMessageContaining("consistency");
            assertThatThrownBy(() -> new Coverage(ns, EMPLOYEE, CoverageStatus.FAILED, ConsistencyClass.POINT_IN_TIME, 0, 0))
                    .hasMessageContaining("claims no consistency");
            assertThatThrownBy(() -> new RunCompletion(RunId.random(), RunOutcome.COMPLETE, ConsistencyClass.POINT_IN_TIME, 1,
                    3, 0, List.of(pit, pit), List.of(), Optional.empty(), Optional.empty(), Optional.empty(), T))
                    .hasMessageContaining("more than once");
            assertThatThrownBy(() -> new RunCompletion(RunId.random(), RunOutcome.COMPLETE, ConsistencyClass.POINT_IN_TIME, 1,
                    3, 0, List.of(pit), List.of(), Optional.empty(), Optional.empty(), Optional.of("bad identity"), T))
                    .hasMessageContaining("source identity");
        }

        @Test
        @DisplayName("A boundary holds 640 entries, over the wire too, and refuses one more")
        void boundaryLimit() {
            SourceSystemKey k8s = new SourceSystemKey("k8s-lab");
            java.util.function.IntFunction<List<CoverageBoundary.PartitionScope>> of = entries -> {
                List<CoverageBoundary.PartitionScope> scopes = new java.util.ArrayList<>();
                for (int left = entries, p = 0; left > 0; left -= 20, p++) {
                    scopes.add(new CoverageBoundary.PartitionScope(Partition.namespace("n" + p), java.util.stream.IntStream.range(0, Math.min(20, left))
                            .<ObservedType>mapToObj(t -> new ObjectType("k8s.t" + t)).toList()));
                }
                return scopes;
            };
            var full = new CoverageBoundary(k8s, of.apply(640), List.of());
            assertThat(full.entries()).hasSize(640);
            assertThat(ObservationWireFormat.decodeBoundary(ObservationWireFormat.encode(full))).isEqualTo(full);
            assertThatThrownBy(() -> new CoverageBoundary(k8s, of.apply(641), List.of()))
                    .isInstanceOf(InvalidObservationException.class).hasMessage("a boundary exceeds 640 entries");
        }

        @Test
        @DisplayName("Boundaries are explicit, canonical and unfiltered")
        void boundariesAreCanonical() {
            SourceSystemKey k8s = new SourceSystemKey("k8s-lab");
            var a = new CoverageBoundary(k8s, List.of(
                    new CoverageBoundary.PartitionScope(Partition.namespace("payments"), List.of(REPORTS_TO, EMPLOYEE)),
                    new CoverageBoundary.PartitionScope(Partition.CLUSTER, List.of(EMPLOYEE))), List.of());
            var b = new CoverageBoundary(k8s, List.of(
                    new CoverageBoundary.PartitionScope(Partition.CLUSTER, List.of(EMPLOYEE)),
                    new CoverageBoundary.PartitionScope(Partition.namespace("payments"), List.of(EMPLOYEE, REPORTS_TO))), List.of());
            assertThat(a).isEqualTo(b);
            assertThat(CanonicalJson.write(ObservationWireFormat.encode(a))).isEqualTo(CanonicalJson.write(ObservationWireFormat.encode(b)));
            assertThat(a.entries()).hasSize(3);
            assertThat(a.covers(Partition.namespace("payments"), REPORTS_TO)).isTrue();
            assertThat(a.covers(Partition.CLUSTER, REPORTS_TO)).isFalse();
            assertThat(a.covers(Partition.namespace("other"), EMPLOYEE)).isFalse();
            var other = new CoverageBoundary(k8s, List.of(
                    new CoverageBoundary.PartitionScope(Partition.CLUSTER, List.of(EMPLOYEE)),
                    new CoverageBoundary.PartitionScope(Partition.namespace("payroll"), List.of(EMPLOYEE, REPORTS_TO))), List.of());
            assertThat(other).isNotEqualTo(a);
            assertThatThrownBy(() -> new CoverageBoundary(k8s, List.of(
                    new CoverageBoundary.PartitionScope(Partition.CLUSTER, List.of(EMPLOYEE))), List.of("label=app")))
                    .hasMessageContaining("filtered");
            assertThatThrownBy(() -> new CoverageBoundary(k8s, List.of(
                    new CoverageBoundary.PartitionScope(Partition.SOURCE, List.of(EMPLOYEE)),
                    new CoverageBoundary.PartitionScope(Partition.CLUSTER, List.of(EMPLOYEE))), List.of()))
                    .hasMessageContaining("whole-source");
            assertThatThrownBy(() -> new CoverageBoundary(k8s, List.of(
                    new CoverageBoundary.PartitionScope(Partition.CLUSTER, List.of(EMPLOYEE)),
                    new CoverageBoundary.PartitionScope(Partition.CLUSTER, List.of(REPORTS_TO))), List.of()))
                    .hasMessageContaining("more than once");
            assertThatThrownBy(() -> new CoverageBoundary.PartitionScope(Partition.CLUSTER, List.of()))
                    .hasMessageContaining("at least one");
            for (String bad : List.of("", "namespace:", "namespace:Payments", "namespace:a_b", "namespace:*", "cluster:x",
                    "namespace:-a", "namespace:" + "a".repeat(64))) {
                assertThatThrownBy(() -> new Partition(bad)).as(bad).isInstanceOf(InvalidObservationException.class);
            }
            assertThat(Partition.namespace("payments").namespaceName()).isEqualTo("payments");
            assertThat(Partition.namespace("payments").kind()).isEqualTo(Partition.Kind.NAMESPACE);
            // M1.3: PostgreSQL databases and schemas, directory subtrees; canonical forms only.
            for (String bad : List.of("database:", "database:App", "database:a-b", "database:" + "a".repeat(64), "schema:app",
                    "schema:app.", "schema:app.Public", "schema:app.public.x", "subtree:", "subtree:DC=lab",
                    "subtree:dc=lab, dc=test", "subtree:o=lab", "subtree:dc=lab,", "subtree:ou= x,dc=lab", "subtree:ou=a\\,b",
                    "subtree:" + "dc=a,".repeat(16) + "dc=b")) {
                assertThatThrownBy(() -> new Partition(bad)).as(bad).isInstanceOf(InvalidObservationException.class);
            }
            assertThat(Partition.database("app_main").kind()).isEqualTo(Partition.Kind.DATABASE);
            assertThat(Partition.database("app_main").databaseName()).isEqualTo("app_main");
            Partition schema = Partition.schema("app", "_billing2");
            assertThat(schema.kind()).isEqualTo(Partition.Kind.SCHEMA);
            assertThat(schema.databaseName()).isEqualTo("app");
            assertThat(schema.schemaName()).isEqualTo("_billing2");
            Partition domain = Partition.subtree("dc=lab,dc=identivyr,dc=test");
            Partition staff = Partition.subtree("ou=staff,dc=lab,dc=identivyr,dc=test");
            Partition dcs = Partition.subtree("ou=domain controllers,dc=lab,dc=identivyr,dc=test");
            assertThat(staff.kind()).isEqualTo(Partition.Kind.SUBTREE);
            assertThat(staff.baseDn()).isEqualTo("ou=staff,dc=lab,dc=identivyr,dc=test");
            assertThat(domain.containsSubtree(staff)).isTrue();
            assertThat(staff.containsSubtree(domain)).isFalse();
            assertThat(staff.containsSubtree(dcs)).isFalse();
            assertThat(Partition.subtree("dc=identivyr,dc=test").containsSubtree(Partition.subtree("dc=lab-identivyr,dc=test")))
                    .isFalse();
            assertThat(Partition.CLUSTER.containsSubtree(staff)).isFalse();
            assertThatThrownBy(schema::namespaceName).isInstanceOf(IllegalStateException.class);
            SourceSystemKey ad = new SourceSystemKey("ad");
            assertThatThrownBy(() -> new CoverageBoundary(ad, List.of(
                    new CoverageBoundary.PartitionScope(domain, List.of(EMPLOYEE)),
                    new CoverageBoundary.PartitionScope(staff, List.of(REPORTS_TO))), List.of()))
                    .hasMessageContaining("overlapping subtrees");
            assertThat(new CoverageBoundary(ad, List.of(
                    new CoverageBoundary.PartitionScope(staff, List.of(EMPLOYEE)),
                    new CoverageBoundary.PartitionScope(dcs, List.of(EMPLOYEE))), List.of()).partitionNames())
                    .containsExactly(dcs, staff);
            assertThatThrownBy(() -> new RunStart(RunId.random(), new SourceSystemKey("hr"), new ConnectorInstanceId("hr-csv-1"),
                    "hr-csv", "0.1.0", DiscoveryMode.FULL, Optional.empty(), a, Set.of(), T))
                    .hasMessageContaining("another source system");
            assertThatThrownBy(() -> new RunStart(RunId.random(), k8s, new ConnectorInstanceId("k8s-1"),
                    "kubernetes", "0.1.0", DiscoveryMode.FULL, Optional.empty(), a, Set.of("not a capability"), T))
                    .hasMessageContaining("capability");
        }

        @Test
        void freshnessIsJudgedFromObservationTime() {
            assertThat(Freshness.of(T, T.plus(Duration.ofHours(1)), Duration.ofDays(1))).isEqualTo(Freshness.FRESH);
            assertThat(Freshness.of(T, T.plus(Duration.ofDays(2)), Duration.ofDays(1))).isEqualTo(Freshness.STALE);
        }
    }

    @Nested
    @DisplayName("Wire format")
    class Wire {

        @Test
        void runStartBatchAndCompletionRoundTrip() {
            RunStart start = start(DiscoveryMode.FULL, Optional.empty());
            assertThat(ObservationWireFormat.decodeRunStart(ObservationWireFormat.encode(start))).isEqualTo(start);

            var o = employee("E1", Map.of("display_name", "Fenzel \"F\" Wensami", "employment_status", "active"));
            var r = new RelationshipObservation(ObservationId.random(), REPORTS_TO, o.object(),
                    SourceObjectRef.of("hr", "hr.employee", "E0"), new SourceLocator("employees.csv#L2"), T,
                    Set.of(Uncertainty.UNRESOLVED_REFERENCE));
            var batch = new ObservationBatch(start.run(), 0, List.of(o), List.of(r));
            assertThat(ObservationWireFormat.decodeBatch(ObservationWireFormat.encode(batch))).isEqualTo(batch);

            var c = completion(RunOutcome.COMPLETE, List.of(Coverage.of(EMPLOYEE, CoverageStatus.COMPLETE, ConsistencyClass.BRACKETED, 3, 0)), 3,
                    Optional.empty());
            assertThat(ObservationWireFormat.decodeCompletion(ObservationWireFormat.encode(c))).isEqualTo(c);
        }

        @Test
        void partitionedObservationsAndCoverageRoundTrip() {
            Partition ns = Partition.namespace("payments");
            var o = new ObjectObservation(ObservationId.random(), SourceObjectRef.of("hr", "hr.employee", "E1"),
                    Facts.of(Map.of("display_name", "x")), new SourceLocator("l"), T, Set.of(), ns);
            var r = new RelationshipObservation(ObservationId.random(), REPORTS_TO, o.object(),
                    SourceObjectRef.of("hr", "hr.employee", "E0"), new SourceLocator("l"), T,
                    Set.of(Uncertainty.CONCURRENT_CHANGE_POSSIBLE), ns);
            var batch = new ObservationBatch(RunId.random(), 0, List.of(o), List.of(r));
            assertThat(ObservationWireFormat.decodeBatch(ObservationWireFormat.encode(batch))).isEqualTo(batch);
            var coverage = List.of(new Coverage(ns, EMPLOYEE, CoverageStatus.COMPLETE, ConsistencyClass.POINT_IN_TIME, 1, 0),
                    new Coverage(ns, REPORTS_TO, CoverageStatus.COMPLETE, ConsistencyClass.FUZZY, 1, 0));
            var c = new RunCompletion(RunId.random(), RunOutcome.COMPLETE, ConsistencyClass.FUZZY, 1, 1, 1, coverage,
                    List.of(), Optional.empty(), Optional.empty(), Optional.of("6f1c9a2e-0b7d-4c3e-9a51-2d8e7f6a1b3c"), T);
            assertThat(ObservationWireFormat.decodeCompletion(ObservationWireFormat.encode(c))).isEqualTo(c);
        }

        @Test
        void decodingIsStrict() {
            Map<String, Object> tree = new LinkedHashMap<>(ObservationWireFormat.encode(start(DiscoveryMode.FULL, Optional.empty())));
            tree.put("extra", "x");
            assertThatThrownBy(() -> ObservationWireFormat.decodeRunStart(tree)).hasMessageContaining("unknown field");
            tree.remove("extra");
            tree.remove("mode");
            assertThatThrownBy(() -> ObservationWireFormat.decodeRunStart(tree)).hasMessageContaining("lacks");
            tree.put("mode", 1);
            assertThatThrownBy(() -> ObservationWireFormat.decodeRunStart(tree)).hasMessageContaining("string");
            tree.put("mode", "FULL");
            tree.put("format", 1);
            assertThatThrownBy(() -> ObservationWireFormat.decodeRunStart(tree)).hasMessageContaining("format");
            assertThatThrownBy(() -> ObservationWireFormat.decodeRunStart(List.of())).hasMessageContaining("JSON object");
        }

        @Test
        void canonicalJsonIsDeterministic() {
            Map<String, Object> a = new LinkedHashMap<>();
            a.put("z", List.of(1, "x\n\"\u0001"));
            a.put("a", null);
            assertThat(CanonicalJson.write(a)).isEqualTo("{\"a\":null,\"z\":[1,\"x\\n\\\"\\u0001\"]}");
        }
    }

    static RunStart start(DiscoveryMode mode, Optional<Cursor> cursor) {
        return new RunStart(RunId.random(), new SourceSystemKey("hr"), new ConnectorInstanceId("hr-csv-1"), "hr-csv",
                "0.1.0", mode, cursor, CoverageBoundary.wholeSource(new SourceSystemKey("hr"), List.of(EMPLOYEE, REPORTS_TO)),
                Set.of("FULL_DISCOVERY", "CHANGE_BRACKETING"), T);
    }

    static RunCompletion completion(RunOutcome outcome, List<Coverage> coverage, long objects, Optional<Cursor> cursor) {
        return new RunCompletion(RunId.random(), outcome, RunCompletion.consistencyOf(coverage), 1, objects, 0, coverage,
                List.of(), cursor, Optional.of("sha256:abc"), Optional.empty(), T);
    }
}
