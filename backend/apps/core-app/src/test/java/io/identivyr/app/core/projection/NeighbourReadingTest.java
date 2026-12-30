package io.identivyr.app.core.projection;

import static org.assertj.core.api.Assertions.assertThat;

import io.identivyr.app.core.projection.NeighbourReading.Gap;
import io.identivyr.app.core.projection.NeighbourReading.TypeReading;
import io.identivyr.observation.projection.Projection.Applicability;
import io.identivyr.observation.projection.Projection.CoverageEntryState;
import io.identivyr.observation.projection.Projection.DiscoveryHealth;
import io.identivyr.observation.projection.Projection.EntryResult;
import io.identivyr.observation.projection.Projection.Finding;
import io.identivyr.observation.projection.Projection.Freshness;
import io.identivyr.observation.projection.Projection.FreshnessState;
import io.identivyr.observation.projection.Projection.IdentityConfidence;
import io.identivyr.observation.projection.Projection.ObjectState;
import io.identivyr.observation.projection.Projection.Reason;
import io.identivyr.observation.projection.Projection.SourceState;
import io.identivyr.observation.projection.ProjectionEvidence.EntryKey;
import io.identivyr.observation.projection.ProjectionEvidence.Kind;
import java.time.Duration;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import java.util.stream.IntStream;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

/** When the absence of neighbours means something, and for which types of relationship (UIR-005). */
class NeighbourReadingTest {

    static final String MEMBER = "ad.member-of";
    static final String PRIMARY = "ad.primary-group";

    @Test
    @DisplayName("Complete: every configured type was read completely and recently, and the object is there now")
    void complete() {
        var reading = read(entry("a", MEMBER), entry("b", MEMBER), entry("a", PRIMARY));
        assertThat(reading).isEqualTo(new NeighbourReading(true,
                List.of(new TypeReading(MEMBER, true, 2, List.of()), new TypeReading(PRIMARY, true, 1, List.of())), List.of()));
    }

    @Test
    @DisplayName("A type outside the configured scope, and an entry of objects, are never named as read")
    void onlyWhatIsConfigured() {
        var reading = read(entry("a", PRIMARY), outside("a", MEMBER), new CoverageEntryState(new EntryKey("a", Kind.OBJECT, "ad.group"), true,
                true, EntryResult.PARTIAL, null, null, null, null, null, fresh(FreshnessState.FRESH), List.of(), null));
        assertThat(reading.types()).extracting(TypeReading::relationshipType).containsExactly(PRIMARY);
        assertThat(reading.complete()).isTrue();
    }

    @ParameterizedTest
    @EnumSource(value = EntryResult.class, mode = EnumSource.Mode.EXCLUDE, names = "COMPLETE_ELIGIBLE")
    @DisplayName("Every other result leaves its type in doubt, and only its type")
    void everyOtherResult(EntryResult result) {
        var finding = new Finding(Reason.ABSENCE_NOT_ELIGIBLE, UUID.randomUUID(), result.name());
        var reading = read(entry("a", PRIMARY), entry("a", MEMBER), entry("b", MEMBER, result, FreshnessState.FRESH, finding));
        assertThat(reading.complete()).isFalse();
        assertThat(reading.reasons()).isEmpty();
        assertThat(reading.types()).containsExactly(
                new TypeReading(MEMBER, false, 2, List.of(new Gap("absence-not-eligible", result.name(), 1, List.of("b")))),
                new TypeReading(PRIMARY, true, 1, List.of()));
    }

    @ParameterizedTest
    @EnumSource(value = FreshnessState.class, mode = EnumSource.Mode.EXCLUDE, names = "FRESH")
    @DisplayName("A complete reading that is not recent does not say what there is now")
    void old(FreshnessState state) {
        var reading = read(entry("a", MEMBER, EntryResult.COMPLETE_ELIGIBLE, state, Finding.of(Reason.EVIDENCE_STALE)));
        assertThat(reading.complete()).isFalse();
        assertThat(reading.types()).containsExactly(new TypeReading(MEMBER, false, 1, List.of(new Gap("evidence-stale", null, 1, List.of("a")))));
    }

    @Test
    @DisplayName("Two latest runs of one instant leave the type in doubt; a later run that did not ask for it does not")
    void whichRunIsLatest() {
        assertThat(read(entry("a", MEMBER, EntryResult.COMPLETE_ELIGIBLE, FreshnessState.FRESH, Finding.of(Reason.RUN_ORDER_AMBIGUOUS, UUID.randomUUID()),
                Finding.of(Reason.RUN_ORDER_AMBIGUOUS, UUID.randomUUID()))).types())
                .containsExactly(new TypeReading(MEMBER, false, 1, List.of(new Gap("run-order-ambiguous", null, 1, List.of("a")))));
        assertThat(read(entry("a", MEMBER, EntryResult.COMPLETE_ELIGIBLE, FreshnessState.FRESH, Finding.of(Reason.NOT_REQUESTED_BY_LATEST_ATTEMPT)))
                .types()).containsExactly(new TypeReading(MEMBER, true, 1, List.of()));
    }

    @Test
    @DisplayName("Many partitions with one reason are counted, and only the first five are named")
    void examples() {
        var entries = IntStream.range(0, 9).mapToObj(i -> entry("namespace:n" + (9 - i), MEMBER, EntryResult.PARTIAL, FreshnessState.FRESH,
                new Finding(Reason.ABSENCE_NOT_ELIGIBLE, null, "PARTIAL"))).toArray(CoverageEntryState[]::new);
        assertThat(read(entries).types().getFirst().reasons()).containsExactly(new Gap("absence-not-eligible", "PARTIAL", 9,
                List.of("namespace:n1", "namespace:n2", "namespace:n3", "namespace:n4", "namespace:n5")));
    }

    @Test
    @DisplayName("What is wrong with the source or the object is a reason of the whole answer, even with every type complete")
    void wholeAnswer() {
        var good = List.of(entry("a", MEMBER));
        assertThat(NeighbourReading.of(source(false, IdentityConfidence.CONFIRMED), object(Applicability.CONTEMPORARY), List.of()).reasons())
                .containsExactly("source-not-configured");
        assertThat(NeighbourReading.of(source(true, IdentityConfidence.CONFIRMED), object(Applicability.CONTEMPORARY), List.of()))
                .isEqualTo(new NeighbourReading(false, List.of(), List.of("no-relationship-type-configured")));
        assertThat(NeighbourReading.of(source(true, IdentityConfidence.CONFIRMED), Optional.empty(), good))
                .isEqualTo(new NeighbourReading(false, List.of(new TypeReading(MEMBER, true, 1, List.of())), List.of("object-never-observed")));
        for (IdentityConfidence c : IdentityConfidence.values()) {
            boolean conflict = c.name().startsWith("CONF") && c != IdentityConfidence.CONFIRMED;
            assertThat(NeighbourReading.of(source(true, c), object(Applicability.CONTEMPORARY), good).reasons()).as(c.name())
                    .isEqualTo(conflict ? List.of("identity-in-question") : List.of());
        }
        for (Applicability a : Applicability.values()) {
            var reading = NeighbourReading.of(source(true, IdentityConfidence.CONFIRMED), object(a), good);
            assertThat(reading.complete()).as(a.name()).isEqualTo(a == Applicability.CONTEMPORARY);
            assertThat(reading.reasons()).as(a.name()).isEqualTo(a == Applicability.CONTEMPORARY ? List.of() : List.of("object-not-contemporary"));
        }
    }

    private static NeighbourReading read(CoverageEntryState... entries) {
        return NeighbourReading.of(source(true, IdentityConfidence.CONFIRMED), object(Applicability.CONTEMPORARY), List.of(entries));
    }

    private static CoverageEntryState entry(String partition, String type) {
        return entry(partition, type, EntryResult.COMPLETE_ELIGIBLE, FreshnessState.FRESH);
    }

    private static CoverageEntryState outside(String partition, String type) {
        return new CoverageEntryState(new EntryKey(partition, Kind.RELATIONSHIP, type), false, true, EntryResult.PARTIAL, null, null, null, null,
                null, fresh(FreshnessState.FRESH), List.of(), null);
    }

    private static CoverageEntryState entry(String partition, String type, EntryResult result, FreshnessState freshness, Finding... findings) {
        return new CoverageEntryState(new EntryKey(partition, Kind.RELATIONSHIP, type), true, true, result, null, null, null, null, null,
                fresh(freshness), List.of(findings), null);
    }

    private static Freshness fresh(FreshnessState state) {
        return new Freshness(state, null, null, null, Duration.ofHours(1));
    }

    private static SourceState source(boolean configured, IdentityConfidence confidence) {
        return new SourceState("s", configured, "i", "active-directory", List.of(), null, null, null, null, null, null, null, List.of(), 0, false,
                DiscoveryHealth.SUCCEEDING, List.of(), confidence, List.of(), null, fresh(FreshnessState.FRESH), List.of(), "e");
    }

    private static Optional<ObjectState> object(Applicability applicability) {
        return Optional.of(new ObjectState("s", "ad.group", "g", "a", applicability, List.of(), "OBSERVED", null, null, null, null, null, null,
                IdentityConfidence.CONFIRMED));
    }
}
