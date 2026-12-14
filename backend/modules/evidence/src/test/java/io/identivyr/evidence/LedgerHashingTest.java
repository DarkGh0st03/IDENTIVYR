package io.identivyr.evidence;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatIllegalArgumentException;

import java.time.Instant;
import java.util.List;
import java.util.UUID;
import java.util.function.UnaryOperator;
import java.util.stream.Stream;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;

class LedgerHashingTest {

    private static final LedgerHash PREV = LedgerHash.ofHex("11".repeat(32));

    @Test
    @DisplayName("Known answer: the v1 encoding gives the hash an independent implementation computed")
    void knownAnswer() {
        // Computed with a separate Python implementation of the encoding documented in LedgerHashing.
        assertThat(LedgerHashing.hash(1, 7, PREV, Fixtures.fixedDraft()).hex())
                .isEqualTo("be162c7abae3c99c584e48359f98c9db99d2c88a0fa6216904527dd722884963");
    }

    @Test
    @DisplayName("Stable: the same event always has the same hash and the same input bytes")
    void stable() {
        assertThat(LedgerHashing.input(1, 7, PREV, Fixtures.fixedDraft()))
                .isEqualTo(LedgerHashing.input(1, 7, PREV, Fixtures.fixedDraft()));
        LedgerEvent sealed = LedgerEvent.seal(7, PREV, Fixtures.fixedDraft());
        assertThat(LedgerHashing.recompute(sealed)).isEqualTo(sealed.hash());
    }

    @Test
    @DisplayName("Timestamps are hashed in UTC with exactly six fraction digits")
    void timestampForm() {
        assertThat(LedgerHashing.timestamp(Instant.parse("2026-01-02T03:04:05Z"))).isEqualTo("2026-01-02T03:04:05.000000Z");
        assertThat(LedgerHashing.timestamp(Instant.parse("2026-01-02T03:04:05.1Z"))).isEqualTo("2026-01-02T03:04:05.100000Z");
    }

    static Stream<Arguments> changes() {
        return Stream.of(
                change("event id", b -> b.eventId(UUID.randomUUID())),
                change("schema version", b -> b.schemaVersion(2)),
                change("occurred at (1 µs)", b -> b.occurredAt(Fixtures.T0.plusNanos(1_000))),
                change("actor id", b -> b.actor(Actor.human("someone-else"))),
                change("actor type", b -> b.actor(Actor.system("8a0c2a1e-7d65-4d0b-9e57-3f6f1d6f2b10"))),
                change("correlation id", b -> b.correlationId("req-43")),
                change("provenance", b -> b.provenance(new Provenance("identivyr-core", "internal"))),
                change("target", b -> b.target(new Target("ledger", "other"))),
                change("no target", b -> b.target(null)),
                change("outcome", b -> b.outcome(Outcome.DENIED)),
                change("payload", b -> b.payload(Payload.builder().put("limit", 51).build())),
                change("related ids", b -> b.relatedEventIds(List.of())));
    }

    private static Arguments change(String name, UnaryOperator<LedgerEventDraft.Builder> change) {
        return Arguments.of(name, change);
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("changes")
    @DisplayName("Every field is covered: changing any one of them changes the hash")
    void everyFieldIsCovered(String name, UnaryOperator<LedgerEventDraft.Builder> change) {
        LedgerEventDraft original = Fixtures.fixedDraft();
        LedgerEventDraft changed = change.apply(builderOf(original)).build();

        assertThat(LedgerHashing.hash(1, 7, PREV, changed)).isNotEqualTo(LedgerHashing.hash(1, 7, PREV, original));
    }

    @Test
    @DisplayName("Event type and record class are covered")
    void typeAndClassAreCovered() {
        LedgerEventDraft d = Fixtures.fixedDraft();
        LedgerHash base = LedgerHashing.hash(1, 7, PREV, d);
        LedgerEventDraft otherType = new LedgerEventDraft(d.eventId(), d.recordClass(), "admin.audit.list",
                d.schemaVersion(), d.occurredAt(), d.actor(), d.correlationId(), d.provenance(), d.target(),
                d.outcome(), d.payload(), d.relatedEventIds());
        LedgerEventDraft evidence = new LedgerEventDraft(d.eventId(), RecordClass.EVIDENCE, d.eventType(),
                d.schemaVersion(), d.occurredAt(), d.actor(), d.correlationId(), d.provenance(), d.target(),
                d.outcome(), d.payload(), d.relatedEventIds());

        assertThat(LedgerHashing.hash(1, 7, PREV, otherType)).isNotEqualTo(base);
        assertThat(LedgerHashing.hash(1, 7, PREV, evidence)).isNotEqualTo(base);
    }

    @Test
    @DisplayName("Chain position is covered: sequence and previous hash change the hash")
    void positionIsCovered() {
        LedgerHash base = LedgerHashing.hash(1, 7, PREV, Fixtures.fixedDraft());
        assertThat(LedgerHashing.hash(1, 8, PREV, Fixtures.fixedDraft())).isNotEqualTo(base);
        assertThat(LedgerHashing.hash(1, 7, LedgerHash.GENESIS, Fixtures.fixedDraft())).isNotEqualTo(base);
    }

    @Test
    @DisplayName("Unambiguous encoding: moving characters between adjacent fields changes the hash")
    void lengthPrefixesKeepFieldsApart() {
        LedgerEventDraft a = builderOf(Fixtures.fixedDraft())
                .target(new Target("ledger", "identivyr")).build();
        LedgerEventDraft b = builderOf(Fixtures.fixedDraft())
                .target(new Target("ledgeri", "dentivyr")).build();

        assertThat(LedgerHashing.hash(1, 7, PREV, a)).isNotEqualTo(LedgerHashing.hash(1, 7, PREV, b));
    }

    @Test
    @DisplayName("Unknown hash versions are refused rather than guessed")
    void unknownVersionIsRefused() {
        assertThatIllegalArgumentException().isThrownBy(() -> LedgerHashing.hash(2, 1, PREV, Fixtures.fixedDraft()));
    }

    static LedgerEventDraft.Builder builderOf(LedgerEventDraft d) {
        return LedgerEventDraft.audit(d.eventType()).eventId(d.eventId()).schemaVersion(d.schemaVersion())
                .occurredAt(d.occurredAt()).actor(d.actor()).correlationId(d.correlationId())
                .provenance(d.provenance()).target(d.target()).outcome(d.outcome()).payload(d.payload())
                .relatedEventIds(d.relatedEventIds());
    }
}
