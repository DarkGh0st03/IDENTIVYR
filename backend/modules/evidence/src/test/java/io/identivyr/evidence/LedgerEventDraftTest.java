package io.identivyr.evidence;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatIllegalArgumentException;
import static org.assertj.core.api.Assertions.assertThatNullPointerException;

import java.time.Instant;
import java.util.List;
import java.util.UUID;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

class LedgerEventDraftTest {

    private static LedgerEventDraft.Builder valid() {
        return LedgerHashingTest.builderOf(Fixtures.fixedDraft());
    }

    @Test
    @DisplayName("The builder truncates the time to microseconds and assigns a random id")
    void defaults() {
        LedgerEventDraft draft = LedgerEventDraft.audit("admin.session.read")
                .occurredAt(Instant.parse("2026-12-07T10:15:30.123456789Z"))
                .actor(Actor.human("a")).correlationId("c").provenance(new Provenance("identivyr-core", "admin-api"))
                .outcome(Outcome.SUCCESS).build();

        assertThat(draft.occurredAt()).isEqualTo(Instant.parse("2026-12-07T10:15:30.123456Z"));
        assertThat(draft.eventId()).isNotNull();
        assertThat(draft.recordClass()).isEqualTo(RecordClass.AUDIT);
        assertThat(draft.payloadJson()).isEqualTo("{}");
        assertThat(LedgerHashingTest.builderOf(draft).build()).isEqualTo(draft);
    }

    @Test
    @DisplayName("Invalid fields are rejected before anything reaches the ledger")
    void invalidFieldsAreRejected() {
        assertThatIllegalArgumentException().isThrownBy(() -> LedgerEventDraft.audit("Admin.Read").actor(Actor.human("a"))
                .correlationId("c").provenance(new Provenance("identivyr-core", "admin-api")).outcome(Outcome.SUCCESS).build());
        assertThatIllegalArgumentException().isThrownBy(() -> LedgerEventDraft.audit("single").actor(Actor.human("a"))
                .correlationId("c").provenance(new Provenance("identivyr-core", "admin-api")).outcome(Outcome.SUCCESS).build());
        assertThatIllegalArgumentException().isThrownBy(() -> valid().correlationId("has space").build());
        assertThatIllegalArgumentException().isThrownBy(() -> valid().correlationId("x".repeat(65)).build());
        assertThatIllegalArgumentException().isThrownBy(() -> valid().schemaVersion(0).build());
        assertThatIllegalArgumentException().isThrownBy(() -> valid().occurredAt(Instant.parse("1999-12-31T23:59:59Z")).build());
        assertThatIllegalArgumentException().isThrownBy(() -> valid().relatedEventIds(List.of(Fixtures.fixedDraft().eventId())).build());
        UUID id = UUID.randomUUID();
        assertThatIllegalArgumentException().isThrownBy(() -> valid().relatedEventIds(List.of(id, id)).build());
        assertThatNullPointerException().isThrownBy(() -> valid().outcome(null).build());
        assertThatNullPointerException().isThrownBy(() -> valid().actor(null).build());
        assertThatIllegalArgumentException().isThrownBy(() -> Actor.human(""));
        assertThatIllegalArgumentException().isThrownBy(() -> Actor.human("tab\there"));
        assertThatIllegalArgumentException().isThrownBy(() -> new Target("Bad Type", "x"));
        assertThatIllegalArgumentException().isThrownBy(() -> new Provenance("identivyr core", "admin-api"));
    }

    @Test
    @DisplayName("The draft's constructor validates too, so validation cannot be bypassed")
    void constructorValidates() {
        LedgerEventDraft d = Fixtures.fixedDraft();
        assertThatIllegalArgumentException().isThrownBy(() -> new LedgerEventDraft(d.eventId(), d.recordClass(), d.eventType(),
                d.schemaVersion(), Instant.parse("2026-12-07T10:15:30.1234567Z"), d.actor(), d.correlationId(),
                d.provenance(), d.target(), d.outcome(), d.payload(), d.relatedEventIds()));
    }

    @Test
    @DisplayName("Hashes are 32 bytes and render as lower-case hex")
    void hashes() {
        assertThat(LedgerHash.GENESIS.hex()).isEqualTo("00".repeat(32));
        assertThatIllegalArgumentException().isThrownBy(() -> LedgerHash.of(new byte[31]));
        assertThatIllegalArgumentException().isThrownBy(() -> LedgerHash.ofHex("AB".repeat(32)));
        assertThat(LedgerHash.ofHex("ab".repeat(32))).isEqualTo(LedgerHash.ofHex("ab".repeat(32)));
    }
}
