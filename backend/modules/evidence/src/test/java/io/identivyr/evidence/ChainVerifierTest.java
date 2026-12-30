package io.identivyr.evidence;

import static org.assertj.core.api.Assertions.assertThat;

import io.identivyr.evidence.IntegrityFinding.Kind;
import io.identivyr.evidence.IntegrityReport.CheckpointResult;
import io.identivyr.evidence.IntegrityReport.Status;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

class ChainVerifierTest {

    private static final Clock CLOCK = Clock.fixed(Instant.parse("2026-12-07T12:00:00Z"), ZoneOffset.UTC);

    private static IntegrityReport verify(List<LedgerEvent> events, LedgerHead head, Checkpoint checkpoint) {
        var verifier = new ChainVerifier(checkpoint, CLOCK);
        events.forEach(verifier::accept);
        return verifier.finish(head);
    }

    private static IntegrityReport verify(List<LedgerEvent> events) {
        return verify(events, Fixtures.headOf(events), null);
    }

    private static List<Kind> kinds(IntegrityReport report) {
        return report.findings().stream().map(IntegrityFinding::kind).toList();
    }

    @Test
    @DisplayName("An intact chain and an empty ledger verify")
    void intactChainVerifies() {
        List<LedgerEvent> chain = Fixtures.chain(10);
        IntegrityReport report = verify(chain);

        assertThat(report.status()).isEqualTo(Status.VERIFIED);
        assertThat(report.eventCount()).isEqualTo(10);
        assertThat(report.lastSequence()).isEqualTo(10);
        assertThat(report.lastHash()).isEqualTo(chain.getLast().hash());
        assertThat(report.findings()).isEmpty();
        assertThat(verify(List.of()).status()).isEqualTo(Status.VERIFIED);
    }

    @Test
    @DisplayName("A modified event is detected at its own position (hash mismatch)")
    void modifiedEventIsDetected() {
        List<LedgerEvent> chain = new ArrayList<>(Fixtures.chain(10));
        chain.set(4, Fixtures.withPayload(chain.get(4), "{\"n\":999}"));

        IntegrityReport report = verify(chain);

        assertThat(report.status()).isEqualTo(Status.FAILED);
        assertThat(report.findings()).singleElement().satisfies(f -> {
            assertThat(f.kind()).isEqualTo(Kind.HASH_MISMATCH);
            assertThat(f.sequence()).isEqualTo(5);
        });
    }

    @Test
    @DisplayName("A modified event whose hash was recomputed breaks the link to the next event")
    void modifiedEventWithRecomputedHashIsDetected() {
        List<LedgerEvent> chain = new ArrayList<>(Fixtures.chain(10));
        LedgerEvent original = chain.get(4);
        chain.set(4, LedgerEvent.seal(5, original.prevHash(), Fixtures.draft(500)));

        assertThat(kinds(verify(chain))).containsExactly(Kind.BROKEN_LINK);
        assertThat(verify(chain).findings().getFirst().sequence()).isEqualTo(6);
    }

    @Test
    @DisplayName("Reordered events are detected (content swapped between two positions)")
    void reorderedEventsAreDetected() {
        List<LedgerEvent> chain = new ArrayList<>(Fixtures.chain(10));
        LedgerEvent third = chain.get(2);
        LedgerEvent seventh = chain.get(6);
        chain.set(2, Fixtures.atPosition(seventh, third));
        chain.set(6, Fixtures.atPosition(third, seventh));

        IntegrityReport report = verify(chain);

        assertThat(report.status()).isEqualTo(Status.FAILED);
        assertThat(kinds(report)).contains(Kind.BROKEN_LINK, Kind.HASH_MISMATCH);
        assertThat(report.findings()).extracting(IntegrityFinding::sequence).contains(3L, 7L);
    }

    @Test
    @DisplayName("A deleted event in the middle is detected (sequence gap and broken link)")
    void deletedMiddleEventIsDetected() {
        List<LedgerEvent> chain = new ArrayList<>(Fixtures.chain(10));
        chain.remove(4);

        assertThat(kinds(verify(chain))).containsExactly(Kind.SEQUENCE_GAP, Kind.BROKEN_LINK);
    }

    @Test
    @DisplayName("A deleted first event is detected")
    void deletedFirstEventIsDetected() {
        List<LedgerEvent> chain = new ArrayList<>(Fixtures.chain(5));
        chain.removeFirst();

        assertThat(kinds(verify(chain))).containsExactly(Kind.SEQUENCE_GAP, Kind.BROKEN_LINK);
    }

    @Test
    @DisplayName("Deleting the newest events without updating the head is detected (head mismatch)")
    void suffixTruncationWithStaleHeadIsDetected() {
        List<LedgerEvent> chain = Fixtures.chain(10);
        LedgerHead head = Fixtures.headOf(chain);

        IntegrityReport report = verify(chain.subList(0, 7), head, null);

        assertThat(kinds(report)).containsExactly(Kind.HEAD_MISMATCH);
    }

    @Test
    @DisplayName("Truncation of every event with a stale head is detected")
    void fullTruncationWithStaleHeadIsDetected() {
        List<LedgerEvent> chain = Fixtures.chain(3);

        assertThat(kinds(verify(List.of(), Fixtures.headOf(chain), null))).containsExactly(Kind.HEAD_MISMATCH);
    }

    @Test
    @DisplayName("LIMITATION: deleting the newest events together with the head is NOT detected without a checkpoint")
    void suffixTruncationWithConsistentHeadIsNotDetected() {
        List<LedgerEvent> truncated = Fixtures.chain(10).subList(0, 7);

        IntegrityReport report = verify(truncated, Fixtures.headOf(truncated), null);

        assertThat(report.status()).isEqualTo(Status.VERIFIED);
        assertThat(IntegrityReport.LIMITATIONS).anyMatch(l -> l.contains("deleting the newest events together with the head"));
    }

    @Test
    @DisplayName("LIMITATION: a complete rewrite with recomputed hashes is NOT detected without a checkpoint")
    void completeRewriteIsNotDetected() {
        List<LedgerEvent> rewritten = new ArrayList<>();
        LedgerHash prev = LedgerHash.GENESIS;
        for (int i = 1; i <= 10; i++) {
            LedgerEvent event = LedgerEvent.seal(i, prev, Fixtures.draft(1000 + i));
            rewritten.add(event);
            prev = event.hash();
        }

        assertThat(verify(rewritten).status()).isEqualTo(Status.VERIFIED);
    }

    @Test
    @DisplayName("An external checkpoint detects a complete rewrite up to the checkpoint")
    void checkpointDetectsRewrite() {
        List<LedgerEvent> original = Fixtures.chain(10);
        Checkpoint checkpoint = new Checkpoint(8, original.get(7).hash());
        List<LedgerEvent> rewritten = new ArrayList<>();
        LedgerHash prev = LedgerHash.GENESIS;
        for (int i = 1; i <= 10; i++) {
            LedgerEvent event = LedgerEvent.seal(i, prev, Fixtures.draft(i == 3 ? 333 : i));
            rewritten.add(event);
            prev = event.hash();
        }

        IntegrityReport report = verify(rewritten, Fixtures.headOf(rewritten), checkpoint);

        assertThat(report.checkpoint()).isEqualTo(CheckpointResult.FAILED);
        assertThat(kinds(report)).containsExactly(Kind.CHECKPOINT_MISMATCH);
    }

    @Test
    @DisplayName("An external checkpoint detects deletion of the newest events together with the head")
    void checkpointDetectsConsistentTruncation() {
        List<LedgerEvent> chain = Fixtures.chain(10);
        Checkpoint checkpoint = new Checkpoint(9, chain.get(8).hash());
        List<LedgerEvent> truncated = chain.subList(0, 7);

        IntegrityReport report = verify(truncated, Fixtures.headOf(truncated), checkpoint);

        assertThat(kinds(report)).containsExactly(Kind.CHECKPOINT_BEYOND_HEAD);
        assertThat(report.checkpoint()).isEqualTo(CheckpointResult.FAILED);
    }

    @Test
    @DisplayName("A matching checkpoint is reported; events after it keep the chain-only guarantee")
    void matchingCheckpoint() {
        List<LedgerEvent> chain = Fixtures.chain(10);

        IntegrityReport report = verify(chain, Fixtures.headOf(chain), new Checkpoint(6, chain.get(5).hash()));

        assertThat(report.status()).isEqualTo(Status.VERIFIED);
        assertThat(report.checkpoint()).isEqualTo(CheckpointResult.MATCHED);
    }

    @Test
    @DisplayName("Unsupported hash versions are reported, not trusted")
    void unsupportedVersion() {
        List<LedgerEvent> chain = new ArrayList<>(Fixtures.chain(2));
        LedgerEvent e = chain.get(1);
        chain.set(1, new LedgerEvent(e.sequence(), e.eventId(), e.recordClass(), e.eventType(), e.schemaVersion(),
                e.occurredAt(), e.actor(), e.correlationId(), e.provenance(), e.target(), e.outcome(), e.payloadJson(),
                e.relatedEventIds(), 9, e.prevHash(), e.hash()));

        assertThat(kinds(verify(chain))).containsExactly(Kind.UNSUPPORTED_HASH_VERSION);
    }

    @Test
    @DisplayName("Findings are capped; the total is still counted")
    void findingsAreCapped() {
        List<LedgerEvent> chain = new ArrayList<>(Fixtures.chain(150));
        chain.replaceAll(e -> Fixtures.withPayload(e, "{}"));

        IntegrityReport report = verify(chain);

        assertThat(report.findings()).hasSize(ChainVerifier.MAX_FINDINGS);
        assertThat(report.totalFindings()).isEqualTo(150);
    }

    @Test
    @DisplayName("R02: a record the reader cannot decode fails the report; the next link is checked against its stored hash")
    void malformedRecordFailsAndChainContinues() {
        List<LedgerEvent> chain = Fixtures.chain(5);
        var verifier = new ChainVerifier(null, CLOCK);
        for (LedgerEvent event : chain) {
            if (event.sequence() == 3) {
                verifier.malformed(3, event.hash(), "target type and target id must be both present or both absent");
            } else {
                verifier.event(event);
            }
        }

        IntegrityReport report = verifier.finish(Fixtures.headOf(chain));

        assertThat(report.status()).isEqualTo(Status.FAILED);
        assertThat(report.findings()).extracting(IntegrityFinding::kind, IntegrityFinding::sequence)
                .containsExactly(org.assertj.core.groups.Tuple.tuple(Kind.MALFORMED_RECORD, 3L));
        assertThat(report.eventCount()).isEqualTo(5);
    }

    @Test
    @DisplayName("R02: a malformed record whose stored hash cannot be decoded also breaks the next link")
    void malformedRecordWithoutReadableHash() {
        List<LedgerEvent> chain = Fixtures.chain(3);
        var verifier = new ChainVerifier(null, CLOCK);
        verifier.event(chain.get(0));
        verifier.malformed(2, null, "a stored field cannot be decoded (IllegalArgumentException)");
        verifier.event(chain.get(2));

        IntegrityReport report = verifier.finish(Fixtures.headOf(chain));

        assertThat(report.findings()).extracting(IntegrityFinding::kind)
                .containsExactly(Kind.MALFORMED_RECORD, Kind.BROKEN_LINK);
    }

    @Test
    @DisplayName("ChainVerifier.verify reads the ledger through the reader port")
    void verifyThroughReader() {
        List<LedgerEvent> chain = Fixtures.chain(4);
        LedgerReader reader = new LedgerReader() {
            @Override
            public List<LedgerEvent> readAfter(long afterSequence, int limit, RecordClass recordClass) {
                throw new UnsupportedOperationException();
            }

            @Override
            public LedgerStretch search(long afterSequence, int stretch, int limit, LedgerSearch search) {
                throw new UnsupportedOperationException();
            }

            @Override
            public long countOtherTargets(long afterSequence, long through, LedgerSearch search, String targetType, List<String> prefixes, String member) {
                throw new UnsupportedOperationException();
            }

            @Override
            public long countWithPayload(long afterSequence, long through, LedgerSearch search, Target target, List<String> members) {
                throw new UnsupportedOperationException();
            }

            @Override
            public LedgerHead head() {
                return Fixtures.headOf(chain);
            }

            @Override
            public LedgerHead scan(LedgerRecordConsumer consumer) {
                chain.forEach(consumer::event);
                return head();
            }
        };

        IntegrityReport report = ChainVerifier.verify(reader, null, CLOCK);

        assertThat(report.verified()).isTrue();
        assertThat(report.verifiedAt()).isEqualTo(CLOCK.instant());
        assertThat(report.checkpoint()).isEqualTo(CheckpointResult.NOT_PROVIDED);
    }
}
