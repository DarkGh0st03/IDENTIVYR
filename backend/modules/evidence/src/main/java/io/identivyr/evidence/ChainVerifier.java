package io.identivyr.evidence;

import io.identivyr.evidence.IntegrityFinding.Kind;
import java.time.Clock;
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;

/**
 * Verifies the hash chain of the whole ledger, event by event, in sequence order.
 *
 * <p>For each event: the sequence follows the previous one without a gap (the first is 1), the
 * previous hash equals the previous event's stored hash ({@link LedgerHash#GENESIS} for the first),
 * and the stored hash equals the hash recomputed from the event's fields. At the end, the head must
 * name the last event, and an optional external {@link Checkpoint} must match.
 *
 * <p>Verification continues after a finding, so one report lists every problem (up to
 * {@link #MAX_FINDINGS}). Each event is linked to its predecessor's <em>stored</em> hash, so a
 * modified event produces one finding at its own position instead of failing every later link.
 *
 * <p>A record the reader cannot decode completely is reported as {@link Kind#MALFORMED_RECORD}
 * and the report FAILS; the chain continues from that record's stored hash, so the following
 * links are still checked.
 *
 * <p>Usage: {@code ChainVerifier.verify(reader, checkpoint)}, or feed records through
 * {@link #accept} and {@link #malformed}, and call {@link #finish}. Not thread-safe.
 */
public final class ChainVerifier implements LedgerRecordConsumer {

    public static final int MAX_FINDINGS = 100;

    private final Checkpoint checkpoint;
    private final Clock clock;
    private final List<IntegrityFinding> findings = new ArrayList<>();
    private long totalFindings;
    private long eventCount;
    private long expectedSequence = 1;
    private LedgerHash previousHash = LedgerHash.GENESIS;
    private long lastSequence;
    private LedgerHash lastHash = LedgerHash.GENESIS;
    private boolean checkpointSeen;
    private boolean checkpointMatched;
    private boolean finished;

    public ChainVerifier(Checkpoint checkpoint, Clock clock) {
        this.checkpoint = checkpoint;
        this.clock = Objects.requireNonNull(clock, "clock");
    }

    /** Verifies the ledger behind {@code reader}; {@code checkpoint} may be {@code null}. */
    public static IntegrityReport verify(LedgerReader reader, Checkpoint checkpoint, Clock clock) {
        var verifier = new ChainVerifier(checkpoint, clock);
        LedgerHead head = reader.scan(verifier);
        return verifier.finish(head);
    }

    @Override
    public void event(LedgerEvent event) {
        accept(event);
    }

    public void accept(LedgerEvent event) {
        long sequence = event.sequence();
        position(sequence);
        if (event.hashVersion() != LedgerHashing.VERSION) {
            find(Kind.UNSUPPORTED_HASH_VERSION, sequence, "hash version " + event.hashVersion());
        } else {
            if (!event.prevHash().equals(previousHash)) {
                find(Kind.BROKEN_LINK, sequence, lastSequence == 0
                        ? "first event does not start from the genesis hash"
                        : previousHash == null
                                ? "the stored hash of sequence " + lastSequence + " cannot be decoded"
                                : "previous hash differs from the stored hash of sequence " + lastSequence);
            }
            if (!LedgerHashing.recompute(event).equals(event.hash())) {
                find(Kind.HASH_MISMATCH, sequence, "stored hash differs from the recomputed hash");
            }
        }
        advance(sequence, event.hash());
    }

    @Override
    public void malformed(long sequence, LedgerHash storedHash, String reason) {
        position(sequence);
        find(Kind.MALFORMED_RECORD, sequence, reason);
        advance(sequence, storedHash);
    }

    private void position(long sequence) {
        if (finished) {
            throw new IllegalStateException("verification already finished");
        }
        eventCount++;
        if (sequence != expectedSequence) {
            find(Kind.SEQUENCE_GAP, sequence, sequence > expectedSequence
                    ? "expected sequence " + expectedSequence
                    : "sequence out of order; expected " + expectedSequence);
        }
    }

    /** Moves to the record at {@code sequence}; {@code storedHash} is null if it cannot be decoded. */
    private void advance(long sequence, LedgerHash storedHash) {
        if (checkpoint != null && sequence == checkpoint.sequence()) {
            checkpointSeen = true;
            checkpointMatched = checkpoint.hash().equals(storedHash);
            if (!checkpointMatched) {
                find(Kind.CHECKPOINT_MISMATCH, sequence, "event hash differs from the checkpoint");
            }
        }
        previousHash = storedHash;
        lastHash = storedHash;
        lastSequence = sequence;
        expectedSequence = sequence + 1;
    }

    public IntegrityReport finish(LedgerHead head) {
        Objects.requireNonNull(head, "head");
        finished = true;
        if (head.lastSequence() != lastSequence || !head.lastHash().equals(lastHash)) { // lastHash may be null
            find(Kind.HEAD_MISMATCH, head.lastSequence(), "head names sequence " + head.lastSequence()
                    + ", last event is " + lastSequence);
        }
        IntegrityReport.CheckpointResult checkpointResult = IntegrityReport.CheckpointResult.NOT_PROVIDED;
        if (checkpoint != null) {
            if (!checkpointSeen) {
                if (checkpoint.sequence() > lastSequence) {
                    find(Kind.CHECKPOINT_BEYOND_HEAD, checkpoint.sequence(), "last event is " + lastSequence);
                } else {
                    find(Kind.CHECKPOINT_NOT_FOUND, checkpoint.sequence(), "no event has this sequence");
                }
            }
            checkpointResult = checkpointSeen && checkpointMatched
                    ? IntegrityReport.CheckpointResult.MATCHED
                    : IntegrityReport.CheckpointResult.FAILED;
        }
        return new IntegrityReport(
                totalFindings == 0 ? IntegrityReport.Status.VERIFIED : IntegrityReport.Status.FAILED,
                LedgerHashing.VERSION, clock.instant(), eventCount, lastSequence, lastHash, head,
                checkpointResult, findings, totalFindings);
    }

    private void find(Kind kind, long sequence, String detail) {
        totalFindings++;
        if (findings.size() < MAX_FINDINGS) {
            findings.add(new IntegrityFinding(kind, sequence, detail));
        }
    }
}
