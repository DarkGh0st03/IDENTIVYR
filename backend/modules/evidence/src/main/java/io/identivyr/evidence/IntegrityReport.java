package io.identivyr.evidence;

import java.time.Instant;
import java.util.List;
import java.util.Objects;

/**
 * Result of a full chain verification.
 *
 * @param status {@code VERIFIED} when no finding was made
 * @param hashVersion the hash encoding the verifier applies
 * @param verifiedAt when the verification finished
 * @param eventCount number of events read
 * @param lastSequence sequence of the last event read; 0 when the ledger is empty
 * @param lastHash stored hash of the last event read; record it outside the database to use it later.
 *     {@code null} only if the last record is malformed and its stored hash cannot be decoded
 *     as a {@link Checkpoint}
 * @param head the head as stored
 * @param checkpoint result of the checkpoint comparison
 * @param findings the first findings, in chain order (at most {@link ChainVerifier#MAX_FINDINGS})
 * @param totalFindings number of findings, including those not listed
 */
public record IntegrityReport(
        Status status,
        int hashVersion,
        Instant verifiedAt,
        long eventCount,
        long lastSequence,
        LedgerHash lastHash,
        LedgerHead head,
        CheckpointResult checkpoint,
        List<IntegrityFinding> findings,
        long totalFindings) {

    /**
     * What a {@code VERIFIED} result does and does not show (ADR-035). Part of every report so that
     * the result is not read as more than it is.
     */
    public static final List<String> LIMITATIONS = List.of(
            "Detects modified, reordered and deleted events, and events added at the end without the head, "
                    + "when they were changed outside the application's database role.",
            "Without an external checkpoint, deleting the newest events together with the head, or rewriting "
                    + "the whole ledger with recomputed hashes, cannot be detected: anyone who controls the "
                    + "database can do both.",
            "With a checkpoint recorded outside the database, rewriting or truncating the ledger up to that "
                    + "checkpoint is detected; events after the checkpoint keep the first limitation.");

    public enum Status { VERIFIED, FAILED }

    public enum CheckpointResult { NOT_PROVIDED, MATCHED, FAILED }

    public IntegrityReport {
        Objects.requireNonNull(status, "status");
        Objects.requireNonNull(verifiedAt, "verifiedAt");
        Objects.requireNonNull(head, "head");
        Objects.requireNonNull(checkpoint, "checkpoint");
        findings = List.copyOf(findings);
    }

    public boolean verified() {
        return status == Status.VERIFIED;
    }
}
