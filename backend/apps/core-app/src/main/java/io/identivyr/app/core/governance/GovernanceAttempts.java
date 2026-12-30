package io.identivyr.app.core.governance;

import io.identivyr.app.core.persistence.JdbcLedger;
import io.identivyr.evidence.Actor;
import io.identivyr.evidence.LedgerEventDraft;
import io.identivyr.evidence.Outcome;
import io.identivyr.evidence.Payload;
import io.identivyr.evidence.Target;
import io.identivyr.governance.Declarations;
import java.nio.charset.StandardCharsets;
import java.util.UUID;
import java.util.regex.Pattern;
import javax.sql.DataSource;

/**
 * What the ledger keeps of an attempt to evaluate, also when it records no evaluation (FR-103): one event when it begins,
 * one when it ends without an evaluation. One that ends with an evaluation has the event of {@link GovernanceHistory}.
 * An attempt with neither is still running, or was stopped: nobody recorded how it ended.
 *
 * <p>The events hold codes written in the program, and the version and digest of the declarations: never their content.
 */
final class GovernanceAttempts {

    static final String STARTED = "governance.evaluation_started";
    static final String REFUSED = "governance.evaluation_refused";
    static final String FAILED = "governance.evaluation_failed";
    static final String UNEXPECTED = "unexpected-error";
    static final String TARGET = "governance_evaluation";
    private static final Pattern CODE = Pattern.compile("[a-z][a-z0-9:-]{0,63}");

    private final JdbcLedger ledger;

    GovernanceAttempts(DataSource dataSource) {
        this.ledger = new JdbcLedger(dataSource);
    }

    /**
     * The identifier of the event that ends an attempt, with or without an evaluation. It is computed from the attempt:
     * it is found without a search, and the ledger, whose identifiers are unique, cannot hold two.
     */
    static UUID endOf(UUID attempt) {
        return UUID.nameUUIDFromBytes(("governance-attempt-end:" + attempt).getBytes(StandardCharsets.US_ASCII));
    }

    /** In a transaction of its own: what happens to the evaluation cannot take it away. */
    void started(UUID attempt) {
        ledger.append(event(STARTED, attempt).outcome(Outcome.SUCCESS).build());
    }

    /**
     * The attempt recorded no evaluation. If it did after all (the answer to its commit was lost), the ledger refuses this
     * event: it waits for a commit under way, and has the end already.
     *
     * @param declarations null if no valid document was read
     */
    void ended(UUID attempt, String type, String reason, Declarations declarations) {
        Payload.Builder payload = Payload.builder().put("reason", reason(reason));
        if (declarations != null) {
            payload.put("declarations_version", declarations.version()).put("declarations_digest", declarations.digest());
        }
        ledger.append(event(type, attempt).eventId(endOf(attempt)).outcome(Outcome.FAILURE).payload(payload.build()).build());
    }

    /** Only a code is kept: anything else could repeat what the declarations or a source say. */
    static String reason(String code) {
        return code != null && CODE.matcher(code).matches() ? code : UNEXPECTED;
    }

    private static LedgerEventDraft.Builder event(String type, UUID attempt) {
        return LedgerEventDraft.evidence(type).actor(Actor.system("identivyr-core")).correlationId(attempt.toString())
                .provenance(GovernanceHistory.PROVENANCE).target(new Target(TARGET, attempt.toString()));
    }
}
