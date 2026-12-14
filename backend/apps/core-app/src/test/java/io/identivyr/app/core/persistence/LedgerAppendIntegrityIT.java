package io.identivyr.app.core.persistence;

import static org.assertj.core.api.Assertions.assertThat;

import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.identivyr.evidence.Actor;
import io.identivyr.evidence.ChainVerifier;
import io.identivyr.evidence.IntegrityFinding;
import io.identivyr.evidence.IntegrityReport;
import io.identivyr.evidence.LedgerEventDraft;
import io.identivyr.evidence.LedgerUnavailableException;
import io.identivyr.evidence.Outcome;
import io.identivyr.evidence.Provenance;
import java.sql.Connection;
import java.sql.SQLException;
import java.sql.Statement;
import java.time.Clock;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/**
 * Review corrections R01 and R02 (M0.3): what the runtime role can do with the SQL it is allowed
 * (INSERT on the ledger), on a real platform database. The ledger head must advance only for an
 * event that is actually stored, every statement shape must leave head and events consistent, and
 * a target must be either fully present or fully absent.
 *
 * <p>Every test ends by checking the structural invariant: the head names the last stored event
 * (sequence and hash), sequences are gap-free from 1, and each event's previous hash is the stored
 * hash of the event before it.
 */
class LedgerAppendIntegrityIT {

    private static final PlatformTestDatabase DB = PlatformTestDatabase.dedicated();
    private static final JdbcLedger LEDGER = new JdbcLedger(new SingleConnectionDataSource(DB));

    @AfterAll
    static void stop() {
        DB.close();
    }

    @BeforeEach
    void twoEvents() {
        DB.resetLedger();
        LEDGER.append(LedgerTestEvents.draft(1));
        LEDGER.append(LedgerTestEvents.draft(2));
    }

    // --- R01: the head advances only with a stored event ---------------------------------------

    @Test
    @DisplayName("R01: INSERT ... ON CONFLICT (event_id) DO NOTHING that skips the row leaves the head unchanged")
    void skippedInsertOnEventIdConflictKeepsTheHead() throws SQLException {
        String headBefore = head();

        int inserted = appUpdate(insertNext("(SELECT event_id FROM identivyr.ledger_event WHERE sequence = 1)")
                + " ON CONFLICT (event_id) DO NOTHING");

        assertThat(inserted).isZero();
        assertThat(head()).isEqualTo(headBefore);
        assertStructurallyConsistent();
        // The next regular append continues the chain without a gap, and the chain verifies.
        LEDGER.append(LedgerTestEvents.draft(3));
        assertStructurallyConsistent();
        assertThat(ChainVerifier.verify(LEDGER, null, Clock.systemUTC()).status()).isEqualTo(IntegrityReport.Status.VERIFIED);
    }

    @Test
    @DisplayName("R01: INSERT ... ON CONFLICT DO NOTHING without a conflict target that skips the row leaves the head unchanged")
    void skippedInsertWithoutConflictTargetKeepsTheHead() throws SQLException {
        String headBefore = head();

        int inserted = appUpdate(insertNext("(SELECT event_id FROM identivyr.ledger_event WHERE sequence = 2)")
                + " ON CONFLICT DO NOTHING");

        assertThat(inserted).isZero();
        assertThat(head()).isEqualTo(headBefore);
        assertStructurallyConsistent();
    }

    @Test
    @DisplayName("R01: a multi-row INSERT that extends the chain by more than one event is rejected as a whole")
    void multiRowChainExtensionIsRejected() throws SQLException {
        String headBefore = head();
        // Second row links to the first row's hash ('cd' x 32), as a well-behaved client would.
        String sql = "INSERT INTO identivyr.ledger_event (" + COLUMNS + ") VALUES "
                + row("(SELECT last_sequence + 1 FROM identivyr.ledger_head)", "gen_random_uuid()",
                        "(SELECT last_hash FROM identivyr.ledger_head)", "'cd'")
                + ", "
                + row("(SELECT last_sequence + 2 FROM identivyr.ledger_head)", "gen_random_uuid()",
                        "decode(repeat('cd', 32), 'hex')", "'ce'");

        assertThat(appSqlState(sql)).isEqualTo("23000");
        assertThat(head()).isEqualTo(headBefore);
        assertThat(count()).isEqualTo(2);
        assertStructurallyConsistent();
    }

    @Test
    @DisplayName("R01: a multi-row INSERT of two candidates for the same position stores at most one, with the head on it")
    void multiRowSamePositionKeepsHeadAndEventsConsistent() throws SQLException {
        String sql = "INSERT INTO identivyr.ledger_event (" + COLUMNS + ") VALUES "
                + row("(SELECT last_sequence + 1 FROM identivyr.ledger_head)", "gen_random_uuid()",
                        "(SELECT last_hash FROM identivyr.ledger_head)", "'cd'")
                + ", "
                + row("(SELECT last_sequence + 1 FROM identivyr.ledger_head)", "gen_random_uuid()",
                        "(SELECT last_hash FROM identivyr.ledger_head)", "'ce'")
                + " ON CONFLICT DO NOTHING";

        // Both rows pass the BEFORE check (the head has not moved yet); the second conflicts with the
        // first on the sequence key and is skipped; the head advances once, for the stored row.
        assertThat(appSqlStateOrNull(sql)).isNull();
        assertThat(count()).isEqualTo(3);
        assertStructurallyConsistent();
        // Without ON CONFLICT the same statement is rejected as a whole.
        assertThat(appSqlState(sql.replace(" ON CONFLICT DO NOTHING", "").replace("'cd'", "'cf'").replace("'ce'", "'c0'")))
                .isEqualTo("23505");
        assertThat(count()).isEqualTo(3);
        assertStructurallyConsistent();
    }

    @Test
    @DisplayName("R01: concurrent direct inserts for the same position, without the advisory lock, cannot fork the chain")
    void concurrentDirectInsertsCannotFork() throws Exception {
        try (Connection first = DB.app(); Connection second = DB.app()) {
            first.setAutoCommit(false);
            second.setAutoCommit(false);
            String sql = insertNext("gen_random_uuid()");
            try (Statement s = first.createStatement()) {
                assertThat(s.executeUpdate(sql)).isEqualTo(1);
            }
            // The second insert waits on the head row locked by the first transaction.
            CompletableFuture<String> other = CompletableFuture.supplyAsync(() -> {
                try (Statement s = second.createStatement()) {
                    s.executeUpdate(sql.replace("'cd'", "'ce'"));
                    second.commit();
                    return null;
                } catch (SQLException e) {
                    return e.getSQLState();
                }
            });
            Thread.sleep(500);
            assertThat(other).isNotDone();
            first.commit();
            // Its subquery saw the old head, so after the first commit it no longer continues the chain.
            assertThat(other.get(10, TimeUnit.SECONDS)).isEqualTo("23000");
            second.rollback();
        }
        assertThat(count()).isEqualTo(3);
        assertStructurallyConsistent();
    }

    // --- R02: a target is fully present or fully absent ---------------------------------------

    @Test
    @DisplayName("R02: a target type without a target id is rejected")
    void targetTypeWithoutIdIsRejected() throws SQLException {
        assertThat(appSqlState(insertNext("gen_random_uuid()", "'admin_session'", "NULL"))).isEqualTo("23514");
        assertStructurallyConsistent();
    }

    @Test
    @DisplayName("R02: a target id without a target type is rejected")
    void targetIdWithoutTypeIsRejected() throws SQLException {
        assertThat(appSqlState(insertNext("gen_random_uuid()", "NULL", "'someone'"))).isEqualTo("23514");
        assertStructurallyConsistent();
    }

    @Test
    @DisplayName("R02: an invalid target type is rejected even with an id")
    void invalidTargetTypeIsRejected() throws SQLException {
        assertThat(appSqlState(insertNext("gen_random_uuid()", "'Not-Valid'", "'x'"))).isEqualTo("23514");
    }

    @Test
    @DisplayName("R02: both target fields absent, or both present and valid, are accepted")
    void consistentTargetsAreAccepted() throws SQLException {
        assertThat(appUpdate(insertNext("gen_random_uuid()", "NULL", "NULL"))).isEqualTo(1);
        assertThat(appUpdate(insertNext("gen_random_uuid()", "'admin_session'", "'someone'"))).isEqualTo(1);
        assertStructurallyConsistent();
    }

    // --- R02: stored records are decoded completely or reported, never partially -------------

    @Test
    @DisplayName("R02: a stray target id on an event without target is reported as MALFORMED_RECORD, not silently dropped")
    void strayTargetIdIsReportedNotDropped() {
        LEDGER.append(LedgerEventDraft.audit("test.no.target").actor(Actor.system("ledger-test")).correlationId("c3")
                .provenance(new Provenance("identivyr-core", "test")).outcome(Outcome.SUCCESS).build());
        String constraint = DB.superuser("SELECT pg_get_constraintdef(oid) FROM pg_constraint WHERE conname = 'ledger_event_target_ck'");
        try {
            // Only someone who can change the schema (owner, migrator, superuser) can store this row.
            DB.superuser("ALTER TABLE identivyr.ledger_event DROP CONSTRAINT ledger_event_target_ck; "
                    + "SET session_replication_role = replica; "
                    + "UPDATE identivyr.ledger_event SET target_id = 'planted' WHERE sequence = 3");

            // Before R02 the decoder ignored target_id when target_type was NULL, so the hash still
            // matched and this report was VERIFIED.
            IntegrityReport report = ChainVerifier.verify(LEDGER, null, Clock.systemUTC());
            assertThat(report.status()).isEqualTo(IntegrityReport.Status.FAILED);
            assertThat(report.findings()).extracting(IntegrityFinding::kind, IntegrityFinding::sequence)
                    .containsExactly(org.assertj.core.groups.Tuple.tuple(IntegrityFinding.Kind.MALFORMED_RECORD, 3L));
            assertThat(report.findings().getFirst().detail()).doesNotContain("planted");
            // The read API refuses the page rather than showing a partially decoded event.
            assertThatThrownBy(() -> LEDGER.readAfter(0, 10, null))
                    .isInstanceOf(LedgerUnavailableException.class)
                    .hasMessageContaining("sequence 3 is malformed")
                    .hasMessageNotContaining("planted");
        } finally {
            DB.resetLedger();
            DB.superuser("ALTER TABLE identivyr.ledger_event ADD CONSTRAINT ledger_event_target_ck " + constraint);
        }
    }

    // --- helpers -------------------------------------------------------------------------------

    static final String COLUMNS = "sequence, event_id, record_class, event_type, schema_version, occurred_at, actor_type, "
            + "actor_id, correlation_id, source_component, source_channel, target_type, target_id, outcome, payload, "
            + "related_event_ids, hash_version, prev_hash, hash";

    /** An insert at the next position, linked to the current head; the hash is arbitrary ('cd' x 32). */
    private static String insertNext(String eventId) {
        return insertNext(eventId, "'test_target'", "'t'");
    }

    private static String insertNext(String eventId, String targetType, String targetId) {
        return "INSERT INTO identivyr.ledger_event (" + COLUMNS + ") VALUES "
                + row("(SELECT last_sequence + 1 FROM identivyr.ledger_head)", eventId,
                        "(SELECT last_hash FROM identivyr.ledger_head)", "'cd'", targetType, targetId);
    }

    private static String row(String sequence, String eventId, String prevHash, String hashByte) {
        return row(sequence, eventId, prevHash, hashByte, "'test_target'", "'t'");
    }

    private static String row(String sequence, String eventId, String prevHash, String hashByte, String targetType, String targetId) {
        return "(" + sequence + ", " + eventId + ", 'AUDIT', 'test.direct', 1, now(), 'SYSTEM', 'direct-sql', 'c1', "
                + "'identivyr-core', 'test', " + targetType + ", " + targetId + ", 'SUCCESS', '{}', '{}'::uuid[], 1, "
                + prevHash + ", decode(repeat(" + hashByte + ", 32), 'hex'))";
    }

    private static int appUpdate(String sql) throws SQLException {
        try (Connection app = DB.app(); Statement statement = app.createStatement()) {
            return statement.executeUpdate(sql);
        }
    }

    private static String appSqlState(String sql) {
        String state = appSqlStateOrNull(sql);
        assertThat(state).as("statement must be rejected").isNotNull();
        return state;
    }

    private static String appSqlStateOrNull(String sql) {
        try {
            appUpdate(sql);
            return null;
        } catch (SQLException e) {
            return e.getSQLState();
        }
    }

    private static String head() {
        return DB.superuser("SELECT last_sequence || ':' || encode(last_hash, 'hex') FROM identivyr.ledger_head");
    }

    private static long count() {
        return Long.parseLong(DB.superuser("SELECT count(*) FROM identivyr.ledger_event"));
    }

    /** Head names the last stored event, sequences are gap-free from 1, and every link uses the stored hash. */
    private static void assertStructurallyConsistent() {
        assertThat(DB.superuser("SELECT coalesce(max(sequence), 0) || ':' || encode(coalesce("
                + "(SELECT hash FROM identivyr.ledger_event ORDER BY sequence DESC LIMIT 1), decode(repeat('00', 32), 'hex')), 'hex') "
                + "FROM identivyr.ledger_event")).as("head names the last stored event").isEqualTo(head());
        assertThat(DB.superuser("SELECT count(*) = coalesce(max(sequence), 0) AND coalesce(min(sequence), 1) = 1 FROM identivyr.ledger_event"))
                .as("gap-free sequences from 1").isEqualTo("t");
        assertThat(DB.superuser("SELECT count(*) FROM identivyr.ledger_event e LEFT JOIN identivyr.ledger_event p "
                + "ON p.sequence = e.sequence - 1 WHERE e.prev_hash IS DISTINCT FROM coalesce(p.hash, decode(repeat('00', 32), 'hex'))"))
                .as("every link uses the stored previous hash").isEqualTo("0");
    }
}
