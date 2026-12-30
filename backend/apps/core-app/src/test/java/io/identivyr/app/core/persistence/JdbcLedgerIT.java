package io.identivyr.app.core.persistence;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.zaxxer.hikari.HikariConfig;
import com.zaxxer.hikari.HikariDataSource;
import io.identivyr.evidence.ChainVerifier;
import io.identivyr.evidence.Checkpoint;
import io.identivyr.evidence.IntegrityFinding;
import io.identivyr.evidence.IntegrityReport;
import io.identivyr.evidence.LedgerEvent;
import io.identivyr.evidence.LedgerEventDraft;
import io.identivyr.evidence.LedgerHash;
import io.identivyr.evidence.LedgerHead;
import io.identivyr.evidence.LedgerSearch;
import io.identivyr.evidence.LedgerStretch;
import io.identivyr.evidence.LedgerUnavailableException;
import io.identivyr.evidence.RecordClass;
import io.identivyr.testsupport.CommandOutput;
import java.lang.reflect.Method;
import java.lang.reflect.Proxy;
import java.sql.Connection;
import java.time.Clock;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.stream.LongStream;
import javax.sql.DataSource;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/**
 * The JDBC ledger adapter on a real platform database: append, read, concurrency, atomicity,
 * failure reporting, and what the hash chain does and does not detect when someone with full
 * database control (the superuser, bypassing privileges and triggers) changes the ledger
 * (ADR-035; SR-029, SR-030).
 */
class JdbcLedgerIT {

    private static final PlatformTestDatabase DB = PlatformTestDatabase.dedicated();
    private static final HikariDataSource POOL = pool(DB.jdbcUrl());
    private static final JdbcLedger LEDGER = new JdbcLedger(POOL);
    private static final Clock CLOCK = Clock.systemUTC();

    @AfterAll
    static void stop() {
        POOL.close();
        DB.close();
    }

    @BeforeEach
    void emptyLedger() {
        DB.resetLedger();
    }

    private static HikariDataSource pool(String url) {
        HikariConfig config = new HikariConfig();
        config.setJdbcUrl(url);
        config.setUsername("identivyr_app");
        config.setPassword(DB.appPassword());
        config.setMaximumPoolSize(10);
        config.setConnectionTimeout(5_000);
        return new HikariDataSource(config);
    }

    private static List<LedgerEvent> append(int count) {
        List<LedgerEvent> events = new ArrayList<>();
        for (int i = 1; i <= count; i++) {
            events.add(LEDGER.append(LedgerTestEvents.draft(i)));
        }
        return events;
    }

    private static IntegrityReport verify(Checkpoint checkpoint) {
        return ChainVerifier.verify(LEDGER, checkpoint, CLOCK);
    }

    private static List<IntegrityFinding.Kind> kinds(IntegrityReport report) {
        return report.findings().stream().map(IntegrityFinding::kind).toList();
    }

    // --- Append and read ----------------------------------------------------------------------

    @Test
    @DisplayName("Appended events are read back unchanged and the chain verifies")
    void appendAndReadBack() {
        List<LedgerEvent> appended = append(5);

        assertThat(LEDGER.readAfter(0, 100, null)).containsExactlyElementsOf(appended);
        assertThat(LEDGER.readAfter(2, 2, RecordClass.AUDIT)).containsExactlyElementsOf(appended.subList(2, 4));
        assertThat(LEDGER.readAfter(0, 10, RecordClass.EVIDENCE)).isEmpty();
        assertThat(appended.getFirst().prevHash()).isEqualTo(LedgerHash.GENESIS);
        assertThat(appended).extracting(LedgerEvent::sequence).containsExactly(1L, 2L, 3L, 4L, 5L);
        assertThat(LEDGER.head()).isEqualTo(new LedgerHead(5, appended.getLast().hash()));

        IntegrityReport report = verify(null);
        assertThat(report.verified()).isTrue();
        assertThat(report.eventCount()).isEqualTo(5);
    }

    @Test
    @DisplayName("A search sees one picture: an event added after it read the end is not in it, and does not look like a broken end")
    void aSearchSeesOnePicture() {
        append(3);
        List<LedgerEvent> added = new ArrayList<>();
        DataSource adding = proxy(DataSource.class, (method, arguments) -> {
            Object result = method.invoke(POOL, arguments);
            return !(result instanceof Connection c) ? result : proxy(Connection.class, (m, a) -> {
                if (m.getName().equals("prepareStatement") && a[0].toString().contains("max(sequence)")) { // the head was read
                    added.add(LEDGER.append(LedgerTestEvents.draft(4)));
                }
                return m.invoke(c, a);
            });
        });
        LedgerStretch found = new JdbcLedger(adding).search(0, 100, 10,
                new LedgerSearch(RecordClass.AUDIT, null, null, null, null, null, List.of(), null, null, null));
        assertThat(added).hasSize(1);
        assertThat(found.lastSequence()).isEqualTo(3);
        assertThat(found.through()).isEqualTo(3);
        assertThat(found.events()).extracting(LedgerEvent::sequence).containsExactly(1L, 2L, 3L);
    }

    private interface Call {
        Object on(Method method, Object[] arguments) throws Exception;
    }

    private static <T> T proxy(Class<T> type, Call call) {
        return type.cast(Proxy.newProxyInstance(JdbcLedgerIT.class.getClassLoader(), new Class<?>[] {type}, (p, m, a) -> call.on(m, a)));
    }

    @Test
    @DisplayName("Related events are stored and must exist")
    void relatedEvents() {
        LedgerEvent first = LEDGER.append(LedgerTestEvents.draft(1));
        LedgerEventDraft related = LedgerEventDraft.evidence("test.state.observed")
                .actor(first.actor()).correlationId("c2").provenance(first.provenance()).outcome(first.outcome())
                .relatedEventIds(List.of(first.eventId())).build();

        LedgerEvent stored = LEDGER.append(related);

        assertThat(LEDGER.readAfter(1, 1, RecordClass.EVIDENCE)).containsExactly(stored);
        assertThat(stored.relatedEventIds()).containsExactly(first.eventId());
    }

    @Test
    @DisplayName("Concurrent appends from many connections give a gapless, intact chain")
    void concurrentAppends() throws Exception {
        int threads = 8;
        int perThread = 25;
        try (ExecutorService executor = Executors.newFixedThreadPool(threads)) {
            List<Future<List<Long>>> results = new ArrayList<>();
            for (int t = 0; t < threads; t++) {
                int thread = t;
                results.add(executor.submit(() -> {
                    List<Long> sequences = new ArrayList<>();
                    for (int i = 0; i < perThread; i++) {
                        sequences.add(LEDGER.append(LedgerTestEvents.draft(thread * 1000L + i)).sequence());
                    }
                    return sequences;
                }));
            }
            List<Long> all = new ArrayList<>();
            for (Future<List<Long>> result : results) {
                all.addAll(result.get());
            }
            assertThat(all).containsExactlyInAnyOrderElementsOf(
                    LongStream.rangeClosed(1, threads * perThread).boxed().toList());
        }
        IntegrityReport report = verify(null);
        assertThat(report.verified()).isTrue();
        assertThat(report.eventCount()).isEqualTo(threads * perThread);
    }

    // --- Atomicity and failures ----------------------------------------------------------------

    @Test
    @DisplayName("A rejected append leaves no partial record and an unchanged head; the next append succeeds")
    void failedAppendIsAtomic() {
        List<LedgerEvent> before = append(3);
        LedgerHead head = LEDGER.head();
        LedgerEventDraft duplicateId = LedgerHashingDrafts.withEventId(LedgerTestEvents.draft(9), before.get(1).eventId());
        LedgerEventDraft missingRelated = LedgerHashingDrafts.withRelated(LedgerTestEvents.draft(10), UUID.randomUUID());

        assertThatThrownBy(() -> LEDGER.append(duplicateId)).isInstanceOf(LedgerUnavailableException.class)
                .hasMessageContaining("23505");
        assertThatThrownBy(() -> LEDGER.append(missingRelated)).isInstanceOf(LedgerUnavailableException.class)
                .hasMessageContaining("23503");

        assertThat(LEDGER.head()).isEqualTo(head);
        assertThat(LEDGER.readAfter(0, 100, null)).containsExactlyElementsOf(before);
        assertThat(LEDGER.append(LedgerTestEvents.draft(11)).sequence()).isEqualTo(4);
        assertThat(verify(null).verified()).isTrue();
    }

    @Test
    @DisplayName("An unreachable database is reported as LedgerUnavailableException, without event content or credentials")
    void unreachableDatabase() {
        HikariConfig config = new HikariConfig();
        config.setJdbcUrl("jdbc:postgresql://127.0.0.1:1/identivyr?connectTimeout=2");
        config.setUsername("identivyr_app");
        config.setPassword(DB.appPassword());
        config.setConnectionTimeout(2_000);
        config.setInitializationFailTimeout(-1);
        try (HikariDataSource unreachable = new HikariDataSource(config)) {
            JdbcLedger ledger = new JdbcLedger(unreachable);
            LedgerEventDraft draft = LedgerTestEvents.draft(1);

            assertThatThrownBy(() -> ledger.append(draft)).isInstanceOf(LedgerUnavailableException.class)
                    .hasMessageStartingWith("ledger append failed")
                    .satisfies(e -> assertThat(e.getMessage()).doesNotContain(DB.appPassword(), draft.payloadJson()));
            assertThatThrownBy(() -> ledger.readAfter(0, 1, null)).isInstanceOf(LedgerUnavailableException.class);
            assertThatThrownBy(() -> ChainVerifier.verify(ledger, null, CLOCK)).isInstanceOf(LedgerUnavailableException.class);
        }
    }

    // --- Tampering by someone with full database control ----------------------------------------

    @Test
    @DisplayName("Detected: payload modified in place by the superuser (hash mismatch)")
    void modifiedPayloadIsDetected() {
        append(6);
        DB.superuser("SET session_replication_role = replica; UPDATE identivyr.ledger_event SET payload = '{\"n\":999}' WHERE sequence = 4");

        IntegrityReport report = verify(null);

        assertThat(report.verified()).isFalse();
        assertThat(report.findings()).singleElement().satisfies(f -> {
            assertThat(f.kind()).isEqualTo(IntegrityFinding.Kind.HASH_MISMATCH);
            assertThat(f.sequence()).isEqualTo(4);
        });
    }

    @Test
    @DisplayName("The verify-ledger command: 0 verified, 1 changed, 2 not read")
    void theCommand() {
        append(3);
        CommandOutput verified = command(DB.jdbcUrl());
        assertThat(verified.status()).isZero();
        assertThat(verified.event()).containsEntry("event.action", "verify-ledger").containsEntry("identivyr.outcome", "VERIFIED");
        assertThat(verified.counts()).isEqualTo(Map.of("events", 3L, "findings", 0L));
        DB.superuser("SET session_replication_role = replica; UPDATE identivyr.ledger_event SET payload = '{\"n\":999}' WHERE sequence = 2");
        CommandOutput changed = command(DB.jdbcUrl());
        assertThat(changed.status()).isOne();
        assertThat(changed.counts().get("findings")).isPositive();
        CommandOutput unread = command("jdbc:postgresql://127.0.0.1:1/none");
        assertThat(unread.status()).isEqualTo(2);
        assertThat(unread.get("event.reason")).isEqualTo("database-unavailable");
    }

    private static CommandOutput command(String url) {
        return CommandOutput.capture(() -> LedgerVerification.run(new String[] {"--spring.datasource.url=" + url, "--spring.datasource.username=identivyr_app",
                "--spring.datasource.password=" + DB.appPassword(),
                "--spring.datasource.hikari.data-source-properties.sslrootcert=" + PlatformTestDatabase.CERTIFICATE.file()}));
    }

    @Test
    @DisplayName("Detected: actor rewritten by the superuser (hash mismatch)")
    void modifiedActorIsDetected() {
        append(3);
        DB.superuser("SET session_replication_role = replica; UPDATE identivyr.ledger_event SET actor_id = 'someone-else' WHERE sequence = 2");

        assertThat(kinds(verify(null))).containsExactly(IntegrityFinding.Kind.HASH_MISMATCH);
    }

    @Test
    @DisplayName("Detected: events reordered by the superuser (sequence numbers swapped)")
    void reorderedEventsAreDetected() {
        append(6);
        DB.superuser("SET session_replication_role = replica; "
                + "UPDATE identivyr.ledger_event SET sequence = 1000 WHERE sequence = 2; "
                + "UPDATE identivyr.ledger_event SET sequence = 2 WHERE sequence = 5; "
                + "UPDATE identivyr.ledger_event SET sequence = 5 WHERE sequence = 1000;");

        IntegrityReport report = verify(null);

        assertThat(report.verified()).isFalse();
        assertThat(kinds(report)).contains(IntegrityFinding.Kind.HASH_MISMATCH, IntegrityFinding.Kind.BROKEN_LINK);
    }

    @Test
    @DisplayName("Detected: an event deleted from the middle by the superuser (gap and broken link)")
    void deletedEventIsDetected() {
        append(6);
        DB.superuser("SET session_replication_role = replica; DELETE FROM identivyr.ledger_event WHERE sequence = 3");

        assertThat(kinds(verify(null))).containsExactly(IntegrityFinding.Kind.SEQUENCE_GAP, IntegrityFinding.Kind.BROKEN_LINK);
    }

    @Test
    @DisplayName("Detected: newest events deleted without the head (head mismatch)")
    void suffixDeletionWithoutHeadIsDetected() {
        append(6);
        DB.superuser("SET session_replication_role = replica; DELETE FROM identivyr.ledger_event WHERE sequence > 4");

        assertThat(kinds(verify(null))).containsExactly(IntegrityFinding.Kind.HEAD_MISMATCH);
    }

    @Test
    @DisplayName("Detected: truncation of the whole table without the head (head mismatch)")
    void truncationWithoutHeadIsDetected() {
        append(4);
        DB.superuser("SET session_replication_role = replica; TRUNCATE identivyr.ledger_event");

        IntegrityReport report = verify(null);

        assertThat(report.eventCount()).isZero();
        assertThat(kinds(report)).containsExactly(IntegrityFinding.Kind.HEAD_MISMATCH);
    }

    @Test
    @DisplayName("LIMITATION: newest events deleted together with the head are NOT detected; an external checkpoint detects it")
    void consistentSuffixTruncation() {
        List<LedgerEvent> events = append(6);
        Checkpoint checkpoint = new Checkpoint(6, events.get(5).hash());
        DB.superuser("SET session_replication_role = replica; DELETE FROM identivyr.ledger_event WHERE sequence > 4; "
                + "UPDATE identivyr.ledger_head SET last_sequence = 4, last_hash = (SELECT hash FROM identivyr.ledger_event WHERE sequence = 4)");

        assertThat(verify(null).verified()).as("chain alone").isTrue();

        IntegrityReport withCheckpoint = verify(checkpoint);
        assertThat(withCheckpoint.verified()).isFalse();
        assertThat(kinds(withCheckpoint)).containsExactly(IntegrityFinding.Kind.CHECKPOINT_BEYOND_HEAD);
    }

    @Test
    @DisplayName("LIMITATION: a complete rewrite with recomputed hashes is NOT detected; an external checkpoint detects it")
    void completeRewrite() {
        List<LedgerEvent> original = append(5);
        Checkpoint checkpoint = new Checkpoint(5, original.get(4).hash());
        // The attacker empties the ledger and appends a different history through the normal path,
        // so every hash and the head are recomputed and consistent.
        DB.resetLedger();
        for (int i = 0; i < 5; i++) {
            LEDGER.append(LedgerTestEvents.draft(100 + i));
        }

        assertThat(verify(null).verified()).as("chain alone").isTrue();

        IntegrityReport withCheckpoint = verify(checkpoint);
        assertThat(kinds(withCheckpoint)).containsExactly(IntegrityFinding.Kind.CHECKPOINT_MISMATCH);
        assertThat(withCheckpoint.checkpoint()).isEqualTo(IntegrityReport.CheckpointResult.FAILED);
    }
}
