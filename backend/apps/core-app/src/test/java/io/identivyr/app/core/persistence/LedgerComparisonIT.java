package io.identivyr.app.core.persistence;

import static org.assertj.core.api.Assertions.assertThat;

import io.identivyr.testsupport.CommandOutput;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

/** {@code verify-ledger} with the positions that the authority keeps, against a database that somebody changed (ADR-062, SR-030). */
class LedgerComparisonIT {

    private static final PlatformTestDatabase DB = PlatformTestDatabase.dedicated();
    private static final String FREE = "SET session_replication_role = replica; ";

    @TempDir
    Path directory;

    @AfterAll
    static void stop() {
        DB.close();
    }

    @BeforeEach
    void eightEvents() {
        DB.superuser(FREE + "DELETE FROM identivyr.ledger_comparison");
        DB.resetLedger();
        append(8);
    }

    private static void append(int count) {
        var ledger = new JdbcLedger(new org.springframework.jdbc.datasource.DriverManagerDataSource(DB.jdbcUrl(), "identivyr_app", DB.appPassword()));
        for (int i = 0; i < count; i++) {
            ledger.append(LedgerTestEvents.draft(i));
        }
    }

    private static String position(long sequence) {
        return DB.superuser("SELECT sequence || ' ' || encode(hash, 'hex') FROM identivyr.ledger_event WHERE sequence = " + sequence);
    }

    private static List<String> list(String... positions) {
        List<String> lines = new ArrayList<>(List.of(LedgerPositions.FORMAT));
        lines.addAll(List.of(positions));
        lines.add("end " + positions.length);
        return lines;
    }

    private CommandOutput compare(List<String> lines) throws IOException {
        Path file = directory.resolve("positions");
        Files.writeString(file, String.join("\n", lines) + "\n");
        return compare(file, DB.jdbcUrl());
    }

    private static CommandOutput compare(Path file, String url, String... more) {
        return CommandOutput.capture(() -> LedgerVerification.run(java.util.stream.Stream.concat(java.util.Arrays.stream(more), java.util.stream.Stream.of("--spring.datasource.url=" + url,
                "--spring.datasource.password=" + DB.appPassword(), "--identivyr.verify-ledger.positions=" + file,
                "--spring.datasource.hikari.data-source-properties.sslrootcert=" + PlatformTestDatabase.CERTIFICATE.file())).toArray(String[]::new)));
    }

    private static String last(String expression) {
        return DB.superuser("SELECT " + expression + " FROM identivyr.ledger_event WHERE event_type = 'ledger.compared' ORDER BY sequence DESC LIMIT 1");
    }

    private static String comparisons() {
        return DB.superuser("SELECT coalesce(string_agg(outcome, ','  ORDER BY comparison_sequence), '') FROM identivyr.ledger_comparison");
    }

    @Test
    @DisplayName("Equal: 0, and the ledger says so with the last position; nothing to compare yet: 3")
    void equal() throws Exception {
        assertThat(compare(list()).status()).isEqualTo(3);
        String kept = position(6);
        CommandOutput equal = compare(list(position(3), kept));
        assertThat(equal.status()).isZero();
        assertThat(equal.event()).containsEntry("identivyr.outcome", "EQUAL");
        assertThat(last("outcome || ' ' || (payload::jsonb ->> 'result') || ' ' || (payload::jsonb ->> 'positions') || ' ' || (payload::jsonb ->> 'lastPosition') "
                + "|| ' ' || (payload::jsonb ->> 'lastHash')")).isEqualTo("SUCCESS EQUAL 2 " + kept);
        assertThat(comparisons()).isEqualTo("NOTHING_TO_COMPARE,EQUAL");
    }

    @Test
    @DisplayName("Cut at the end, and cut and grown again: the chain is whole, and only the positions show it")
    void cut() throws Exception {
        String kept = position(8);
        DB.superuser(FREE + "DELETE FROM identivyr.ledger_event WHERE sequence > 5; UPDATE identivyr.ledger_head SET last_sequence = 5, "
                + "last_hash = (SELECT hash FROM identivyr.ledger_event WHERE sequence = 5)");
        CommandOutput cut = compare(list(position(3), kept));
        assertThat(cut.status()).isEqualTo(1);
        assertThat(last("outcome || ' ' || (payload::jsonb ->> 'differences') || ' ' || (payload::jsonb ->> 'firstDifferent')"))
                .isEqualTo("FAILURE [\"position-not-reached\"] 8");
        append(5);
        assertThat(compare(list(position(3), kept)).status()).isEqualTo(1);
        assertThat(last("payload::jsonb ->> 'differences'")).isEqualTo("[\"other-event\"]");
        assertThat(compare(list(position(3), kept, "99 " + "a".repeat(64))).status()).isEqualTo(1);
        assertThat(last("(payload::jsonb ->> 'differences') || ' ' || (payload::jsonb ->> 'firstDifferent')"))
                .as("the first of the two").isEqualTo("[\"position-not-reached\", \"other-event\"] 8");
        assertThat(comparisons()).isEqualTo("DIFFERENT,DIFFERENT,DIFFERENT");
    }

    @Test
    @DisplayName("A broken chain is a difference, also with no position or where every position is right")
    void brokenChain() throws Exception {
        DB.superuser(FREE + "UPDATE identivyr.ledger_event SET actor_id = 'someone-else' WHERE sequence = 2");
        assertThat(compare(list(position(8))).status()).isEqualTo(1);
        assertThat(last("payload::jsonb ->> 'differences'")).isEqualTo("[\"chain-not-verified\"]");
        DB.superuser(FREE + "DELETE FROM identivyr.ledger_comparison");
        assertThat(compare(list()).status()).isEqualTo(1);
    }

    @Test
    @DisplayName("O5: a list that is empty or shorter, or lost the last position of the last good comparison, is an alarm until it is whole again")
    void listCut() throws Exception {
        List<String> whole = list(position(3), position(4), position(6));
        for (List<String> other : List.of(list(), list(position(6)), list(position(3), position(4), position(5)))) {
            DB.superuser(FREE + "DELETE FROM identivyr.ledger_comparison");
            assertThat(compare(whole).status()).isZero();
            assertThat(compare(other).status()).as("%s", other).isEqualTo(1);
            assertThat(last("payload::jsonb ->> 'differences'")).isEqualTo("[\"list-cut\"]");
            assertThat(compare(other).status()).as("%s, once more", other).isEqualTo(1);
            assertThat(compare(whole).status()).as("whole again").isZero();
        }
        DB.superuser(FREE + "DELETE FROM identivyr.ledger_comparison");
        assertThat(compare(whole).status()).isZero();
        assertThat(compare(list(position(3), position(4), position(6), position(7))).status()).as("longer").isZero();
    }

    @Test
    @DisplayName("O5: a list that was cut can be accepted, once and as the ledger says; it does not start from a cut one, nor hide what it had shown")
    void listAccepted() throws Exception {
        Path other = directory.resolve("accepted");
        assertThat(compare(list(position(3), position(4))).status()).isZero();
        assertThat(compare(list(position(3), position(4), "5 " + "a".repeat(64))).status()).as("the new position shows it").isEqualTo(1);
        assertThat(compare(list(position(3), position(4))).status()).as("without that position again").isEqualTo(1);
        assertThat(last("payload::jsonb ->> 'differences'")).isEqualTo("[\"list-cut\"]");

        Files.writeString(other, String.join("\n", list(position(3), position(4))) + "\n");
        CommandOutput accepted = compare(other, DB.jdbcUrl(), "--identivyr.verify-ledger.accept-list=true");
        assertThat(accepted.status()).as(accepted.text()).isZero();
        assertThat(last("outcome || ' ' || (payload::jsonb ->> 'result') || ' ' || (payload::jsonb ->> 'listAccepted')")).isEqualTo("SUCCESS EQUAL true");
        assertThat(compare(other, DB.jdbcUrl(), "--identivyr.verify-ledger.accept-list=true").status()).isZero();
        assertThat(last("coalesce(payload::jsonb ->> 'listAccepted', 'nothing to accept')")).isEqualTo("nothing to accept");
        assertThat(compare(list(position(3))).status()).as("cut after it was accepted").isEqualTo(1);
        assertThat(compare(list()).status()).isEqualTo(1);
        for (String wrong : List.of("yes", "TRUE", "")) {
            assertThat(compare(other, DB.jdbcUrl(), "--identivyr.verify-ledger.accept-list=" + wrong).status()).as(wrong).isEqualTo(2);
        }
        assertThat(CommandOutput.capture(() -> LedgerVerification.run(new String[] {"--identivyr.verify-ledger.accept-list=true",
                "--spring.datasource.url=" + DB.jdbcUrl(), "--spring.datasource.password=" + DB.appPassword(),
                "--spring.datasource.hikari.data-source-properties.sslrootcert=" + PlatformTestDatabase.CERTIFICATE.file()})).status())
                .as("nothing to accept without a list").isEqualTo(2);
        assertThat(comparisons()).isEqualTo("EQUAL,DIFFERENT,DIFFERENT,EQUAL,EQUAL,DIFFERENT,DIFFERENT");
    }

    @Test
    @DisplayName("O5: an outcome that cannot be recorded is not a success, and does not hide a difference")
    void notRecorded() throws Exception {
        DB.superuser("REVOKE INSERT ON identivyr.ledger_comparison FROM identivyr_app");
        try {
            assertThat(compare(list(position(3)))).satisfies(o -> {
                assertThat(o.status()).isEqualTo(2);
                assertThat(o.get("event.reason")).isEqualTo("not-recorded");
            });
            assertThat(compare(list()).status()).isEqualTo(2);
            assertThat(compare(list("9 " + "a".repeat(64))).status()).isEqualTo(1);
        } finally {
            DB.superuser("GRANT INSERT ON identivyr.ledger_comparison TO identivyr_app");
        }
        assertThat(DB.superuser("SELECT count(*) FROM identivyr.ledger_event WHERE event_type = 'ledger.compared'")).isEqualTo("0");
    }

    @ParameterizedTest
    @ValueSource(strings = {"", "identivyr-core-positions/1", "identivyr-core-positions/2\nend 0", "identivyr-core-positions/1\nend 1",
        "identivyr-core-positions/1\n3 AA\nend 1", "identivyr-core-positions/1\nend 0\nend 0",
        "identivyr-core-positions/1\n3 H\n2 H\nend 2", "identivyr-core-positions/1\n3 H\n3 H\nend 2", "identivyr-core-positions/1\n0 H\nend 1",
        "identivyr-core-positions/1\n3 H\nend 2", "identivyr-core-positions/1\n3 H"})
    @DisplayName("O5: a file that is not a whole list is not compared: 2, and nothing is recorded")
    void notAList(String content) throws Exception {
        CommandOutput output = compare(List.of(content.replace("H", "a".repeat(64))));
        assertThat(output.status()).isEqualTo(2);
        assertThat(output.get("event.reason")).isEqualTo("positions-not-readable");
        assertThat(comparisons()).isEmpty();
    }

    @Test
    @DisplayName("No file, no database: 2")
    void notRun() throws Exception {
        assertThat(compare(directory.resolve("none"), DB.jdbcUrl()).status()).isEqualTo(2);
        Path file = Files.writeString(directory.resolve("empty"), "identivyr-core-positions/1\nend 0\n");
        assertThat(compare(file, "jdbc:postgresql://127.0.0.1:1/none").status()).isEqualTo(2);
    }

    @Test
    @DisplayName("The comparisons are append-only, and none is without its ledger event")
    void appendOnly() throws Exception {
        compare(list());
        for (String statement : List.of("UPDATE identivyr.ledger_comparison SET outcome = 'EQUAL'", "DELETE FROM identivyr.ledger_comparison",
                "TRUNCATE identivyr.ledger_comparison", "INSERT INTO identivyr.ledger_comparison VALUES (2, now(), 'NOTHING_TO_COMPARE', 0, null, null, false, gen_random_uuid())")) {
            org.assertj.core.api.Assertions.assertThatThrownBy(() -> DB.superuser(statement)).as(statement).isInstanceOf(IllegalStateException.class)
                    .hasMessageMatching("(?s).*(append-only|without its ledger event).*");
        }
    }
}
