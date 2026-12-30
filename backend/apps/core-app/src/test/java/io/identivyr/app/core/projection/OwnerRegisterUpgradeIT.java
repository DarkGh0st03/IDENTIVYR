package io.identivyr.app.core.projection;

import static io.identivyr.app.core.projection.PublicationCostUpgradeIT.catalog;
import static io.identivyr.app.core.projection.PublicationCostUpgradeIT.rows;
import static io.identivyr.app.core.projection.PublicationCostUpgradeIT.version;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.identivyr.app.core.governance.GovernanceEvaluator;
import io.identivyr.app.core.governance.GovernanceHistory;
import io.identivyr.app.core.governance.GovernanceHistory.Recorded;
import io.identivyr.app.core.governance.HistoryOfBefore;
import io.identivyr.app.core.persistence.PlatformTestDatabase;
import io.identivyr.app.core.projection.DatabasePrivilegesIT.Server;
import io.identivyr.app.core.projection.GovernanceEvaluatorIT.Enterprise;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.sql.Connection;
import java.sql.SQLException;
import java.sql.Statement;
import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;
import java.util.stream.Stream;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/** The upgrade from the version before V17 to V17 (the register of owners), with a governance history, and what the database itself refuses after it. */
class OwnerRegisterUpgradeIT {

    private static final List<String> TABLES = List.of("governance_owner_entry", "governance_owner_register");

    private static Recorded evaluate(Enterprise x, boolean before) throws SQLException {
        x.lab.advance(Duration.ofMinutes(1));
        GovernanceHistory history = before ? HistoryOfBefore.on(x.lab.dataSource) : new GovernanceHistory(x.lab.dataSource);
        return history.record(() -> new GovernanceEvaluator(x.lab.projection(), x.identity(), GovernanceEvaluatorIT.BOUNDS).evaluate(x.declarations()));
    }

    /** The version just before V17, whichever migrations are there. */
    private static final String BEFORE = before();

    private static String before() {
        try (Stream<Path> files = Files.list(Path.of("src/main/resources/db/migration"))) {
            return files.map(f -> Integer.parseInt(f.getFileName().toString().replaceFirst("^V(\\d+)__.*$", "$1"))).filter(v -> v < 17)
                    .max(Integer::compare).orElseThrow().toString();
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }

    /** With a finding of G08, which only V13 can hold. */
    private static Enterprise history(PlatformTestDatabase db) throws SQLException {
        Enterprise x = GovernanceEvaluatorIT.divergent(db).discover();
        Server server = new Server(x).asApproved();
        server.grant("relation", "16387", "INSERT", "");
        server.read().declare();
        assertThat(evaluate(x, true).sequence()).isEqualTo(1);
        assertThat(db.superuser("SELECT count(*) FROM identivyr.governance_finding WHERE rule = 'G08'")).isEqualTo("1");
        return x;
    }

    private static String register(PlatformTestDatabase db) {
        return db.superuser("SELECT evaluation_sequence || ' ' || (entry_count > 5) || ' ' || (entry_count = (SELECT count(*) FROM identivyr.governance_owner_entry)) "
                + "FROM identivyr.governance_owner_register");
    }

    @Test
    @DisplayName("V17 adds two empty tables and changes nothing else; the core of before goes on with them, and the new one fills them")
    void theUpgradeAddsTwoTables() throws Exception {
        try (PlatformTestDatabase db = PlatformTestDatabase.atVersion(BEFORE)) {
            Enterprise x = history(db);
            Map<String, String> rows = rows(db);
            Map<String, String> catalog = catalog(db);

            assertThat(db.migrateTo("17").migrationsExecuted).isEqualTo(1);

            assertThat(version(db)).isEqualTo("17");
            Map<String, String> after = new TreeMap<>(rows(db));
            TABLES.forEach(t -> assertThat(after.remove(t)).as(t).isEmpty());
            assertThat(after).isEqualTo(rows);
            Map<String, String> added = new TreeMap<>(catalog(db));
            assertThat(added).containsAllEntriesOf(catalog);
            added.keySet().removeAll(catalog.keySet());
            assertThat(added.keySet()).isNotEmpty().allMatch(k -> k.contains("governance_owner_"));
            added.forEach((what, is) -> {
                if (what.startsWith("function")) {
                    assertThat(is).as(what).startsWith("identivyr_owner definer=false {\"search_path=pg_catalog, pg_temp\"}"
                            + " {identivyr_owner=X/identivyr_owner} ");
                } else if (what.startsWith("constraint")) {
                    assertThat(is).as(what).startsWith("valid=true");
                } else if (what.startsWith("relation")) {
                    assertThat(is).as(what).startsWith("identivyr_owner ");
                }
            });

            assertThat(evaluate(x, true).sequence()).isEqualTo(2);
            assertThat(register(db)).isEmpty();
            Recorded third = evaluate(x, false);
            assertThat(third.changes()).as("the findings are those of before").containsOnlyKeys("UNCHANGED");
            assertThat(register(db)).isEqualTo("3 true true");
            evaluate(x, true);
            assertThat(register(db)).as("the core of before leaves it").isEqualTo("3 true true");
            evaluate(x, false);
            assertThat(register(db)).isEqualTo("5 true true");
        }
    }

    @Test
    @DisplayName("An interrupted V17 leaves the database as it was, and can simply be run again")
    void anInterruptedOneChangesNothing() throws Exception {
        try (PlatformTestDatabase db = PlatformTestDatabase.atVersion(BEFORE); Connection writer = db.app()) {
            Enterprise x = history(db);
            Map<String, String> rows = rows(db);
            Map<String, String> catalog = catalog(db);
            writer.setAutoCommit(false);
            try (Statement s = writer.createStatement()) {
                s.execute("LOCK TABLE identivyr.governance_evaluation IN ROW EXCLUSIVE MODE"); // as an evaluation that is being recorded
            }
            CompletableFuture<?> migration = CompletableFuture.supplyAsync(() -> db.migrateTo("17"), run -> new Thread(run).start());
            String waiting = "SELECT count(*) FROM pg_locks l JOIN pg_stat_activity a USING (pid) WHERE usename = 'identivyr_migrator' AND NOT granted"
                    + " AND relation = 'identivyr.governance_evaluation'::regclass";
            for (int i = 0; i < 200 && !db.superuser(waiting).equals("1"); i++) {
                Thread.sleep(50);
            }
            assertThat(db.superuser(waiting)).isEqualTo("1");
            db.superuser("SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE usename = 'identivyr_migrator'");
            assertThatThrownBy(() -> migration.get(60, TimeUnit.SECONDS)).hasMessageContaining("Flyway");
            writer.rollback();
            assertThat(version(db)).isEqualTo(BEFORE);
            assertThat(catalog(db)).isEqualTo(catalog);
            assertThat(rows(db)).isEqualTo(rows);
            assertThat(evaluate(x, true).sequence()).as("the core of before goes on").isEqualTo(2);

            assertThat(db.migrateTo("17").migrationsExecuted).isEqualTo(1);
            assertThat(db.migrateTo("17").migrationsExecuted).isZero();
            evaluate(x, false);
            assertThat(register(db)).isEqualTo("3 true true");
        }
    }

    /** As the runtime role: what the database answers to the statements or to its own check of the register; empty if nothing. */
    private static String attempt(PlatformTestDatabase db, String... statements) throws SQLException {
        try (Connection c = db.app(); Statement s = c.createStatement()) {
            c.setAutoCommit(false);
            try {
                for (String sql : statements) {
                    s.execute(sql);
                }
                // The commit would run it with the checks of the history (V9), which a copy of an evaluation does not pass.
                s.execute("SET CONSTRAINTS identivyr.governance_owner_register_complete IMMEDIATE");
                return "";
            } catch (SQLException e) {
                return e.getMessage();
            } finally {
                c.rollback();
            }
        }
    }

    @Test
    @DisplayName("Whatever the application does, there is one register, whole, of the evaluation that is being recorded")
    void whatTheDatabaseRefuses() throws Exception {
        try (PlatformTestDatabase db = PlatformTestDatabase.dedicated()) {
            Enterprise x = GovernanceEvaluatorIT.divergent(db).discover();
            evaluate(x, false);
            evaluate(x, true);
            String saved = register(db);
            assertThat(saved).isEqualTo("1 true true");
            String contents = rows(db).toString();
            // The evaluation 3, as the transaction that records it writes it: a copy of the second.
            String columns = db.superuser("SELECT string_agg(column_name, ', ' ORDER BY ordinal_position) FROM information_schema.columns WHERE table_schema = 'identivyr' "
                    + "AND table_name = 'governance_evaluation'");
            String evaluation = "INSERT INTO identivyr.governance_evaluation (" + columns + ") SELECT " + columns.replace("evaluation_sequence", "3")
                    .replace("evaluation_id", "gen_random_uuid()").replace("ledger_event_id", "gen_random_uuid()")
                    + " FROM identivyr.governance_evaluation WHERE evaluation_sequence = 2";
            String delete = "DELETE FROM identivyr.governance_owner_register";
            String register = "INSERT INTO identivyr.governance_owner_register VALUES (%s, %s, '%s')";
            String entry = "INSERT INTO identivyr.governance_owner_entry VALUES (%s, %s, 's', 't', '%s', false, 'n', '%s')";

            assertThat(attempt(db, delete)).as("taken away alone").contains("there must be one register");
            try (Connection c = db.app(); Statement alone = c.createStatement()) {
                assertThatThrownBy(() -> alone.execute(delete)).as("at the commit, without being asked").hasMessageContaining("there must be one register");
            }
            assertThat(attempt(db, delete, register.formatted(1, 0, "{}"))).as("of an evaluation of before").contains("evaluation 1 is not being recorded");
            assertThat(attempt(db, delete, register.formatted(9, 0, "{}"))).as("of none").contains("evaluation 9 is not being recorded");
            assertThat(attempt(db, evaluation, register.formatted(3, 0, "{}"))).as("beside the other").contains("there must be one register");
            assertThat(attempt(db, evaluation, delete, register.formatted(3, 1, "{}"))).as("fewer entries than it announces").contains("there must be one register");
            assertThat(attempt(db, evaluation, delete, register.formatted(3, 1, "{}"), entry.formatted(3, 2, "absent", "{}"))).contains("has no place 2");
            assertThat(attempt(db, evaluation, delete, register.formatted(3, 1, "{}"), entry.formatted(3, 0, "absent", "{}"))).contains("has no place 0");
            assertThat(attempt(db, evaluation, delete, register.formatted(3, 1, "{}"), entry.formatted(3, 1, "open", "{}"))).contains("governance_owner_entry_outcome_ck");
            assertThat(attempt(db, evaluation, delete, register.formatted(3, 1, "{}"), entry.formatted(3, 1, "absent", "[]"))).contains("governance_owner_entry_document_ck");
            assertThat(attempt(db, evaluation, delete, register.formatted(3, 0, "x"))).contains("governance_owner_register_document_ck");
            assertThat(attempt(db, evaluation, delete, register.formatted(3, -1, "{}"))).contains("governance_owner_register_count_ck");
            assertThat(attempt(db, entry.formatted(1, 1, "absent", "{}"))).as("into a register that is written").contains("is not being written by this transaction");
            for (String change : List.of("DELETE FROM identivyr.governance_owner_entry", "UPDATE identivyr.governance_owner_entry SET declared = true",
                    "UPDATE identivyr.governance_owner_register SET entry_count = 0", "TRUNCATE identivyr.governance_owner_entry",
                    "TRUNCATE identivyr.governance_owner_register, identivyr.governance_owner_entry")) {
                assertThat(attempt(db, change)).as(change).contains("permission denied");
                if (!change.startsWith("DELETE")) {
                    assertThatThrownBy(() -> db.superuser(change)).as("not even its owner: " + change).hasMessageContaining("is replaced, never changed");
                }
            }
            assertThat(rows(db)).hasToString(contents);
            assertThat(attempt(db, evaluation, delete, register.formatted(3, 1, "{}"), entry.formatted(3, 1, "absent", "{}")))
                    .as("the same statements, when they are right").isEmpty();
        }
    }
}
