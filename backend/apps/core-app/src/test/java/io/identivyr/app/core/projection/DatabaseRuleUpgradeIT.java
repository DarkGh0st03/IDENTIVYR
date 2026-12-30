package io.identivyr.app.core.projection;

import static io.identivyr.app.core.projection.PublicationCostUpgradeIT.catalog;
import static io.identivyr.app.core.projection.PublicationCostUpgradeIT.rows;
import static io.identivyr.app.core.projection.PublicationCostUpgradeIT.version;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.identivyr.app.core.governance.GovernanceEvaluator;
import io.identivyr.app.core.governance.GovernanceHistory.Recorded;
import io.identivyr.app.core.governance.HistoryOfBefore;
import io.identivyr.app.core.persistence.PlatformTestDatabase;
import io.identivyr.app.core.projection.DatabasePrivilegesIT.Server;
import io.identivyr.app.core.projection.GovernanceEvaluatorIT.Enterprise;
import java.sql.Connection;
import java.sql.SQLException;
import java.sql.Statement;
import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/** The upgrade from V12 to V13 (G08), with a governance history. */
class DatabaseRuleUpgradeIT {

    private static final List<String> WIDENED = List.of("governance_finding_event_key_ck", "governance_finding_event_rule_ck");

    private static Recorded evaluate(Enterprise x) throws SQLException {
        x.lab.advance(Duration.ofMinutes(1));
        return HistoryOfBefore.on(x.lab.dataSource).record(() ->
                new GovernanceEvaluator(x.lab.projection(), x.identity(), GovernanceEvaluatorIT.BOUNDS).evaluate(x.declarations()));
    }

    private static Enterprise history(PlatformTestDatabase db) throws SQLException {
        Enterprise x = GovernanceEvaluatorIT.divergent(db);
        x.user("orphan", "-").discover();
        x.accountsWithoutPerson = List.of(Map.of("source", x.ad, "allowed", List.of()));
        assertThat(evaluate(x).open()).as("nine of the first rules, the orphan and a blind control").isEqualTo(11);
        return x;
    }

    @Test
    @DisplayName("V13 widens two checks and changes nothing else; the history goes on, and only then holds the new rule")
    void theUpgradeWidensTwoChecks() throws Exception {
        try (PlatformTestDatabase db = PlatformTestDatabase.atVersion("12")) {
            Enterprise x = history(db);
            Server server = new Server(x).asApproved();
            server.grant("relation", "16387", "INSERT", "");
            server.read().declare();
            assertThatThrownBy(() -> evaluate(x)).as("the database of before refuses the finding, whole").hasMessageContaining("governance_finding_event_");
            assertThat(db.superuser("SELECT count(*) FROM identivyr.governance_evaluation")).isEqualTo("1");
            Map<String, String> rows = rows(db);
            Map<String, String> catalog = catalog(db);

            assertThat(db.migrateTo("13").migrationsExecuted).isEqualTo(1);

            assertThat(version(db)).isEqualTo("13");
            assertThat(rows(db)).isEqualTo(rows);
            Map<String, String> after = catalog(db);
            assertThat(after.keySet()).isEqualTo(catalog.keySet());
            Map<String, String> changed = new TreeMap<>(after);
            changed.entrySet().removeAll(catalog.entrySet());
            assertThat(changed.keySet()).hasSize(2).allMatch(k -> WIDENED.stream().anyMatch(k::contains));
            assertThat(changed.values()).allMatch(v -> v.startsWith("valid=true"));

            Recorded second = evaluate(x);
            assertThat(second.sequence()).isEqualTo(2);
            assertThat(second.changes()).isEqualTo(Map.of("OPENED", 1, "UNCHANGED", 11));
            assertThat(db.superuser("SELECT rule || ' ' || object_id FROM identivyr.governance_finding WHERE rule > 'G06'"))
                    .isEqualTo("G08 relation:16400.16500/16387/16384");
            // Whatever else the two checks refused, they still refuse.
            for (String wrong : List.of("rule = 'G09'", "rule = 'G07'", "rule = 'G8'", "finding_key = 'G09' || substr(finding_key, 4)",
                    "finding_key = 'G07' || substr(finding_key, 4)", "finding_key = finding_key || '0'")) {
                assertThatThrownBy(() -> db.superuser("SET session_replication_role = replica; UPDATE identivyr.governance_finding_event SET " + wrong
                        + " WHERE rule = 'G08'")).as(wrong).hasMessageContaining("governance_finding_event_");
            }
        }
    }

    @Test
    @DisplayName("An interrupted V13 leaves the database as it was, and can simply be run again")
    void anInterruptedOneChangesNothing() throws Exception {
        try (PlatformTestDatabase db = PlatformTestDatabase.atVersion("12"); Connection reader = db.app()) {
            Enterprise x = history(db);
            Map<String, String> rows = rows(db);
            Map<String, String> catalog = catalog(db);
            reader.setAutoCommit(false);
            try (Statement s = reader.createStatement()) {
                s.execute("SELECT count(*) FROM identivyr.governance_finding_event");
            }
            CompletableFuture<?> migration = CompletableFuture.supplyAsync(() -> db.migrateTo("13"), run -> new Thread(run).start());
            String waiting = "SELECT count(*) FROM pg_locks l JOIN pg_stat_activity a USING (pid) WHERE usename = 'identivyr_migrator' AND NOT granted"
                    + " AND relation = 'identivyr.governance_finding_event'::regclass";
            for (int i = 0; i < 200 && !db.superuser(waiting).equals("1"); i++) {
                Thread.sleep(50);
            }
            assertThat(db.superuser(waiting)).isEqualTo("1");
            db.superuser("SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE usename = 'identivyr_migrator'");
            assertThatThrownBy(() -> migration.get(60, TimeUnit.SECONDS)).hasMessageContaining("Flyway");
            reader.rollback();
            assertThat(version(db)).isEqualTo("12");
            assertThat(catalog(db)).isEqualTo(catalog);
            assertThat(rows(db)).isEqualTo(rows);
            assertThat(evaluate(x).sequence()).as("the core of before goes on").isEqualTo(2);

            assertThat(db.migrateTo("13").migrationsExecuted).isEqualTo(1);
            assertThat(db.migrateTo("13").migrationsExecuted).isZero();
            assertThat(evaluate(x).sequence()).isEqualTo(3);
        }
    }
}
