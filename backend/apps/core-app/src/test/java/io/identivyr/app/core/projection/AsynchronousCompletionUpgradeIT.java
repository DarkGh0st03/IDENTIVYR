package io.identivyr.app.core.projection;

import static io.identivyr.app.core.projection.PublicationCostUpgradeIT.catalog;
import static io.identivyr.app.core.projection.PublicationCostUpgradeIT.history;
import static io.identivyr.app.core.projection.PublicationCostUpgradeIT.k8s;
import static io.identivyr.app.core.projection.PublicationCostUpgradeIT.lab;
import static io.identivyr.app.core.projection.PublicationCostUpgradeIT.projection;
import static io.identivyr.app.core.projection.PublicationCostUpgradeIT.rows;
import static io.identivyr.app.core.projection.PublicationCostUpgradeIT.version;
import static io.identivyr.app.core.projection.ProjectionLab.grant;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.identivyr.app.core.persistence.PlatformTestDatabase;
import java.sql.Connection;
import java.sql.SQLException;
import java.sql.Statement;
import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.Test;

/**
 * The upgrade from V7 to V8 of a database with a history: runs in every state V7 has, several versions, absences and
 * partial runs. What V8 cannot have written is the point: a run published before it has no receipt and no attempts.
 * Data are synthetic.
 */
class AsynchronousCompletionUpgradeIT {

    /** The columns V8 adds, all NULL on a row it did not write: they come last. */
    private static final String ADDED = ",,,,)";

    @Test
    void anUpgradeKeepsTheDataTheProjectionAndThePrivileges() throws Exception {
        try (PlatformTestDatabase db = PlatformTestDatabase.atVersion("7"); PlatformTestDatabase current = PlatformTestDatabase.dedicated()) {
            ProjectionLab lab = lab(db);
            ProjectionLab writer = lab(current);
            ProjectionLab.Run open = history(writer);
            // The two states the history does not reach by itself: refused for its source identity, and abandoned as stale.
            ProjectionLab.Run refused = writer.run("pg").reports("pg-other").delivered();
            assertThat(refused.receive().status()).isEqualTo("REJECTED");
            ProjectionLab.Run stale = writer.run("ad").delivered();
            writer.advance(Duration.ofMinutes(20));
            writer.run("ad").delivered(); // a start finds the one before it idle for too long
            assertThat(current.superuser("SELECT status FROM identivyr.observation_run WHERE run_id = '" + stale.id + "'")).isEqualTo("ABANDONED");
            lab.now = writer.now;
            db.copyObservationsFrom(current);
            // As V7 left them: it had no receipt to record.
            assertThat(db.superuser("SELECT string_agg(DISTINCT status, ',' ORDER BY status) FROM identivyr.observation_run"))
                    .isEqualTo("ABANDONED,FAILED,OPEN,PUBLISHED,REJECTED");
            Map<String, String> rows = rows(db);
            Map<String, Object> projection = projection(lab);
            Map<String, String> catalog = catalog(db);

            var result = db.migrateTo("8");

            assertThat(result.migrationsExecuted).isEqualTo(1);
            assertThat(version(db)).isEqualTo("8");
            Map<String, String> after = rows(db);
            assertThat(List.of(after.get("observation_run").split("\\R"))).allMatch(r -> r.endsWith(ADDED));
            after.put("observation_run", after.get("observation_run").replaceAll("(?m),,,,\\)$", ")"));
            assertThat(after).isEqualTo(rows);
            assertThat(projection(lab)).isEqualTo(projection);

            // Exactly the announced differences.
            Map<String, String> changed = new TreeMap<>(catalog(db));
            assertThat(catalog.keySet().stream().filter(k -> !changed.containsKey(k)))
                    .containsExactly("relation observation_run_one_open_per_source"); // replaced by the one that counts COMPLETING too
            changed.entrySet().removeIf(e -> e.getValue().equals(catalog.get(e.getKey())));
            String run = " identivyr.observation_run";
            assertThat(changed.keySet()).containsExactlyInAnyOrder(
                    "column identivyr.observation_run.completion_document", "column identivyr.observation_run.completion_received_at",
                    "column identivyr.observation_run.publication_attempts", "column identivyr.observation_run.publication_due_at",
                    "constraint" + run + " observation_run_status_ck", "constraint" + run + " observation_run_lifecycle_ck",
                    "constraint" + run + " observation_run_completing_ck",
                    "function observation_run_guard", "function observation_batch_needs_open_run",
                    "relation observation_run_one_in_progress_per_source", "relation observation_run_publication_due",
                    "trigger identivyr.observation_batch observation_batch_needs_open_run");
            changed.forEach((what, is) -> {
                if (what.startsWith("column")) {
                    assertThat(is).as(what).isEqualTo("{identivyr_app=w/identivyr_owner}");
                } else if (what.startsWith("function")) {
                    assertThat(is).as(what).startsWith("identivyr_owner definer=false {\"search_path=pg_catalog, pg_temp\"}"
                            + " {identivyr_owner=X/identivyr_owner} ");
                } else if (what.startsWith("constraint")) {
                    assertThat(is).as(what).startsWith("valid=true");
                }
            });

            // A run published before V8 is as final as before, and what repeats its completion is answered as before.
            try (Connection app = db.app(); Statement st = app.createStatement()) {
                for (String status : List.of("OPEN", "COMPLETING")) {
                    assertThatThrownBy(() -> st.execute("UPDATE identivyr.observation_run SET status = '" + status
                            + "' WHERE status = 'PUBLISHED'")).isInstanceOfSatisfying(SQLException.class,
                                    e -> assertThat(e.getSQLState()).isEqualTo("42501"));
                }
            }
            // The run opened before the upgrade is received and published after it; then the next one.
            assertThat(open.receive(lab.store).status()).isEqualTo("COMPLETING");
            assertThat(open.complete(lab.store).status()).isEqualTo("PUBLISHED");
            assertThat(open.complete(lab.store).duplicate()).isTrue();
            lab.advance(Duration.ofMinutes(1));
            assertThat(k8s(lab, 0, 14, "6").publish()).isEqualTo("PUBLISHED");
            assertThat(db.superuser("SELECT count(*) || ':' || count(completion_received_at) FROM identivyr.observation_run"
                    + " WHERE status = 'PUBLISHED' AND source_system = 'k8s'")).isEqualTo("5:2");
        }
    }

    /** A core of the previous release that is still running can publish nothing: V8 has no way from OPEN to PUBLISHED. */
    @Test
    void theDatabaseRefusesThePublicationOfThePreviousRelease() throws Exception {
        try (PlatformTestDatabase db = PlatformTestDatabase.dedicated(); Connection app = db.app(); Statement st = app.createStatement()) {
            ProjectionLab.Run open = history(lab(db));
            assertThatThrownBy(() -> st.execute("UPDATE identivyr.observation_run SET status = 'PUBLISHED', outcome = 'COMPLETE',"
                    + " consistency = 'POINT_IN_TIME', batch_count = 1, object_count = 1, relationship_count = 0, finished_at = now(),"
                    + " closed_at = now(), completion_digest = sha256('x') WHERE run_id = '" + open.id + "'"))
                    .isInstanceOfSatisfying(SQLException.class, e -> assertThat(e.getSQLState()).isEqualTo("42501"));
        }
    }

    /** Duration on a Medium history: opt-in, {@code -Didentivyr.publication.upgrade=medium}. */
    @Test
    void howLongItTakesOnAMediumHistory() {
        Assumptions.assumeTrue("medium".equals(System.getProperty("identivyr.publication.upgrade")), "opt-in");
        try (PlatformTestDatabase db = PlatformTestDatabase.atVersion("7"); PlatformTestDatabase current = PlatformTestDatabase.dedicated()) {
            ProjectionLab lab = new ProjectionLab(current).configure("m", "k8s-1", "kubernetes", "uid-a",
                    grant("namespace:a", List.of("k8s.role", "k8s.service-account"), List.of("k8s.binds-role")));
            for (int run = 0; run < 2; run++) {
                ProjectionLab.Run r = lab.run("m");
                for (int i = 0; i < 12_500; i++) {
                    r.object("namespace:a", i < 5_000 ? "k8s.role" : "k8s.service-account", "o-" + i);
                }
                for (int i = 0; i < 50_000; i++) {
                    r.relationship("namespace:a", "k8s.binds-role", "k8s.service-account", "o-" + (5_000 + i % 7_500), "k8s.role",
                            "o-" + i / 7_500 * 100);
                }
                assertThat(r.publish()).isEqualTo("PUBLISHED");
                lab.advance(Duration.ofMinutes(1));
            }
            db.copyObservationsFrom(current);
            String digest = "SELECT md5(string_agg(t::text, '' ORDER BY t::text)) FROM identivyr.";
            List<String> tables = List.of("object_observation", "relationship_observation", "source_object", "source_relationship");
            List<String> before = tables.stream().map(t -> db.superuser(digest + t + " t")).toList();
            long start = System.nanoTime();
            db.migrateTo("8");
            long took = (System.nanoTime() - start) / 1_000_000;
            assertThat(tables.stream().map(t -> db.superuser(digest + t + " t")).toList()).isEqualTo(before);
            System.out.println("UPGRADE V8 medium ms " + took + " rows " + db.superuser("SELECT (SELECT count(*) FROM"
                    + " identivyr.object_observation) || ' ' || (SELECT count(*) FROM identivyr.relationship_observation)"));
        }
    }
}
