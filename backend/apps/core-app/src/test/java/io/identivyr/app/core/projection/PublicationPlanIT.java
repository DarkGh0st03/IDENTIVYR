package io.identivyr.app.core.projection;

import static io.identivyr.app.core.projection.ProjectionLab.grant;
import static org.assertj.core.api.Assertions.assertThat;

import io.identivyr.app.core.observation.JdbcObservationStore;
import io.identivyr.app.core.persistence.PlatformTestDatabase;
import io.identivyr.app.core.projection.ProjectionLab.Run;
import java.time.Duration;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/**
 * A publication reads what its own run delivered, whatever was collected before and whatever the statistics of the
 * database say. Measured, as in ProjectionPlanIT, in rows that PostgreSQL read, which are the same on every machine.
 */
class PublicationPlanIT {

    private static final int ITEMS = 2_000;
    private static final int SLICE = 100;
    private static final List<String> TABLES = List.of("source_object", "source_object_version", "source_relationship", "object_observation",
            "relationship_observation", "observation_batch", "observation_coverage", "observation_run");
    private static PlatformTestDatabase db;

    @BeforeAll
    static void start() {
        db = PlatformTestDatabase.dedicated();
        TABLES.forEach(t -> db.superuser("ALTER TABLE identivyr." + t + " SET (autovacuum_enabled = false)"));
    }

    @AfterAll
    static void stop() {
        db.close();
    }

    @Test
    @DisplayName("After ten collections a publication reads as many rows as after one, without statistics, with old ones and with new ones")
    void rowsRead() throws Exception {
        ProjectionLab lab = new ProjectionLab(db, new JdbcObservationStore(new ProjectionLab.AppDataSource(db), SLICE));
        lab.configure("plans", "plans-1", "kubernetes", "uid-plans",
                grant("cluster", List.of("k8s.cluster-role", "k8s.policy-rule"), List.of("k8s.has-rule")));
        check("first, no statistics", publish(lab), ITEMS);
        check("second, no statistics", publish(lab), 0);
        db.superuser("ANALYZE");
        check("statistics of before", publish(lab), 0);
        for (int i = 0; i < 6; i++) {
            check("old statistics", publish(lab), 0);
        }
        db.superuser("ANALYZE");
        check("new statistics", publish(lab), 0);
    }

    private static void check(String when, Map<String, Long> read, int versions) {
        // Two statements read each object. A new version refers to its observation, which PostgreSQL then looks up.
        assertThat(read.get("object_observation")).as("%s: objects", when).isBetween(2L * ITEMS, 2L * ITEMS + versions + 2 * SLICE);
        assertThat(read.get("relationship_observation")).as("%s: relationships", when).isBetween((long) ITEMS, (long) ITEMS + SLICE);
    }

    /** The rows read from each table by the attempt to publish one more collection, which it received before. */
    private static Map<String, Long> publish(ProjectionLab lab) throws InterruptedException {
        lab.advance(Duration.ofMinutes(5));
        Run run = lab.run("plans");
        for (int i = 0; i < ITEMS / 2; i++) {
            run.object("cluster", "k8s.cluster-role", "role" + i).object("cluster", "k8s.policy-rule", "rule" + i);
        }
        for (int i = 0; i < ITEMS; i++) {
            run.relationship("cluster", "k8s.has-rule", "k8s.cluster-role", "role" + i % (ITEMS / 2), "k8s.policy-rule", "rule" + (i * 7 + i / (ITEMS / 2)) % (ITEMS / 2));
        }
        run.delivered().receive();
        Map<String, Long> before = ProjectionPlanIT.counters(db);
        assertThat(run.complete().status()).isEqualTo("PUBLISHED");
        Map<String, Long> after = ProjectionPlanIT.counters(db);
        after.replaceAll((t, n) -> n - before.get(t));
        return after;
    }
}
