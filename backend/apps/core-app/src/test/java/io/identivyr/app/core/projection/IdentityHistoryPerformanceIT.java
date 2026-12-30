package io.identivyr.app.core.projection;

import static org.assertj.core.api.Assertions.assertThat;

import io.identivyr.app.core.identity.IdentityHistoryReader;
import io.identivyr.app.core.identity.IdentityHistoryReader.Page;
import io.identivyr.app.core.persistence.PlatformTestDatabase;
import io.identivyr.identity.IdentityId;
import java.time.Duration;
import java.util.Arrays;
import java.util.List;
import java.util.Optional;
import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.Test;

/**
 * Opt-in measurement of the history of one identity (FR-026): {@code -Didentivyr.history.performance=RUNS,RUNS}. One HR source with
 * 10,000 employees and so many published runs, each of which saw 101 of them. One
 * measured person was seen by all, and changed by every fifth; the other was seen by the first run only.
 * The first run is published by the store and the others are copies of its rows, written by the superuser: ten thousand
 * discoveries one after the other would take hours. It reads as the unmodified runtime role, with its statement limit. Indicative
 * for this host only, not a threshold.
 */
class IdentityHistoryPerformanceIT {

    private static final int EMPLOYEES = 10_000;

    @Test
    void measure() {
        String requested = System.getProperty("identivyr.history.performance", "");
        Assumptions.assumeFalse(requested.isBlank(), "opt-in: -Didentivyr.history.performance=1000,10000");
        for (String runs : requested.split(",")) {
            measure(Integer.parseInt(runs.strip()));
        }
    }

    private static void measure(int runs) {
        try (PlatformTestDatabase db = PlatformTestDatabase.dedicated()) {
            String source = "perf-history";
            ProjectionLab lab = new ProjectionLab(db).configure(source, "hr-1", "hr-csv", null,
                    ProjectionLab.grant("source", List.of("hr.employee"), List.of()));
            ProjectionLab.Run first = lab.run(source);
            for (int i = 0; i < EMPLOYEES; i++) {
                first.object("source", "hr.employee", String.format("E%06d", i), "employment_status", "active", "hire_date", "2020-01-01");
            }
            assertThat(first.publish()).isEqualTo("PUBLISHED");
            db.superuser("SET session_replication_role = replica; SET search_path = identivyr; "
                    + "CREATE TEMP TABLE copy AS SELECT n, gen_random_uuid() AS run_id FROM generate_series(1, " + (runs - 1) + ") n; "
                    + "INSERT INTO observation_run SELECT (jsonb_populate_record(r, jsonb_build_object('run_id', k.run_id, "
                    + "  'started_at', r.started_at + k.n * interval '1 hour', 'received_at', r.received_at + k.n * interval '1 hour', "
                    + "  'finished_at', r.finished_at + k.n * interval '1 hour', 'closed_at', r.closed_at + k.n * interval '1 hour'))).* "
                    + "  FROM observation_run r, copy k; "
                    + "INSERT INTO observation_coverage SELECT (jsonb_populate_record(o, jsonb_build_object('run_id', k.run_id))).* "
                    + "  FROM observation_coverage o, copy k; "
                    + "INSERT INTO observation_batch SELECT (jsonb_populate_record(b, jsonb_build_object('run_id', k.run_id))).* "
                    + "  FROM observation_batch b, copy k WHERE b.sequence = 0; "
                    + "INSERT INTO object_observation SELECT (jsonb_populate_record(o, jsonb_build_object('observation_id', gen_random_uuid(), "
                    + "  'run_id', k.run_id, 'sequence', 0, 'observed_at', o.observed_at + k.n * interval '1 hour', "
                    + "  'facts', o.facts || jsonb_build_object('employment_status', 's' || (k.n / 5))))).* "
                    + "  FROM object_observation o, copy k WHERE o.native_id BETWEEN 'E005000' AND 'E005100'; "
                    + "INSERT INTO source_object_version SELECT v.object_id, 1 + k.n / 5, o.facts, v.facts_digest, o.run_id, o.observation_id, "
                    + "  o.observed_at, o.observed_at FROM copy k JOIN object_observation o ON o.run_id = k.run_id AND o.native_id = 'E005000' "
                    + "  JOIN source_object s ON s.source_system = o.source_system AND s.object_type = o.object_type AND s.native_id = o.native_id "
                    + "  JOIN source_object_version v ON v.object_id = s.object_id AND v.version = 1 WHERE k.n % 5 = 0; "
                    + "UPDATE source_object SET current_version = 1 + " + (runs - 1) / 5 + ", last_run_id = k.run_id, presence_run_id = k.run_id "
                    + "  FROM copy k WHERE k.n = " + (runs - 1) + " AND native_id = 'E005000'; "
                    + "UPDATE source_object SET presence = 'NOT_OBSERVED_IN_COMPLETE_RUN', presence_run_id = k.run_id "
                    + "  FROM copy k WHERE k.n = 1 AND native_id = 'E009999';");
            IdentityHistoryReader reader = new IdentityHistoryReader(lab.dataSource);
            System.out.println("history of one identity, " + runs + " runs, " + EMPLOYEES + " employees");
            System.out.println("  before ANALYZE: " + times(reader, source, runs));
            db.superuser("ANALYZE");
            System.out.println("  after ANALYZE:  " + times(reader, source, runs));
        }
    }

    private static String times(IdentityHistoryReader reader, String source, int runs) {
        return "seen by every run " + times(reader, source, "E005000", 1 + (runs - 1) / 5) + ", seen by the first only "
                + times(reader, source, "E009999", 1);
    }

    private static String times(IdentityHistoryReader reader, String source, String person, int version) {
        long[] ms = new long[5];
        for (int i = 0; i < ms.length; i++) {
            long start = System.nanoTime();
            Page page = reader.read(source, IdentityId.of(source, "hr.employee", person), Optional.empty(), 200).orElseThrow();
            ms[i] = Duration.ofNanos(System.nanoTime() - start).toMillis();
            assertThat(page.presence()).isEqualTo(version == 1 ? "NOT_OBSERVED_IN_COMPLETE_RUN" : "OBSERVED");
            assertThat(page.entries().get(version == 1 ? 1 : 0).version()).contains(version);
        }
        return Arrays.toString(ms) + " ms";
    }
}
