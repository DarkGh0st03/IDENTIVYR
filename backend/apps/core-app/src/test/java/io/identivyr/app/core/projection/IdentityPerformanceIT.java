package io.identivyr.app.core.projection;

import static io.identivyr.app.core.projection.ProjectionLab.grant;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.identivyr.app.core.identity.IdentityDocuments;
import io.identivyr.app.core.persistence.PlatformTestDatabase;
import io.identivyr.identity.EvaluationRefusedException;
import io.identivyr.identity.IdentityConfiguration;
import io.identivyr.identity.IdentityConfiguration.CorrelationRule;
import io.identivyr.identity.IdentityConfiguration.EvaluationBounds;
import io.identivyr.identity.IdentityCorrelation;
import io.identivyr.identity.Results.CorrelationResult;
import io.identivyr.identity.Vocabulary.CorrelationOutcome;
import java.nio.file.Files;
import java.nio.file.Path;
import java.sql.Connection;
import java.sql.Statement;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.Test;
import tools.jackson.databind.json.JsonMapper;

/**
 * Opt-in measurements of the identity evaluation (M1.4c, R06):
 * {@code -Didentivyr.identity.performance=small,medium,concentrated}.
 * One HR source and one Active Directory source in a dedicated database: small has 1,000 employees and
 * 1,250 directory users (about 6% without a number; numbers reused across users, so that shared-identifier
 * claimant sets exist), medium ×10. These are performance fixtures, named for their scale only: "small" here is
 * ten times the people of the synthetic organization's Small profile (100 employees), which the combined
 * HR–AD laboratory materializes and which the M1.5 inventory contract is measured on
 * ({@link IdentityInventoryContractIT}).
 * Fixture loading goes through the real store (with the loader's statement limit lifted if needed; not
 * ingestion performance); the evaluation reads as the unmodified runtime role. Results go to
 * {@code target/identity-performance.md}; they are indicative for this host only and are the measured basis
 * of the laboratory bounds, not thresholds. {@code concentrated} (corrective review §3) measures one shared
 * identifier claimed by N users, at and beyond {@code max-nested-entries}.
 */
class IdentityPerformanceIT {

    static final String OU = "subtree:ou=people,dc=lab";

    @Test
    void measure() throws Exception {
        String requested = System.getProperty("identivyr.identity.performance", "");
        Assumptions.assumeFalse(requested.isBlank(), "opt-in: -Didentivyr.identity.performance=small,medium");
        StringBuilder report = new StringBuilder("# Identity evaluation performance (M1.4c)\n\n")
                .append("Host: ").append(Runtime.getRuntime().availableProcessors()).append(" logical CPUs, JVM max heap ")
                .append(Runtime.getRuntime().maxMemory() >> 20).append(" MiB, ").append(System.getProperty("java.version"))
                .append("; PostgreSQL in a Testcontainers container (")
                .append(PlatformTestDatabase.shared().superuser("SHOW server_version")).append(").\n\n")
                .append("Evaluation: `IdentityCorrelation` over one `JdbcCurrentStateProjection` session as the runtime role, ")
                .append("laboratory bounds, page size 500, one trusted rule on `employee_id` and `employee_number`. ")
                .append("Five sequential evaluations, then four concurrent ones.\n\n");
        for (String name : requested.split(",")) {
            if (name.strip().equals("concentrated")) {
                report.append(concentrated());
                Files.writeString(Path.of("target", "identity-performance.md"), report.toString());
                continue;
            }
            int multiplier = switch (name.strip()) {
                case "small" -> 1;
                case "medium" -> 10;
                default -> throw new IllegalArgumentException(name);
            };
            report.append(measure(name.strip(), multiplier));
            Files.writeString(Path.of("target", "identity-performance.md"), report.toString());
        }
        System.out.println(report);
    }

    private static String measure(String name, int m) throws Exception {
        StringBuilder out = new StringBuilder("## ").append(name).append("\n\n");
        try (PlatformTestDatabase db = PlatformTestDatabase.dedicated()) {
            String hr = "perf-hr-" + name;
            String ad = "perf-ad-" + name;
            ProjectionLab lab = configure(new ProjectionLab(db), hr, ad);
            ProjectionLab loader = loader(db, hr, ad);
            int employees = 1000 * m;
            int users = 1250 * m;
            loader.now = lab.now;
            ProjectionLab.Run hrRun = loader.run(hr);
            for (int i = 0; i < employees; i++) {
                hrRun.object("source", "hr.employee", String.format("E%06d", i), "employment_status", "active");
            }
            long t0 = System.nanoTime();
            hrRun.publish();
            ProjectionLab.Run adRun = loader.run(ad);
            for (int i = 0; i < users; i++) {
                String id = "u" + i;
                if (i % 50 == 0) {
                    adRun.object(OU, "ad.user", id, "employee_id", String.format("E%06d", (i / 50) % employees));
                } else if (i % 16 == 1) {
                    adRun.object(OU, "ad.user", id, "sam_account_name", "svc" + i);
                } else {
                    adRun.object(OU, "ad.user", id, "employee_id", String.format("E%06d", i % employees));
                }
            }
            adRun.publish();
            long load = (System.nanoTime() - t0) / 1_000_000;
            loader.advance(Duration.ofMinutes(1));
            lab.now = loader.now;
            out.append("Dataset: ").append(employees).append(" employees; ").append(users)
                    .append(" directory users. Fixture loading: ").append(load).append(" ms (not ingestion performance).\n\n");

            IdentityConfiguration config = new IdentityConfiguration(Optional.of(hr), true, List.of(new CorrelationRule(
                    "perf", true, true, ad, "ad.user", List.of("employee_id", "employee_number"), hr, "performance IT",
                    IdentityConfiguration.APPROVAL_SCOPE)), EvaluationBounds.laboratory());
            JdbcCurrentStateProjection projection = lab.projection();
            Instant at = lab.now;
            List<Long> times = new ArrayList<>();
            CorrelationResult result = null;
            Runtime rt = Runtime.getRuntime();
            long heapBefore = 0;
            long heapAfter = 0;
            for (int i = 0; i < 5; i++) {
                System.gc();
                heapBefore = rt.totalMemory() - rt.freeMemory();
                long start = System.nanoTime();
                result = projection.read(at, session -> IdentityCorrelation.evaluate(session, config));
                times.add((System.nanoTime() - start) / 1_000_000);
                heapAfter = rt.totalMemory() - rt.freeMemory();
            }
            assertThat(result.principals()).hasSize(users);
            assertThat(result.identities()).hasSize(employees);
            String digest = result.contentDigest();
            ExecutorService pool = Executors.newFixedThreadPool(4);
            long concurrent;
            try {
                long start = System.nanoTime();
                List<Future<CorrelationResult>> runs = new ArrayList<>();
                for (int t = 0; t < 4; t++) {
                    runs.add(pool.submit(() -> projection.read(at, session -> IdentityCorrelation.evaluate(session, config))));
                }
                for (Future<CorrelationResult> f : runs) {
                    assertThat(f.get().contentDigest()).isEqualTo(digest);
                }
                concurrent = (System.nanoTime() - start) / 1_000_000;
            } finally {
                pool.shutdownNow();
            }
            // The bounds refuse the whole evaluation: here with every scanned object counted.
            EvaluationBounds lab0 = EvaluationBounds.laboratory();
            EvaluationBounds tight = new EvaluationBounds(lab0.maxSources(), users / 2, lab0.maxRelationshipsScanned(),
                    lab0.maxAnchors(), lab0.maxPrincipals(), lab0.maxClaims(), lab0.maxResultEntries(),
                    lab0.maxNestedEntries(), lab0.maxEvaluationTime(), lab0.pageSize());
            IdentityConfiguration tightConfig = new IdentityConfiguration(config.authoritativeSource(), true, config.rules(), tight);
            assertThatThrownBy(() -> projection.read(at, session -> IdentityCorrelation.evaluate(session, tightConfig)))
                    .isInstanceOf(EvaluationRefusedException.class).hasMessageStartingWith("bound:max-objects-scanned");

            Collections.sort(times);
            out.append("| Measure | Value |\n| --- | --- |\n")
                    .append("| Evaluation, sequential (min / median / max of 5) | ").append(times.getFirst()).append(" / ")
                    .append(times.get(2)).append(" / ").append(times.getLast()).append(" ms |\n")
                    .append("| Four concurrent evaluations, wall time | ").append(concurrent).append(" ms |\n")
                    .append("| Outcomes | ").append(String.valueOf(result.principals().stream().collect(java.util.stream.Collectors.groupingBy(
                            x -> x.association().outcome().name(), java.util.TreeMap::new, java.util.stream.Collectors.counting()))))
                    .append(" |\n")
                    .append("| Objects scanned / claims | ").append(result.scan().objectsScanned()).append(" / ")
                    .append(result.scan().claims()).append(" |\n")
                    .append("| Result entries (nested lists included) | ").append(result.entries()).append(" |\n")
                    .append("| Claimant groups / largest | ").append(result.claimantGroups().size()).append(" / ")
                    .append(result.claimantGroups().stream().mapToInt(g -> g.claimants().size()).max().orElse(0))
                    .append(" |\n")
                    .append("| Heap in use after an evaluation (approximate, GC before each) | ")
                    .append(heapAfter >> 20).append(" MiB (").append(heapBefore >> 20).append(" MiB before) |\n")
                    .append("| Refusal with max-objects-scanned below the dataset | `bound:max-objects-scanned`, nothing returned |\n\n");
        }
        return out.toString();
    }

    /** One shared identifier claimed by N contemporary users: admitted up to max-nested-entries, refused beyond. */
    private static String concentrated() throws Exception {
        int bound = EvaluationBounds.laboratory().maxNestedEntries();
        StringBuilder out = new StringBuilder("## concentrated\n\n")
                .append("One Active Directory source whose N contemporary users all carry employee number E000000, ")
                .append("10 employees; laboratory bounds (max-nested-entries ").append(bound).append(", max-claims ")
                .append(EvaluationBounds.laboratory().maxClaims()).append("). Three sequential evaluations per size ")
                .append("(median); then the complete inventory document built and serialized as JSON.\n\n")
                .append("| Claimants N | Result | Evaluation, median of 3 | Heap in use after | Result entries | ")
                .append("Claimant groups / claimants listed | Inventory JSON (build + serialize) |\n")
                .append("| --- | --- | --- | --- | --- | --- | --- |\n");
        Runtime rt = Runtime.getRuntime();
        for (int n : List.of(1_000, 5_000, bound, bound + 1)) {
            try (PlatformTestDatabase db = PlatformTestDatabase.dedicated()) {
                String hr = "conc-hr";
                String ad = "conc-ad";
                ProjectionLab lab = configure(new ProjectionLab(db), hr, ad);
                ProjectionLab loader = loader(db, hr, ad);
                loader.now = lab.now;
                ProjectionLab.Run hrRun = loader.run(hr);
                for (int i = 0; i < 10; i++) {
                    hrRun.object("source", "hr.employee", String.format("E%06d", i), "employment_status", "active");
                }
                hrRun.publish();
                ProjectionLab.Run adRun = loader.run(ad);
                for (int i = 0; i < n; i++) {
                    adRun.object(OU, "ad.user", String.format("u%06d", i), "employee_id", "E000000");
                }
                adRun.publish();
                loader.advance(Duration.ofMinutes(1));
                lab.now = loader.now;
                IdentityConfiguration config = new IdentityConfiguration(Optional.of(hr), true, List.of(new CorrelationRule(
                        "conc", true, true, ad, "ad.user", List.of("employee_id", "employee_number"), hr, "performance IT",
                        IdentityConfiguration.APPROVAL_SCOPE)), EvaluationBounds.laboratory());
                JdbcCurrentStateProjection projection = lab.projection();
                Instant at = lab.now;
                if (n > bound) {
                    long start = System.nanoTime();
                    assertThatThrownBy(() -> projection.read(at, session -> IdentityCorrelation.evaluate(session, config)))
                            .isInstanceOf(EvaluationRefusedException.class).hasMessageStartingWith("bound:max-nested-entries");
                    long refused = (System.nanoTime() - start) / 1_000_000;
                    out.append("| ").append(n).append(" | refused `bound:max-nested-entries`, nothing returned | ")
                            .append(refused).append(" ms (to the refusal) | - | - | - | - |\n");
                    continue;
                }
                List<Long> times = new ArrayList<>();
                CorrelationResult result = null;
                long heap = 0;
                for (int i = 0; i < 3; i++) {
                    System.gc();
                    long start = System.nanoTime();
                    result = projection.read(at, session -> IdentityCorrelation.evaluate(session, config));
                    times.add((System.nanoTime() - start) / 1_000_000);
                    heap = rt.totalMemory() - rt.freeMemory();
                }
                Collections.sort(times);
                assertThat(result.claimantGroups()).singleElement().satisfies(g -> assertThat(g.claimants()).hasSize(n));
                assertThat(result.principals()).hasSize(n).allSatisfy(p -> {
                    assertThat(p.association().outcome()).isEqualTo(CorrelationOutcome.AMBIGUOUS);
                    assertThat(p.association().claimantGroups()).hasSize(1);
                });
                assertThat(result.principals().stream().filter(p -> p.association().definitiveCurrent())).isEmpty();
                assertThat(result.identities().stream().mapToInt(i -> i.associations().size()).max().orElse(0)).isEqualTo(n);
                long start = System.nanoTime();
                byte[] json = JsonMapper.builder().build().writeValueAsBytes(IdentityDocuments.full(result));
                long serialize = (System.nanoTime() - start) / 1_000_000;
                out.append("| ").append(n).append(" | every claimant AMBIGUOUS, no definitive association | ")
                        .append(times.get(1)).append(" ms | ").append(heap >> 20).append(" MiB | ").append(result.entries())
                        .append(" | 1 / ").append(n).append(" | ").append(json.length / 1024).append(" KiB, ")
                        .append(serialize).append(" ms |\n");
            }
        }
        return out.append("\n").toString();
    }

    /** Loads fixtures through the real store, with the loader's statement limit lifted on its own connections. */
    private static ProjectionLab loader(PlatformTestDatabase db, String hr, String ad) {
        return configure(new ProjectionLab(db, new ProjectionLab.AppDataSource(db) {
            @Override
            public Connection getConnection() throws java.sql.SQLException {
                Connection c = super.getConnection();
                try (Statement st = c.createStatement()) {
                    st.execute("SET statement_timeout = 0");
                }
                return c;
            }
        }), hr, ad);
    }

    private static ProjectionLab configure(ProjectionLab lab, String hr, String ad) {
        return lab.configure(hr, "hr-1", "hr-csv", null, grant("source", List.of("hr.employee"), List.of()))
                .configure(ad, "ad-1", "active-directory", "dom-1", grant(OU, List.of("ad.user"), List.of()));
    }
}
