package io.identivyr.app.core.projection;

import static org.assertj.core.api.Assertions.assertThat;

import io.identivyr.access.inverse.InverseEvaluator;
import io.identivyr.app.core.access.InverseAccessReport;
import io.identivyr.app.core.access.InverseAccessReport.Question;
import io.identivyr.app.core.access.SourceLoader;
import io.identivyr.app.core.access.SourceLoader.Bounds;
import io.identivyr.app.core.access.SourceLoader.Loaded;
import io.identivyr.app.core.persistence.PlatformTestDatabase;
import io.identivyr.app.core.projection.ProjectionLab.Run;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.stream.IntStream;
import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.Test;

/**
 * Opt-in measurements of an inverse question (M2-9): {@code -Didentivyr.inverse.performance=small,medium}. One source of each
 * kind, of the size of the ADR-036 profiles, read through the projection as the unmodified runtime role. Each question is asked
 * as the command does, so its time is that of one load and of all the candidates; the load alone is measured beside it. The
 * results go to {@code target/inverse-performance.md} and are indicative for this host only.
 */
class InversePerformanceIT {

    private static final int REPEATED = 5;
    private static final Bounds BOUNDS = new Bounds(1, 1_000_000, 10_000, 500, Duration.ofMinutes(10));

    @Test
    void measure() throws Exception {
        String requested = System.getProperty("identivyr.inverse.performance", "");
        Assumptions.assumeFalse(requested.isBlank(), "opt-in: -Didentivyr.inverse.performance=small,medium");
        StringBuilder out = new StringBuilder("# Inverse questions (M2-9)\n\nHost: ").append(Runtime.getRuntime().availableProcessors())
                .append(" logical CPUs, JVM max heap ").append(Runtime.getRuntime().maxMemory() >> 20).append(" MiB. ").append(REPEATED)
                .append(" repetitions: median (min to max), ms.\n\n| Size | Source | Objects / relationships | Bound | Answer | Load alone | Whole question | Heap of the load, MiB |\n")
                .append("| --- | --- | --- | --- | --- | --- | --- | --- |\n");
        for (String size : requested.split(",")) {
            int m = switch (size.strip()) {
                case "small" -> 1;
                case "medium" -> 10;
                default -> throw new IllegalArgumentException(size);
            };
            try (PlatformTestDatabase db = PlatformTestDatabase.dedicated()) {
                ProjectionLab lab = InverseData.database(InverseData.cluster(InverseData.directory(new ProjectionLab(db), "ad"), "k8s", 10), "pg");
                // 1,000 principals at Small, which is the bound itself; 10,000 at Medium, which is above it.
                measure(out, lab, size, InverseData.directory(lab, "ad", 700 * m, 300 * m, 6), new Question("ad", "member", "ad.group", InverseData.guid("g1")),
                        m == 1 ? List.of(1_000) : List.of(1_000, 1_000_000));
                measure(out, lab, size, InverseData.cluster(lab, "k8s", 10, 90 * m, 100 * m, 370 * m), new Question("k8s", "get", "k8s.resource-request",
                        "[\"\",\"secrets\",\"\",\"ns0\",\"x\"]"), List.of(1_000));
                measure(out, lab, size, InverseData.database(lab, "pg", 95 * m, 200 * m, 3), new Question("pg", "SELECT", "pg.relation", "schema:app.s/5.40000"),
                        List.of(1_000));
            }
            Files.writeString(Path.of("target", "inverse-performance.md"), out.toString());
        }
        System.out.println(out);
    }

    private static void measure(StringBuilder out, ProjectionLab lab, String size, Run run, Question q, List<Integer> bounds) {
        assertThat(run.publish()).isEqualTo("PUBLISHED");
        SourceLoader loader = new SourceLoader(lab.projection(), BOUNDS);
        List<Long> loads = new ArrayList<>();
        long[] heap = new long[1];
        for (int i = 0; i < REPEATED; i++) {
            long before = usedHeap();
            Loaded[] loaded = new Loaded[1];
            loads.add(timed(() -> loaded[0] = (Loaded) loader.load(List.of(q.source()))));
            heap[0] = usedHeap() - before;
            assertThat(loaded[0].sources().get(q.source()).objects()).hasSize(run.objects.size());
        }
        for (int bound : bounds) {
            List<Map<String, Object>> answers = new ArrayList<>();
            List<Long> times = IntStream.range(0, REPEATED).mapToObj(i -> timed(() -> answers.add(InverseAccessReport.report(loader, q, bound,
                    bound > InverseEvaluator.MAX_CANDIDATES ? Long.MAX_VALUE : InverseEvaluator.MAX_WORK)))).toList();
            Map<String, Object> a = answers.getFirst();
            Object answer = a.containsKey("refused") ? ((Map<?, ?>) a.get("refused")).get("code") : a.get("counts");
            out.append("| ").append(size).append(" | ").append(q.source()).append(" | ").append(run.objects.size()).append(" / ").append(run.relationships.size())
                    .append(" | ").append(bound).append(" | ").append(answer).append(" | ").append(stats(loads)).append(" | ").append(stats(times)).append(" | ")
                    .append(heap[0] >> 20).append(" |\n");
        }
    }

    private static String stats(List<Long> times) {
        List<Long> t = times.stream().sorted().toList();
        return t.get(t.size() / 2) + " (" + t.getFirst() + " to " + t.getLast() + ")";
    }

    private static long timed(Runnable r) {
        long start = System.nanoTime();
        r.run();
        return (System.nanoTime() - start) / 1_000_000;
    }

    private static long usedHeap() {
        for (int i = 0; i < 3; i++) {
            System.gc();
        }
        return Runtime.getRuntime().totalMemory() - Runtime.getRuntime().freeMemory();
    }
}
