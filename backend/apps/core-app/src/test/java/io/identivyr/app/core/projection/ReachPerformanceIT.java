package io.identivyr.app.core.projection;

import static org.assertj.core.api.Assertions.assertThat;

import io.identivyr.access.EvaluationRefusedException;
import io.identivyr.access.inverse.InverseEvaluator;
import io.identivyr.access.kubernetes.KubernetesReach;
import io.identivyr.app.core.access.ReachQuestion;
import io.identivyr.app.core.access.SourceLoader;
import io.identivyr.app.core.access.SourceLoader.Bounds;
import io.identivyr.app.core.access.SourceLoader.Loaded;
import io.identivyr.app.core.access.TestQuestions;
import io.identivyr.app.core.persistence.PlatformTestDatabase;
import io.identivyr.app.core.projection.ProjectionLab.Run;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.function.Supplier;
import java.util.stream.Collectors;
import java.util.stream.IntStream;
import java.util.stream.Stream;
import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.Test;

/**
 * Opt-in measurements of the question what an account reaches (FR-049): {@code -Didentivyr.reach.performance=small,medium}. The clusters are
 * those of {@link InversePerformanceIT}, with more accounts: one just below the bound of the lines, one beyond it, one whose rules name
 * many resources and many objects, one whose role names domains of signers and is bound many times, and one whose rules hold verbs that no
 * request has and spend all the work. The results go to {@code target/reach-performance.md} and are indicative for this host only.
 */
class ReachPerformanceIT {

    private static final int REPEATED = 7;
    private static final Bounds BOUNDS = new Bounds(1, 1_000_000, 10_000, 500, Duration.ofMinutes(10));

    @Test
    void measure() throws Exception {
        String requested = System.getProperty("identivyr.reach.performance", "");
        Assumptions.assumeFalse(requested.isBlank(), "opt-in: -Didentivyr.reach.performance=small,medium");
        StringBuilder out = new StringBuilder("# What an account reaches (FR-049)\n\nHost: ").append(Runtime.getRuntime().availableProcessors())
                .append(" logical CPUs. ").append(REPEATED).append(" repetitions: median (min to max), ms.\n\n")
                .append("| Size | Account | Answer | Load | Evaluation |\n| --- | --- | --- | --- | --- |\n");
        for (String size : requested.split(",")) {
            int m = switch (size.strip()) {
                case "small" -> 1;
                case "medium" -> 10;
                default -> throw new IllegalArgumentException(size);
            };
            try (PlatformTestDatabase db = PlatformTestDatabase.dedicated()) {
                ProjectionLab lab = InverseData.cluster(new ProjectionLab(db), "k8s", 10);
                Run cluster = InverseData.cluster(lab, "k8s", 10, 90 * m, 100 * m, 370 * m);
                for (String account : List.of("many", "beyond", "wide", "domains", "spent")) {
                    cluster.object("namespace:ns0", "k8s.service-account", "id-" + account, "name", account, "namespace", "ns0");
                }
                for (int i = 0; i < 334; i++) { // each of these roles has three rules
                    if (i < 333) {
                        bind(cluster, "many" + i, "role" + i % (100 * m), "many");
                    }
                    bind(cluster, "beyond" + i, "role" + i % (100 * m), "beyond");
                }
                for (int i = 0; i < 100; i++) {
                    int role = i;
                    role(cluster, "wide" + i, "[\"*\"]", "[\"\",\"apps\"]", array(IntStream.range(0, 30).mapToObj(n -> "things" + role + "x" + n)),
                            array(IntStream.range(0, 30).mapToObj(n -> "o" + n)));
                    bind(cluster, "wide" + i, "wide" + i, "wide");
                }
                role(cluster, "domains", array(Stream.of("get", "list", "watch", "create", "update", "patch", "delete", "deletecollection")), "[\"apps\"]",
                        array(IntStream.range(0, 100).mapToObj(n -> "r" + n)), array(IntStream.range(0, 100).mapToObj(n -> "d" + n + "/*")));
                IntStream.range(0, 24).forEach(i -> bind(cluster, "domains" + i, "domains", "domains"));
                for (int i = 0; i < 100; i++) {
                    int role = i;
                    role(cluster, "spent" + i, array(IntStream.range(0, 20).mapToObj(n -> "V" + n)), "[\"apps\"]",
                            array(IntStream.range(0, 30).mapToObj(n -> "things" + role + "x" + n)), "[]");
                    bind(cluster, "spent" + i, "spent" + i, "spent");
                }
                assertThat(cluster.publish()).isEqualTo("PUBLISHED");
                for (String account : List.of("ns1:sa1", "ns0:many", "ns0:beyond", "ns0:wide", "ns0:domains", "ns0:spent")) {
                    measure(out, lab, size, account);
                }
            }
            Files.writeString(Path.of("target", "reach-performance.md"), out.toString());
        }
        System.out.println(out);
    }

    private static String array(Stream<String> values) {
        return values.map(v -> "\"" + v + "\"").collect(Collectors.joining(",", "[", "]"));
    }

    /** A ClusterRole with one rule. */
    private static void role(Run run, String name, String verbs, String groups, String resources, String names) {
        run.object("cluster", "k8s.cluster-role", name, "name", name, "rule_count", "1");
        run.object("cluster", "k8s.policy-rule", name + ":0", "verbs", verbs, "api_groups", groups, "resources", resources, "resource_names", names);
        run.relationship("cluster", "k8s.has-rule", "k8s.cluster-role", name, "k8s.policy-rule", name + ":0");
    }

    private static void bind(Run run, String id, String role, String account) {
        run.object("cluster", "k8s.cluster-role-binding", id, "name", id, "role_ref_kind", "ClusterRole", "role_ref_name", role, "subject_count", "1");
        run.object("cluster", "k8s.binding-subject", id + ":1", "kind", "ServiceAccount", "name", account, "namespace", "ns0");
        run.relationship("cluster", "k8s.has-subject", "k8s.cluster-role-binding", id, "k8s.binding-subject", id + ":1");
    }

    private static void measure(StringBuilder out, ProjectionLab lab, String size, String account) {
        ReachQuestion question = TestQuestions.readReach("""
                {"format":"access-reach-question/1","domain":"kubernetes-rbac","source":"k8s",
                "subject":{"kind":"user","name":"system:serviceaccount:%s"},"within":null}""".formatted(account));
        SourceLoader loader = new SourceLoader(lab.projection(), BOUNDS);
        Loaded[] loaded = new Loaded[1];
        String[] answer = new String[1];
        List<Long> loads = new ArrayList<>();
        List<Long> evaluations = new ArrayList<>();
        for (int i = 0; i < REPEATED; i++) {
            loads.add(timed(() -> loaded[0] = (Loaded) loader.load(List.of("k8s"))));
            evaluations.add(timed(() -> answer[0] = answer(question, loaded[0])));
        }
        out.append("| ").append(size).append(" | ").append(account).append(" | ").append(answer[0]).append(" | ").append(stats(loads)).append(" | ")
                .append(stats(evaluations)).append(" |\n");
    }

    private static String answer(ReachQuestion question, Loaded loaded) {
        try {
            KubernetesReach.Answer a = ((ReachQuestion.Answer) question.evaluator().answer(loaded, InverseEvaluator.MAX_WORK)).reach();
            return a.lines().size() + " lines, " + a.notEvaluated().count().values().stream().mapToInt(Integer::intValue).sum() + " bindings not examined";
        } catch (EvaluationRefusedException e) {
            return "refused: `" + e.bound() + "`";
        }
    }

    private static String stats(List<Long> times) {
        List<Long> t = times.stream().sorted().toList();
        return t.get(t.size() / 2) + " (" + t.getFirst() + " to " + t.getLast() + ")";
    }

    private static long timed(Supplier<?> r) {
        long start = System.nanoTime();
        r.get();
        return (System.nanoTime() - start) / 1_000_000;
    }
}
