package io.identivyr.app.core.projection;

import static org.assertj.core.api.Assertions.assertThat;

import io.identivyr.access.AccessQuery;
import io.identivyr.access.AccessResult;
import io.identivyr.access.EntityRef;
import io.identivyr.access.Work;
import io.identivyr.access.inverse.InverseEvaluator;
import io.identivyr.access.kubernetes.KubernetesFacts;
import io.identivyr.access.kubernetes.KubernetesRbacEvaluator;
import io.identivyr.access.kubernetes.KubernetesRequest;
import io.identivyr.access.postgresql.PostgresqlEvaluator;
import io.identivyr.access.postgresql.PostgresqlFacts;
import io.identivyr.app.core.access.TestQuestions;
import io.identivyr.app.core.access.AccessQuestion;
import io.identivyr.app.core.access.SourceLoader;
import io.identivyr.app.core.access.SourceLoader.Bounds;
import io.identivyr.app.core.access.SourceLoader.Loaded;
import io.identivyr.app.core.access.SourceLoader.SourceFacts;
import io.identivyr.app.core.persistence.PlatformTestDatabase;
import io.identivyr.app.core.projection.ProjectionLab.Run;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.function.Supplier;
import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.Test;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

/**
 * Opt-in measurements of a forward question before and after it looks for one step (M2-11-b, gate 5):
 * {@code -Didentivyr.forward.performance=small,medium}. The sources are those of {@link InversePerformanceIT}, each with one more
 * subject that may take a step to every other identity and finds no access there, or finds it with each; and chains of roles, where each
 * step leads to a role that has as many others to ask about. The results go to {@code target/forward-performance.md} and are indicative for this host only.
 */
class ForwardPerformanceIT {

    private static final int REPEATED = 7;
    private static final Bounds BOUNDS = new Bounds(1, 1_000_000, 10_000, 500, Duration.ofMinutes(10));
    private static final String WORST = "29999";

    @Test
    void measure() throws Exception {
        String requested = System.getProperty("identivyr.forward.performance", "");
        Assumptions.assumeFalse(requested.isBlank(), "opt-in: -Didentivyr.forward.performance=small,medium");
        StringBuilder out = new StringBuilder("# Forward questions, before and after (M2-11-b)\n\nHost: ").append(Runtime.getRuntime().availableProcessors())
                .append(" logical CPUs. ").append(REPEATED).append(" repetitions: median (min to max), ms. Before: the direct evaluator.\n\n")
                .append("| Size | Source | Subject | Answer before | Answer now | Load | Evaluation before | Evaluation now |\n| --- | --- | --- | --- | --- | --- | --- | --- |\n");
        for (String size : requested.split(",")) {
            int m = switch (size.strip()) {
                case "small" -> 1;
                case "medium" -> 10;
                default -> throw new IllegalArgumentException(size);
            };
            try (PlatformTestDatabase db = PlatformTestDatabase.dedicated()) {
                ProjectionLab lab = InverseData.database(InverseData.cluster(new ProjectionLab(db), "k8s", 10), "pg");
                Run cluster = InverseData.cluster(lab, "k8s", 10, 90 * m, 100 * m, 370 * m);
                cluster.object("namespace:ns0", "k8s.service-account", "id-worst", "name", "worst", "namespace", "ns0");
                cluster.object("cluster", "k8s.cluster-role", "steps", "name", "steps", "rule_count", "2");
                rule(cluster, "steps:0", "create", "pods");
                rule(cluster, "steps:1", "impersonate", "serviceaccounts");
                cluster.object("cluster", "k8s.cluster-role-binding", "worst", "name", "worst", "role_ref_kind", "ClusterRole", "role_ref_name", "steps",
                        "subject_count", "1");
                cluster.object("cluster", "k8s.binding-subject", "worst:1", "kind", "ServiceAccount", "name", "worst", "namespace", "ns0");
                cluster.relationship("cluster", "k8s.has-subject", "k8s.cluster-role-binding", "worst", "k8s.binding-subject", "worst:1");
                Run database = InverseData.database(lab, "pg", 95 * m, 200 * m, 3);
                database.object("cluster", "pg.role", WORST, "superuser", "false");
                for (int i = 0; i < 95 * m; i++) {
                    String membership = "" + (70_000 + i);
                    database.object("cluster", "pg.membership", membership, "inherit_option", "false", "set_option", "true", "admin_option", "true");
                    database.relationship("cluster", "pg.member", "pg.membership", membership, "pg.role", WORST);
                    database.relationship("cluster", "pg.granted-role", "pg.membership", membership, "pg.role", "" + (20_000 + i));
                }
                assertThat(cluster.publish()).isEqualTo("PUBLISHED");
                assertThat(database.publish()).isEqualTo("PUBLISHED");
                for (String verb : List.of("get", "delete")) {
                    for (String account : List.of("sa1", "worst")) {
                        String ns = account.equals("worst") ? "ns0" : "ns1";
                        measure(out, lab, size, "k8s", account + ", " + verb, """
                                {"format":"access-question/1","domain":"kubernetes-rbac","source":"k8s","subject":{"kind":"user","name":"system:serviceaccount:%s:%s"},
                                "request":{"verb":"%s","apiGroup":"","resource":"secrets","namespace":"ns0","name":"x"}}""".formatted(ns, account, verb));
                    }
                }
                for (String privilege : List.of("SELECT", "DELETE")) {
                    for (String role : List.of("20050", WORST)) {
                        measure(out, lab, size, "pg", role + ", " + privilege, """
                                {"format":"access-question/1","domain":"postgresql-privileges","source":"pg","subject":{"kind":"role","nativeId":"%s"},
                                "request":{"privilege":"%s","type":"pg.relation","nativeId":"schema:app.s/5.40000"}}""".formatted(role, privilege));
                    }
                }
            }
            for (int roles : m == 1 ? List.of(95) : List.of(100, 300, 950, 8_000)) {
                try (PlatformTestDatabase db = PlatformTestDatabase.dedicated()) {
                    ProjectionLab lab = InverseData.database(new ProjectionLab(db), "pg");
                    assertThat(chain(lab, "pg", roles).publish()).isEqualTo("PUBLISHED");
                    measure(out, lab, size, "pg", "first of " + roles + " roles in a chain", """
                            {"format":"access-question/1","domain":"postgresql-privileges","source":"pg","subject":{"kind":"role","nativeId":"20000"},
                            "request":{"privilege":"DELETE","type":"pg.relation","nativeId":"schema:app.s/5.40000"}}""");
                }
            }
            Files.writeString(Path.of("target", "forward-performance.md"), out.toString());
        }
        System.out.println(out);
    }

    /** Each role is a member of the next one, with INHERIT and SET: every one of them can be switched to, and each inherits from all that follow. */
    static Run chain(ProjectionLab lab, String source, int roles) {
        Run run = InverseData.database(lab, source, 1, 1, 1);
        for (int i = 1; i < roles; i++) {
            String membership = "" + (70_000 + i);
            run.object("cluster", "pg.role", "" + (20_000 + i), "superuser", "false");
            run.object("cluster", "pg.membership", membership, "inherit_option", "true", "set_option", "true", "admin_option", "false");
            run.relationship("cluster", "pg.member", "pg.membership", membership, "pg.role", "" + (19_999 + i));
            run.relationship("cluster", "pg.granted-role", "pg.membership", membership, "pg.role", "" + (20_000 + i));
        }
        return run;
    }

    private static void rule(Run run, String id, String verb, String resource) {
        run.object("cluster", "k8s.policy-rule", id, "verbs", "[\"" + verb + "\"]", "api_groups", "[\"\"]", "resources", "[\"" + resource + "\"]");
        run.relationship("cluster", "k8s.has-rule", "k8s.cluster-role", "steps", "k8s.policy-rule", id);
    }

    private static void measure(StringBuilder out, ProjectionLab lab, String size, String source, String who, String json) {
        AccessQuestion question = TestQuestions.read(json);
        SourceLoader loader = new SourceLoader(lab.projection(), BOUNDS);
        Loaded[] loaded = new Loaded[1];
        List<Long> loads = new ArrayList<>();
        List<Long> before = new ArrayList<>();
        List<Long> now = new ArrayList<>();
        AccessResult[] answers = new AccessResult[2];
        JsonNode asked = JsonMapper.shared().readTree(json);
        AccessQuery query = query(source, asked.get("subject"), asked.get("request"));
        for (int i = 0; i < REPEATED; i++) {
            loads.add(timed(() -> loaded[0] = (Loaded) loader.load(List.of(source))));
            now.add(timed(() -> answers[1] = answer(question, loaded[0], InverseEvaluator.MAX_WORK)));
            before.add(timed(() -> answers[0] = direct(source, query, loaded[0])));
        }
        out.append("| ").append(size).append(" | ").append(source).append(" | ").append(who).append(" | ").append(answers[0].outcome()).append(" | ")
                .append(answers[1] == null ? "refused: `work-limit`" : answers[1].outcome()).append(" | ").append(stats(loads)).append(" | ").append(stats(before)).append(" | ").append(stats(now)).append(" |\n");
    }

    private static AccessQuery query(String source, JsonNode subject, JsonNode request) {
        return source.equals("k8s")
                ? KubernetesRequest.resource(request.get("verb").asString(), "", "secrets", null, "ns0", "x").askedFor(source, subject.get("name").asString())
                : new AccessQuery(new AccessQuery.Subject(new EntityRef(source, "pg.role", subject.get("nativeId").asString())),
                        new AccessQuery.Action(request.get("privilege").asString()),
                        new AccessQuery.Resource(new EntityRef(source, "pg.relation", request.get("nativeId").asString())));
    }

    /** {@code null} if it is refused. */
    private static AccessResult answer(AccessQuestion question, Loaded loaded, long maxWork) {
        try {
            return ((AccessQuestion.Answer) question.evaluator().answer(loaded, null, maxWork)).result();
        } catch (Work.ExhaustedException e) {
            return null;
        }
    }

    private static AccessResult direct(String source, AccessQuery query, Loaded loaded) {
        SourceFacts s = loaded.sources().get(source);
        return source.equals("k8s")
                ? new KubernetesRbacEvaluator().evaluate(query, new KubernetesFacts(s.state(), s.objects(), s.relationships(), s.coverage()),
                        KubernetesRbacEvaluator.provenance(loaded.context(), source, Optional.empty()))
                : new PostgresqlEvaluator().evaluate(query, new PostgresqlFacts(s.state(), s.objects(), s.relationships(), s.coverage()),
                        PostgresqlEvaluator.provenance(loaded.context(), source));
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
