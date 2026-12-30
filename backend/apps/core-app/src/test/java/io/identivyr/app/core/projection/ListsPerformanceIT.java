package io.identivyr.app.core.projection;

import static org.assertj.core.api.Assertions.assertThat;

import io.identivyr.access.EvaluationRefusedException;
import io.identivyr.access.inverse.InverseEvaluator;
import io.identivyr.app.core.access.AskedQuestion;
import io.identivyr.app.core.access.ListAnswer;
import io.identivyr.app.core.access.ReachQuestion;
import io.identivyr.app.core.access.SourceLoader;
import io.identivyr.app.core.access.SourceLoader.Bounds;
import io.identivyr.app.core.access.SourceLoader.Loaded;
import io.identivyr.app.core.access.StepsQuestion;
import io.identivyr.app.core.access.TestQuestions;
import io.identivyr.app.core.persistence.PlatformTestDatabase;
import io.identivyr.app.core.projection.ProjectionLab.Run;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.Test;
import tools.jackson.databind.json.JsonMapper;

/**
 * Opt-in measurements of what a role and a principal reach (FR-049) and of the chains of steps (FR-048): {@code -Didentivyr.lists.performance=medium}.
 * The sources are those of {@link InversePerformanceIT}, with more subjects: some just below a bound, some beyond it. A whole question is the load, the
 * evaluation and the document as JSON. The results go to {@code target/lists-performance.md} and are indicative for this host only.
 */
class ListsPerformanceIT {

    private static final int REPEATED = 5;
    private static final Bounds BOUNDS = new Bounds(1, 1_000_000, 10_000, 500, Duration.ofMinutes(10));
    private static final JsonMapper JSON = JsonMapper.builder().build();

    private final StringBuilder out = new StringBuilder();

    @Test
    void measure() throws Exception {
        String requested = System.getProperty("identivyr.lists.performance", "");
        Assumptions.assumeFalse(requested.isBlank(), "opt-in: -Didentivyr.lists.performance=small,medium");
        out.append("# What a role and a principal reach, and the chains of steps (FR-048, FR-049)\n\nHost: ").append(Runtime.getRuntime().availableProcessors())
                .append(" logical CPUs, JVM max heap ").append(Runtime.getRuntime().maxMemory() >> 20).append(" MiB. ").append(REPEATED)
                .append(" repetitions: median (min to max), ms. Heap: what the loaded source and the answer hold, after a collection.\n\n")
                .append("| Size | Question | Subject | Answer | JSON, KiB | Evaluation | Whole question | Heap, MiB |\n| --- | --- | --- | --- | --- | --- | --- | --- |\n");
        for (String size : requested.split(",")) {
            int m = switch (size.strip()) {
                case "small" -> 1;
                case "medium" -> 10;
                default -> throw new IllegalArgumentException(size);
            };
            try (PlatformTestDatabase db = PlatformTestDatabase.dedicated()) {
                ProjectionLab lab = InverseData.database(InverseData.cluster(InverseData.directory(new ProjectionLab(db), "ad"), "k8s", 10), "pg");
                roles(lab, m);
                for (String role : List.of("20500", "30001", "30002", "30003", "10")) {
                    measure(size, lab, "pg", reach("postgresql-privileges", "pg", role(role)), role);
                }
                for (String role : List.of("20500", "30002", "30004", "30005")) {
                    measure(size, lab, "pg", steps("postgresql-privileges", "pg", role(role)), role);
                }
                principals(lab, m);
                for (String user : List.of("u1", "many", "beyond")) {
                    measure(size, lab, "ad", reach("active-directory-membership", "ad", "{\"kind\":\"account\",\"type\":\"ad.user\",\"nativeId\":\""
                            + InverseData.guid(user) + "\"}"), user);
                }
                accounts(lab, m);
                for (String account : List.of("ns1:sa1", "ns0:runner", "ns0:actor", "ns0:both")) {
                    measure(size, lab, "k8s", steps("kubernetes-rbac", "k8s", "{\"kind\":\"user\",\"name\":\"system:serviceaccount:" + account + "\"}"), account);
                }
            }
            Files.writeString(Path.of("target", "lists-performance.md"), out.toString());
        }
        System.out.println(out);
    }

    /** 30001 has just below a thousand lines, 30002 more; 30003 reads all data; 30004 administers every role, 30005 can switch to the first of a long chain. */
    private static void roles(ProjectionLab lab, int m) {
        Run run = InverseData.database(lab, "pg", 95 * m, 200 * m, 3);
        List.of("30001", "30002", "30003", "30004", "30005").forEach(r -> run.object("cluster", "pg.role", r, "superuser", "false", "can_login", "true"));
        for (int i = 0; i < 200 * m; i++) {
            for (String who : i < 990 ? List.of("30001", "30002") : List.of("30002")) {
                String table = "5." + (40_000 + i);
                String acl = "relation:" + table + "/" + who + "/10";
                run.object("schema:app.s", "pg.acl-entry", acl, "object_kind", "relation", "privileges", "SELECT,INSERT", "grantee_public", "false");
                run.relationship("schema:app.s", "pg.acl-on", "pg.acl-entry", acl, "pg.relation", table);
                run.relationship("schema:app.s", "pg.acl-grantee", "pg.acl-entry", acl, "pg.role", who);
            }
        }
        member(run, "100001", "30003", "6181", "false");
        for (int i = 0; i < 95 * m; i++) {
            member(run, "" + (110_000 + i), "30004", "" + (20_000 + i), "true");
        }
        for (int i = 0; i < 20; i++) {
            run.object("cluster", "pg.role", "" + (31_000 + i), "superuser", "false", "can_login", "true");
            member(run, "" + (120_000 + i), i == 0 ? "30005" : "" + (30_999 + i), "" + (31_000 + i), "false");
        }
        assertThat(run.publish()).isEqualTo("PUBLISHED");
    }

    private static void member(Run run, String id, String who, String in, String admin) {
        run.object("cluster", "pg.membership", id, "inherit_option", "true", "set_option", String.valueOf(admin.equals("false")), "admin_option", admin);
        run.relationship("cluster", "pg.member", "pg.membership", id, "pg.role", who);
        run.relationship("cluster", "pg.granted-role", "pg.membership", id, "pg.role", in);
    }

    private static void principals(ProjectionLab lab, int m) {
        Run run = InverseData.directory(lab, "ad", 700 * m, 300 * m, 6);
        List.of("many", "beyond").forEach(u -> run.object(InverseData.CORP, "ad.user", InverseData.guid(u), "account_disabled", "false"));
        for (int i = 0; i < 300 * m; i++) {
            if (i < 980) {
                run.relationship(InverseData.CORP, "ad.member-of", "ad.user", InverseData.guid("many"), "ad.group", InverseData.guid("g" + i));
            }
            run.relationship(InverseData.CORP, "ad.member-of", "ad.user", InverseData.guid("beyond"), "ad.group", InverseData.guid("g" + i));
        }
        assertThat(run.publish()).isEqualTo("PUBLISHED");
    }

    /** Every account can create pods in one namespace besides; runner in all of them, actor can impersonate every account, and both do both. */
    private static void accounts(ProjectionLab lab, int m) {
        Run run = InverseData.cluster(lab, "k8s", 10, 90 * m, 100 * m, 370 * m);
        rule(run, "pods", "create", "pods");
        rule(run, "act", "impersonate", "serviceaccounts");
        for (String account : List.of("runner", "actor", "both")) {
            run.object("namespace:ns0", "k8s.service-account", "id-" + account, "name", account, "namespace", "ns0");
        }
        bind(run, "cluster", "runs", "pods", "runner", "ns0");
        bind(run, "cluster", "acts", "act", "actor", "ns0");
        bind(run, "cluster", "both-runs", "pods", "both", "ns0");
        bind(run, "cluster", "both-acts", "act", "both", "ns0");
        for (int i = 0; i < 90 * m; i++) {
            bind(run, "namespace:ns" + i / 10 % 10, "next" + i, "pods", "sa" + i, "ns" + i % 10);
        }
        assertThat(run.publish()).isEqualTo("PUBLISHED");
    }

    private static void rule(Run run, String name, String verb, String resource) {
        run.object("cluster", "k8s.cluster-role", name, "name", name, "rule_count", "1");
        run.object("cluster", "k8s.policy-rule", name + ":0", "verbs", "[\"" + verb + "\"]", "api_groups", "[\"\"]", "resources", "[\"" + resource + "\"]");
        run.relationship("cluster", "k8s.has-rule", "k8s.cluster-role", name, "k8s.policy-rule", name + ":0");
    }

    private static void bind(Run run, String partition, String id, String role, String account, String namespace) {
        String type = partition.equals("cluster") ? "k8s.cluster-role-binding" : "k8s.role-binding";
        run.object(partition, type, id, "name", id, "role_ref_kind", "ClusterRole", "role_ref_name", role, "subject_count", "1");
        run.object(partition, "k8s.binding-subject", id + ":1", "kind", "ServiceAccount", "name", account, "namespace", namespace);
        run.relationship(partition, "k8s.has-subject", type, id, "k8s.binding-subject", id + ":1");
    }

    private static String role(String oid) {
        return "{\"kind\":\"role\",\"nativeId\":\"" + oid + "\"}";
    }

    private static ReachQuestion reach(String domain, String source, String subject) {
        return TestQuestions.readReach("{\"format\":\"access-reach-question/1\",\"domain\":\"" + domain + "\",\"source\":\"" + source + "\",\"subject\":" + subject + "}");
    }

    private static StepsQuestion steps(String domain, String source, String subject) {
        return TestQuestions.readSteps("{\"format\":\"access-steps-question/1\",\"domain\":\"" + domain + "\",\"source\":\"" + source + "\",\"subject\":" + subject + "}");
    }

    private void measure(String size, ProjectionLab lab, String source, AskedQuestion question, String subject) throws Exception {
        SourceLoader loader = new SourceLoader(lab.projection(), BOUNDS);
        List<Long> evaluations = new ArrayList<>();
        List<Long> wholes = new ArrayList<>();
        String said = null;
        int bytes = 0;
        for (int i = 0; i < REPEATED; i++) {
            long start = System.nanoTime();
            Loaded loaded = (Loaded) loader.load(List.of(source));
            long evaluation = System.nanoTime();
            try {
                ListAnswer answer = answer(question, loaded);
                evaluations.add((System.nanoTime() - evaluation) / 1_000_000);
                Map<String, Object> document = answer.document(question);
                bytes = JSON.writeValueAsBytes(document).length;
                said = ((List<?>) document.get("lines")).size() + " lines, " + (answer.workLimit() ? "work spent" : answer.complete() ? "complete" : "not complete");
            } catch (EvaluationRefusedException e) {
                evaluations.add((System.nanoTime() - evaluation) / 1_000_000);
                said = "refused: `" + e.bound() + "`";
            }
            wholes.add((System.nanoTime() - start) / 1_000_000);
        }
        long before = usedHeap();
        Loaded loaded = (Loaded) loader.load(List.of(source));
        Object answer;
        try {
            answer = answer(question, loaded).document(question);
        } catch (EvaluationRefusedException e) {
            answer = e;
        }
        long held = usedHeap() - before;
        assertThat(loaded.sources()).isNotEmpty();
        assertThat(answer).isNotNull();
        out.append("| ").append(size).append(" | ")
                .append(question instanceof StepsQuestion ? "chains, " : "reach, ").append(source).append(" | ").append(subject).append(" | ").append(said).append(" | ")
                .append(bytes >> 10).append(" | ").append(stats(evaluations)).append(" | ").append(stats(wholes)).append(" | ").append(held >> 20).append(" |\n");
    }

    private static ListAnswer answer(AskedQuestion question, Loaded loaded) {
        return question instanceof StepsQuestion s ? s.evaluator().answer(loaded, InverseEvaluator.MAX_WORK)
                : ((ReachQuestion) question).evaluator().answer(loaded, InverseEvaluator.MAX_WORK);
    }

    private static String stats(List<Long> times) {
        List<Long> t = times.stream().sorted().toList();
        return t.get(t.size() / 2) + " (" + t.getFirst() + " to " + t.getLast() + ")";
    }

    private static long usedHeap() {
        for (int i = 0; i < 3; i++) {
            System.gc();
        }
        return Runtime.getRuntime().totalMemory() - Runtime.getRuntime().freeMemory();
    }
}
