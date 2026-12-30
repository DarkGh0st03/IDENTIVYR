package io.identivyr.app.core.projection;

import static io.identivyr.app.core.projection.ProjectionLab.grant;
import static org.assertj.core.api.Assertions.assertThat;

import io.identivyr.app.core.access.AccessReport;
import io.identivyr.app.core.access.AccessReportProperties;
import io.identivyr.app.core.access.SourceLoader;
import io.identivyr.app.core.access.SourceLoadingProperties;
import io.identivyr.app.core.persistence.PlatformTestDatabase;
import io.identivyr.app.core.projection.ProjectionLab.Run;
import io.identivyr.observation.CoverageStatus;
import io.identivyr.testsupport.CommandOutput;
import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

/** The experimental {@code access-report} over the real store and projection (M2-4). Data are synthetic. */
class AccessReportIT {

    private static final PlatformTestDatabase DB = PlatformTestDatabase.shared();
    private static final String A = "namespace:a";
    private static final List<String> PARTS = List.of("k8s.policy-rule", "k8s.binding-subject");
    private static final List<String> LINKS = List.of("k8s.has-rule", "k8s.has-subject");

    private static ProjectionLab lab(String source) {
        List<String> cluster = new ArrayList<>(List.of("k8s.cluster-role", "k8s.cluster-role-binding"));
        cluster.addAll(PARTS);
        List<String> namespaced = new ArrayList<>(List.of("k8s.role", "k8s.role-binding", "k8s.service-account"));
        namespaced.addAll(PARTS);
        return new ProjectionLab(DB).configure(source, source, "kubernetes", "uid-a", grant("cluster", cluster, LINKS), grant(A, namespaced, LINKS));
    }

    /** Alice may read pods in a; the group ops may read secrets there. */
    private static Run cluster(ProjectionLab lab, String source) {
        return lab.run(source)
                .object(A, "k8s.role", "R1", "name", "pod-reader", "rule_count", "1")
                .object(A, "k8s.policy-rule", "R1:1", "verbs", "[\"get\",\"list\"]", "api_groups", "[\"\"]", "resources", "[\"pods\"]")
                .relationship(A, "k8s.has-rule", "k8s.role", "R1", "k8s.policy-rule", "R1:1")
                .object(A, "k8s.role-binding", "B1", "name", "b1", "role_ref_kind", "Role", "role_ref_name", "pod-reader", "subject_count", "1")
                .object(A, "k8s.binding-subject", "B1:1", "kind", "User", "name", "alice")
                .relationship(A, "k8s.has-subject", "k8s.role-binding", "B1", "k8s.binding-subject", "B1:1")
                .object("cluster", "k8s.cluster-role", "C1", "name", "secret-reader", "rule_count", "1")
                .object("cluster", "k8s.policy-rule", "C1:1", "verbs", "[\"get\"]", "api_groups", "[\"\"]", "resources", "[\"secrets\"]")
                .relationship("cluster", "k8s.has-rule", "k8s.cluster-role", "C1", "k8s.policy-rule", "C1:1")
                .object(A, "k8s.role-binding", "B2", "name", "b2", "role_ref_kind", "ClusterRole", "role_ref_name", "secret-reader",
                        "subject_count", "1")
                .object(A, "k8s.binding-subject", "B2:1", "kind", "Group", "name", "ops")
                .relationship(A, "k8s.has-subject", "k8s.role-binding", "B2", "k8s.binding-subject", "B2:1");
    }

    private static AccessReportProperties ask(String source, String user, String groups, String verb, String resource) {
        return new AccessReportProperties(source, user, groups, verb, resource == null ? null : "", resource, null, "a", null, null);
    }

    private static JsonNode report(ProjectionLab lab, AccessReportProperties query, Integer maxItems) {
        SourceLoader loader = new SourceLoader(lab.projection(new ProjectionProperties(null, null, null)),
                new SourceLoadingProperties(null, maxItems, null, null, null).bounds());
        return JsonMapper.shared().valueToTree(AccessReport.report(loader, query));
    }

    private static List<String> codes(JsonNode list) {
        List<String> out = new ArrayList<>();
        list.forEach(r -> out.add(r.get("code").asString()));
        return out;
    }

    @Test
    @DisplayName("A grant is reported with its derivation: every observed step names an observation that is stored")
    void confirmed() {
        String s = ProjectionLab.key("report");
        ProjectionLab lab = lab(s);
        Run run = cluster(lab, s);
        assertThat(run.publish()).isEqualTo("PUBLISHED");
        JsonNode r = report(lab, ask(s, "alice", null, "get", "pods"), null);
        assertThat(r.get("outcome").asString()).isEqualTo("CONFIRMED");
        assertThat(r.get("layer").asString()).isEqualTo("L1");
        assertThat(r.get("currency").asString()).isEqualTo("UNCERTAIN");
        assertThat(r.get("definitive").asBoolean()).isFalse();
        assertThat(r.get("conditional_on")).isEmpty();
        assertThat(codes(r.get("reasons"))).contains("cross-consistency-scope");
        assertThat(r.get("witness")).hasSize(6);
        r.get("witness").forEach(step -> assertThat(DB.superuser("SELECT count(*) FROM (SELECT observation_id, run_id FROM"
                + " identivyr.object_observation UNION ALL SELECT observation_id, run_id FROM identivyr.relationship_observation) o"
                + " WHERE observation_id = '" + step.get("observation").asString() + "' AND run_id = '" + run.id + "'")).isEqualTo("1"));
        assertThat(r.get("provenance").get("evaluator").asString()).isEqualTo("kubernetes-rbac");
        assertThat(r.get("provenance").get("domain").get("authorizers").asString()).isEqualTo("Node,RBAC");
        assertThat(r.get("provenance").get("domain").has("service-accounts")).isTrue();
        assertThat(r.get("digests").properties()).hasSize(3);
        assertThat(r.get("limits")).hasSizeGreaterThan(4);
        assertThat(report(lab, ask(s, "alice", null, "get", "pods"), null)).isEqualTo(r); // the same question, the same bytes
    }

    @Test
    @DisplayName("Declared groups are part of the query, of its context and of what the answer depends on")
    void declaredGroups() {
        String s = ProjectionLab.key("report");
        ProjectionLab lab = lab(s);
        cluster(lab, s).publish();
        JsonNode undeclared = report(lab, ask(s, "bob", null, "get", "secrets"), null);
        assertThat(undeclared.get("outcome").asString()).isEqualTo("UNKNOWN");
        assertThat(undeclared.get("currency").isNull()).isTrue();
        assertThat(codes(undeclared.get("reasons"))).containsExactly("user-groups-not-observed");
        assertThat(undeclared.get("would_decide").toString()).contains("\"ops\"", "system:masters");

        JsonNode ops = report(lab, ask(s, "bob", "[\"ops\"]", "get", "secrets"), null);
        assertThat(ops.get("outcome").asString()).isEqualTo("CONFIRMED");
        assertThat(ops.get("conditional_on").toString()).isEqualTo("[\"declared-groups\"]");
        assertThat(ops.get("provenance").get("assumptions").get("declared-groups").asString()).isEqualTo("[\"ops\"]");

        JsonNode none = report(lab, ask(s, "bob", "[]", "get", "secrets"), null);
        assertThat(none.get("outcome").asString()).isEqualTo("DENIED");
        assertThat(none.get("definitive").asBoolean()).isFalse();
        assertThat(none.get("conditional_on").toString()).isEqualTo("[\"declared-groups\"]");
        assertThat(none.get("coverage")).hasSize(12);

        assertThat(List.of(undeclared, ops, none).stream().map(r -> r.get("digests").get("context").asString()).distinct()).hasSize(3);
        assertThat(report(lab, ask(s, "bob", "[\"system:masters\"]", "get", "secrets"), null).get("reasons").toString())
                .contains("out-of-domain", "subject-in-system-masters");
        assertThat(report(lab, ask(s, "system:serviceaccount:a:x", null, "get", "secrets"), null).get("outcome").asString())
                .isEqualTo("DENIED"); // all its groups follow from its name
    }

    @Test
    @DisplayName("What was not read completely never supports DENIED, and a grant found elsewhere still stands")
    void incompleteCoverage() {
        String s = ProjectionLab.key("report");
        ProjectionLab lab = lab(s);
        cluster(lab, s).status("cluster", "k8s.cluster-role-binding", CoverageStatus.PARTIAL).publish();
        JsonNode none = report(lab, ask(s, "bob", "[]", "get", "secrets"), null);
        assertThat(none.get("outcome").asString()).isEqualTo("UNKNOWN");
        assertThat(none.has("coverage")).isFalse();
        assertThat(report(lab, ask(s, "alice", null, "get", "pods"), null).get("outcome").asString()).isEqualTo("CONFIRMED");
        // A namespace nobody configured is not one without grants.
        AccessReportProperties elsewhere = new AccessReportProperties(s, "bob", "[]", "get", "", "secrets", null, "b", null, null);
        assertThat(report(lab, elsewhere, null).get("outcome").asString()).isEqualTo("UNKNOWN");
    }

    @Test
    @DisplayName("A refusal says so and gives no outcome")
    void refusals() {
        String s = ProjectionLab.key("report");
        String other = ProjectionLab.key("report-pg");
        ProjectionLab lab = lab(s).configure(other, other, "postgresql", "pg-a", grant("cluster", List.of("pg.role"), List.of()));
        cluster(lab, s).publish();
        lab.run(other).object("cluster", "pg.role", "owner").publish();
        Map<String, JsonNode> refused = Map.of(
                "unknown-source", report(lab, ask("no-such-source", "bob", null, "get", "pods"), null),
                "too-many-items", report(lab, ask(s, "bob", null, "get", "pods"), 5),
                "not-a-kubernetes-source", report(lab, ask(other, "bob", null, "get", "pods"), null),
                "invalid-query", report(lab, ask(s, "bob", null, "*", "pods"), null));
        refused.forEach((code, r) -> {
            assertThat(r.get("refused").get("code").asString()).isEqualTo(code);
            assertThat(r.has("outcome")).isFalse();
        });
        for (String groups : List.of("ops", "[1", "{\"a\":1}", "[\"\"]", "[null]", "")) {
            assertThat(report(lab, ask(s, "bob", groups, "get", "pods"), null).get("refused").get("code").asString()).as(groups)
                    .isEqualTo("invalid-query");
        }
        for (AccessReportProperties q : List.of(ask(s, null, null, "get", "pods"), ask(null, "bob", null, "get", "pods"),
                ask(s, "bob", null, null, "pods"), ask(s, "bob", null, "get", null), ask(s, "system:serviceaccount:x", null, "get", "pods"),
                new AccessReportProperties(s, "bob", null, "get", null, "pods", null, null, null, null), // the API group was forgotten
                new AccessReportProperties(s, "bob", null, "get", "", "namespaces", null, "a", "b", null),
                new AccessReportProperties(s, "bob", null, "create", "rbac.authorization.k8s.io", "clusterrolebindings", null, "a", null, null),
                new AccessReportProperties(s, "bob", null, "GET", "", "secrets", null, "a", "x", null), ask(s, "bob", null, "post", "pods"),
                new AccessReportProperties(s, "bob", null, "get", null, null, null, null, null, "/api/v1/pods"),
                new AccessReportProperties(s, "bob", null, "get", "", "pods", null, null, null, "/healthz"))) {
            assertThat(report(lab, q, null).get("refused").get("code").asString()).as("%s", q).isEqualTo("invalid-query");
        }
    }

    @Test
    @DisplayName("The command: arguments in, one document out, and an exit code that tells an answer from a refusal")
    void theCommand() {
        String s = ProjectionLab.key("report");
        ProjectionLab lab = lab(s);
        cluster(lab, s).publish();
        List<String> args = new ArrayList<>(List.of("--spring.datasource.url=" + DB.jdbcUrl(), "--spring.datasource.username=identivyr_app",
                "--spring.datasource.password=" + DB.appPassword(), "--spring.datasource.hikari.data-source-properties.sslrootcert=" + PlatformTestDatabase.CERTIFICATE.file(),
                "--identivyr.access-report.source=" + s,
                "--identivyr.access-report.user=alice", "--identivyr.access-report.verb=get", "--identivyr.access-report.namespace=a", "--identivyr.access-report.api-group="));
        // Not configured in this process: what is stored of the source is no evidence for an answer.
        assertThat(command(args, "--identivyr.access-report.resource=pods")).startsWith("0 ").contains("\"UNKNOWN\"").contains("access-report/1");
        assertThat(command(args, "--identivyr.access-report.resource=*")).startsWith("3 ").contains("invalid-query").doesNotContain("outcome");
        assertThat(command(List.of("--spring.datasource.url=jdbc:postgresql://127.0.0.1:1/none", "--spring.datasource.username=x",
                "--identivyr.access-report.source=s", "--identivyr.access-report.user=u", "--identivyr.access-report.verb=get", "--identivyr.access-report.namespace=a", "--identivyr.access-report.api-group="),
                "--identivyr.access-report.resource=pods")).startsWith("1 ");
    }

    private static String command(List<String> args, String last) {
        List<String> all = new ArrayList<>(args);
        all.add(last);
        CommandOutput output = CommandOutput.capture(() -> AccessReport.run(all.toArray(String[]::new)));
        assertThat(output.event()).containsEntry("event.action", "access-report");
        assertThat(output.get("event.reason")).isEqualTo(switch (output.status()) {
            case 0 -> null;
            case 3 -> "refused";
            default -> "command-failed";
        });
        return output.status() + " " + output.text();
    }
}
