package io.identivyr.app.core.projection;

import static io.identivyr.app.core.projection.GovernanceEvaluatorIT.NS;
import static io.identivyr.app.core.projection.GovernanceEvaluatorIT.Enterprise.clusterApproval;
import static io.identivyr.app.core.projection.GovernanceEvaluatorIT.Enterprise.subject;
import static io.identivyr.app.core.projection.ProjectionLab.grant;
import static org.assertj.core.api.Assertions.assertThat;

import io.identivyr.app.core.governance.GovernanceHistory;
import io.identivyr.app.core.governance.GovernanceReader;
import io.identivyr.app.core.governance.GovernanceReader.Filter;
import io.identivyr.app.core.governance.GovernanceReader.State;
import io.identivyr.app.core.persistence.PlatformTestDatabase;
import io.identivyr.app.core.projection.GovernanceEvaluatorIT.Enterprise;
import io.identivyr.app.core.remediation.ObservedChanges;
import io.identivyr.governance.Assessment;
import io.identivyr.governance.Evaluation;
import io.identivyr.governance.Finding;
import io.identivyr.governance.Rule;
import io.identivyr.observation.CoverageStatus;
import java.sql.SQLException;
import java.time.Clock;
import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

/** Clusters whose bindings are all listed (ADR-051 §16), through the real store, projection and history. */
class DesiredClustersIT {

    private static final PlatformTestDatabase DB = PlatformTestDatabase.dedicated();
    private static final JsonMapper JSON = JsonMapper.builder().build();
    private static final String RB = "a/rb";
    private static final String CRB = "ops";

    private Enterprise x;

    @AfterAll
    static void stop() {
        DB.close();
    }

    /** One approved binding of each kind, both there. */
    @BeforeEach
    void aWholeCluster() {
        DB.superuser("SET session_replication_role = replica; DELETE FROM identivyr.governance_finding_event; DELETE FROM identivyr.governance_evaluation");
        x = new Enterprise(DB).wholeCluster(clusterApproval(CRB, "cluster-admin", "sa"));
        x.serviceAccount("sa").owner(x.k8s, "k8s.service-account", "a", "sa", "E1").binding("rb", List.of(subject("sa"))).approve("rb", "sa")
                .clusterBinding("crb", CRB, "cluster-admin", List.of(subject("sa"))).discover();
    }

    private void evaluate() throws SQLException {
        new GovernanceHistory(x.lab.dataSource).record(() -> x.evaluated(x.declarations(), GovernanceEvaluatorIT.BOUNDS));
        x.lab.advance(Duration.ofMinutes(1));
    }

    private void discoverAndEvaluate() throws SQLException {
        x.discover();
        evaluate();
    }

    /** The last event of every finding, as {@code object change severity}. */
    private static List<String> findings() {
        String all = DB.superuser("SELECT coalesce(string_agg(object_id || ' ' || change || ' ' || severity, ',' ORDER BY object_id), '') "
                + "FROM identivyr.governance_finding");
        return all.isEmpty() ? List.of() : List.of(all.split(","));
    }

    private static JsonNode document(String object) {
        return JSON.readTree(DB.superuser("SELECT document FROM identivyr.governance_finding WHERE object_id = '" + object + "'"));
    }

    private static int count(String outcome) {
        return JSON.readTree(DB.superuser("SELECT document FROM identivyr.governance_evaluation ORDER BY evaluation_sequence DESC LIMIT 1"))
                .get("assessments").valueStream().filter(a -> a.get("rule").asString().equals("G03") && a.get("outcome").asString().equals(outcome))
                .mapToInt(a -> a.get("count").asInt()).sum();
    }

    private void removeBoth() {
        x.bindings.clear();
        x.clusterBindings.clear();
        x.subjects.clear();
    }

    @Test
    @DisplayName("cluster-admin given to a service account is a finding until it is approved or gone")
    void aClusterRoleBinding() throws SQLException {
        evaluate();
        assertThat(findings()).isEmpty();
        assertThat(count("COMPLIANT")).as("two bindings, and two approvals that are kept").isEqualTo(4);
        x.clusterBinding("crb-x", "system:extra", "cluster-admin", List.of(subject("sa")));
        discoverAndEvaluate();
        assertThat(findings()).containsExactly("crb-x OPENED HIGH");
        JsonNode d = document("crb-x").get("detail");
        assertThat(d.get("kind").asString() + " " + d.get("problem").asString()).isEqualTo("cluster-binding-divergence NOT_APPROVED");
        assertThat(d.at("/observed/uid").asString() + "|" + d.at("/observed/namespace").asString() + "|" + d.at("/observed/name").asString())
                .isEqualTo("crb-x||system:extra");
        assertThat(d.at("/observed/roleRef").toString()).isEqualTo("{\"kind\":\"ClusterRole\",\"name\":\"cluster-admin\"}");
        assertThat(d.at("/observed/subjects/0/name").asString()).isEqualTo("sa");
        x.desired(clusterApproval(CRB, "cluster-admin", "sa"), clusterApproval("system:extra", "cluster-admin", "sa"));
        evaluate();
        assertThat(findings()).containsExactly("crb-x CLOSED_COMPLIANT HIGH");
        x.desired(clusterApproval(CRB, "cluster-admin", "sa"));
        evaluate();
        assertThat(findings()).containsExactly("crb-x OPENED HIGH");
        x.clusterBindings.remove("crb-x");
        x.subjects.remove("crb-x");
        discoverAndEvaluate();
        assertThat(findings()).containsExactly("crb-x CLOSED_ABSENT HIGH");
    }

    @Test
    @DisplayName("An approved binding that was deleted is one finding, over every discovery, until it is there again")
    void aMissingBinding() throws SQLException {
        evaluate();
        removeBoth();
        discoverAndEvaluate();
        assertThat(findings()).containsExactly("a/rb OPENED LOW", "ops OPENED LOW");
        for (String object : List.of(RB, CRB)) {
            JsonNode d = document(object);
            boolean wide = object.equals(CRB);
            assertThat(d.at("/detail/kind").asString() + " " + d.at("/detail/problem").asString()).isEqualTo("approved-binding-missing MISSING");
            assertThat(d.at("/detail/expected").toString()).isEqualTo(wide ? "{\"type\":\"k8s.cluster-role-binding\",\"namespace\":\"\",\"name\":\"ops\"}"
                    : "{\"type\":\"k8s.role-binding\",\"namespace\":\"a\",\"name\":\"rb\"}");
            assertThat(d.at("/detail/approved/subjects/0/name").asString()).isEqualTo("sa");
            assertThat(d.at("/evidence/0/role").asString() + " " + d.at("/evidence/0/object/nativeId").asString()).isEqualTo("last-seen " + (wide ? "crb" : "rb"));
            assertThat(d.get("coverage")).hasSize(1);
            assertThat(d.at("/coverage/0/partition").asString()).isEqualTo(wide ? "cluster" : NS);
            assertThat(d.at("/coverage/0/runId").asString()).isNotEmpty();
        }
        GovernanceReader reader = new GovernanceReader(x.lab.dataSource, Clock.systemUTC());
        assertThat(reader.findings(new Filter(Optional.of("G03"), Optional.empty(), State.OPEN, Optional.empty()), Optional.empty(), 200).findings())
                .extracting(f -> f.get("namespace") + "/" + f.get("name")).containsExactlyInAnyOrder("\"a\"/\"rb\"", "\"\"/\"ops\"");
        discoverAndEvaluate();
        assertThat(findings()).containsExactly("a/rb UNCHANGED LOW", "ops UNCHANGED LOW");

        // It comes back under another uid, and different: the binding is judged, and the approved one is still not there.
        x.clusterBinding("crb-2", CRB, "view", List.of(subject("sa"))).binding("rb-2", List.of(subject("sa")), "name", "rb");
        discoverAndEvaluate();
        assertThat(findings()).containsExactly("a/rb CLOSED_COMPLIANT LOW", "crb-2 OPENED HIGH", "ops NOT_VERIFIABLE LOW");
        assertThat(document(CRB).at("/reasons/0/code").asString()).isEqualTo("judged-as-observed");
        assertThat(document(RB).at("/evidence/0/object/nativeId").asString()).isEqualTo("rb-2");
        assertThat(count("COMPLIANT")).as("the RoleBinding and its approval, not the other").isEqualTo(2);
        x.clusterBindings.clear();
        x.clusterBinding("crb-3", CRB, "cluster-admin", List.of(subject("sa")));
        discoverAndEvaluate();
        assertThat(findings()).containsExactly("a/rb CLOSED_COMPLIANT LOW", "crb-2 CLOSED_ABSENT HIGH", "ops CLOSED_COMPLIANT LOW");
        assertThat(DB.superuser("SELECT count(DISTINCT finding_key) FROM identivyr.governance_finding_event WHERE object_type LIKE 'governance.approved-%'"))
                .isEqualTo("2");
    }

    @Test
    @DisplayName("Withdrawing the approval closes the finding, and the stored evaluation counts why")
    void aWithdrawnApproval() throws SQLException {
        removeBoth();
        discoverAndEvaluate();
        x.approved.clear();
        x.desiredClusters = null;
        evaluate();
        assertThat(findings()).as("a cluster that is no longer listed says nothing").containsExactly("a/rb NOT_VERIFIABLE LOW", "ops NOT_VERIFIABLE LOW");
        x.desired();
        evaluate();
        assertThat(findings()).containsExactly("a/rb CLOSED_ABSENT LOW", "ops CLOSED_ABSENT LOW");
        assertThat(document(CRB).toString()).isEqualTo("{\"reasons\":[{\"code\":\"approval-withdrawn\",\"detail\":\"\"}],\"evidence\":[],\"coverage\":[]}");
        assertThat(count("ABSENT")).isGreaterThanOrEqualTo(2);
        int absent = count("ABSENT");
        evaluate();
        assertThat(count("ABSENT")).as("only while a finding asks for it").isEqualTo(absent - 2);
    }

    @Test
    @DisplayName("A partial, failed, old or narrowed reading shows no absence and closes none")
    void weakReadings() throws SQLException {
        removeBoth();
        x.k8sRun().status("cluster", "k8s.cluster-role-binding", CoverageStatus.PARTIAL).status(NS, "k8s.role-binding", CoverageStatus.PARTIAL).publish();
        x.lab.advance(Duration.ofMinutes(5));
        evaluate();
        assertThat(findings()).as("only the blind controls").containsExactly("G02 OPENED MEDIUM", "G03 OPENED MEDIUM");
        discoverAndEvaluate();
        assertThat(findings()).containsExactly("G02 CLOSED_COMPLIANT MEDIUM", "G03 CLOSED_COMPLIANT MEDIUM", "a/rb OPENED LOW", "ops OPENED LOW");
        x.k8sRun().status("cluster", "k8s.cluster-role-binding", CoverageStatus.PARTIAL).publish();
        x.lab.advance(Duration.ofMinutes(5));
        evaluate();
        assertThat(findings()).as("a run that is not whole shows no absence in any of its partitions")
                .containsExactly("G02 OPENED MEDIUM", "G03 OPENED MEDIUM", "a/rb NOT_VERIFIABLE LOW", "ops NOT_VERIFIABLE LOW");
        x.discover();
        x.lab.configure(x.k8s, "k8s-1", "kubernetes", "uid-a", grant(NS, List.of("k8s.service-account", "k8s.role-binding", "k8s.binding-subject"),
                List.of("k8s.has-subject")));
        evaluate();
        assertThat(findings()).as("nobody may read the cluster partition any more").contains("ops NOT_VERIFIABLE LOW");
        x.wholeCluster(clusterApproval(CRB, "cluster-admin", "sa")).discover();
        evaluate();
        assertThat(findings()).contains("a/rb UNCHANGED LOW", "ops UNCHANGED LOW");
        x.lab.advance(Duration.ofDays(30));
        evaluate();
        assertThat(findings()).contains("a/rb NOT_VERIFIABLE LOW", "ops NOT_VERIFIABLE LOW");
    }

    @Test
    @DisplayName("What is read of a cluster that is not listed changes nothing")
    void withoutTheList() {
        x.desiredClusters = null;
        x.clusterBinding("crb-x", "extra", "cluster-admin", List.of(subject("sa"))).discover();
        Evaluation e = x.evaluate();
        assertThat(e.findings()).isEmpty();
        assertThat(e.assessments().stream().filter(a -> a.rule() == Rule.G03).map(Assessment::object)).extracting(o -> o.nativeId()).containsExactly("rb");
        x.k8sRun().status("cluster", "k8s.cluster-role-binding", CoverageStatus.PARTIAL).publish();
        x.lab.advance(Duration.ofMinutes(5));
        assertThat(x.evaluate().findings()).filteredOn(f -> f.object().nativeId().equals("G03")).singleElement().satisfies(f ->
                assertThat(((Finding.ControlNotEvaluable) f.detail()).coverageProblems()).as("the control says nothing of what it does not use")
                        .noneMatch(r -> r.detail().contains("/cluster/")));
    }

    @Test
    @DisplayName("FR-097 says of RoleBindings what it always said, and nothing of the rest")
    void observedChanges() throws SQLException {
        x.binding("rb-x", List.of(subject("sa")));
        discoverAndEvaluate();
        removeBoth();
        x.clusterBinding("crb-x", "extra", "cluster-admin", List.of(subject("sa")));
        discoverAndEvaluate();
        assertThat(findings()).containsExactly("a/rb OPENED LOW", "crb-x OPENED HIGH", "ops OPENED LOW", "rb-x CLOSED_ABSENT HIGH");
        ObservedChanges changes = new ObservedChanges(x.lab.dataSource);
        assertThat(changes.read(Optional.empty(), Optional.empty(), 200).changes()).extracting(c -> c.uid() + " " + c.change() + " " + c.path().reason())
                .containsExactly("rb-x CLOSED_ABSENT " + changes.read(Optional.empty(), Optional.empty(), 1).changes().getFirst().path().reason(),
                        "rb-x OPENED first-evaluation");
        assertThat(changes.read(Optional.empty(), Optional.empty(), 1).changes()).as("a page is full before it ends").hasSize(1);
        String key = DB.superuser("SELECT finding_key FROM identivyr.governance_finding WHERE object_id = 'ops'");
        assertThat(changes.read(Optional.of(key), Optional.empty(), 200).changes()).isEmpty();
    }
}
