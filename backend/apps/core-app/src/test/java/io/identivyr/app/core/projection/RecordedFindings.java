package io.identivyr.app.core.projection;

import static org.assertj.core.api.Assertions.assertThat;

import io.identivyr.app.core.governance.GovernanceHistory;
import io.identivyr.app.core.persistence.PlatformTestDatabase;
import io.identivyr.app.core.projection.GovernanceEvaluatorIT.Enterprise;
import java.sql.SQLException;
import java.util.List;
import java.util.Map;

/** Findings of G03 that were really evaluated and recorded, for the tests of who may act on them. */
public final class RecordedFindings {

    private RecordedFindings() {
    }

    /** The key of an open finding of each kind that a cluster whose bindings are all listed can have. */
    public static Map<String, String> ofAWholeCluster(PlatformTestDatabase db) throws SQLException {
        Enterprise x = new Enterprise(db).wholeCluster(Enterprise.clusterApproval("gone-everywhere", "view", "sa"));
        x.serviceAccount("sa").binding("rb-new", List.of(Enterprise.subject("sa"))).approve("rb-gone", "sa")
                .clusterBinding("crb-new", "ops", "cluster-admin", List.of(Enterprise.subject("sa"))).discover();
        new GovernanceHistory(x.lab.dataSource).record(() -> x.evaluated(x.declarations(), GovernanceEvaluatorIT.BOUNDS));
        return Map.of("RoleBinding", key(db, x, "rb-new"), "ClusterRoleBinding", key(db, x, "crb-new"),
                "missing RoleBinding", key(db, x, "a/rb-gone"), "missing ClusterRoleBinding", key(db, x, "gone-everywhere"));
    }

    private static String key(PlatformTestDatabase db, Enterprise x, String object) {
        String ofTheCluster = " FROM identivyr.governance_finding WHERE rule = 'G03' AND object_source = '" + x.k8s + "'";
        String key = db.superuser("SELECT finding_key" + ofTheCluster + " AND open AND object_id = '" + object + "'");
        assertThat(key).as(() -> object + " has one open finding among: " + db.superuser("SELECT *" + ofTheCluster)).matches("G03:[0-9a-f]{64}");
        return key;
    }
}
