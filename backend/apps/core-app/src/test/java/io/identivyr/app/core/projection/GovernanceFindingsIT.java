package io.identivyr.app.core.projection;

import static org.assertj.core.api.Assertions.assertThat;

import io.identivyr.app.core.governance.GovernanceHistory;
import io.identivyr.app.core.persistence.PlatformTestDatabase;
import io.identivyr.app.core.projection.GovernanceEvaluatorIT.Enterprise;
import io.identivyr.app.core.remediation.GovernanceFindings;
import io.identivyr.app.core.remediation.RemediableFindings.RemediableFinding;
import io.identivyr.observation.CoverageStatus;
import java.sql.SQLException;
import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.Set;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/** M4-C on M3-B: which stored findings a remediation may answer, as the real evaluation writes them. */
class GovernanceFindingsIT {

    private static final PlatformTestDatabase DB = PlatformTestDatabase.dedicated();

    private Enterprise x;

    @AfterAll
    static void stop() {
        DB.close();
    }

    @Test
    @DisplayName("Only a divergence of a binding that the last evaluation showed and nobody accepted")
    void onlyWhatTheLastEvaluationShows() throws SQLException {
        x = GovernanceEvaluatorIT.divergent(DB);
        x.binding("rb-lacks", List.of(Enterprise.subject("sa-ok"))).approve("rb-lacks", "sa-ok", "sa-none")
                .binding("rb-later", List.of(Enterprise.subject("sa-ok"))).discover();
        evaluate();
        String fresh = key("G03", "rb-new");
        GovernanceFindings findings = new GovernanceFindings(x.lab.dataSource);
        assertThat(findings.open(fresh)).contains(
                new RemediableFinding(fresh, "NOT_APPROVED", x.k8s, "rb-new", Set.of("ServiceAccount/a/sa-ok")));
        assertThat(findings.open(key("G03", "rb-more")).orElseThrow().subjects()).containsExactlyInAnyOrder("ServiceAccount/a/sa-ok", "ServiceAccount/a/sa-none");
        assertThat(findings.open(key("G03", "rb-lacks"))).as("everything it gives is approved").isEmpty();
        assertThat(findings.open(key("G01", "u-leaver"))).as("another rule").isEmpty();
        assertThat(findings.open("G03:" + "0".repeat(64))).as("no such finding").isEmpty();

        evaluate();
        assertThat(findings.open(fresh)).as("unchanged").isPresent();
        assertThat(findings.open(key("G03", "rb-later"))).as("not approved yet").isPresent();

        x.k8sRun().status(GovernanceEvaluatorIT.NS, "k8s.role-binding", CoverageStatus.PARTIAL).publish();
        x.lab.advance(Duration.ofMinutes(5));
        evaluate();
        assertThat(DB.superuser("SELECT change || ' ' || open FROM identivyr.governance_finding WHERE finding_key = '" + fresh + "'"))
                .isEqualTo("NOT_VERIFIABLE true");
        assertThat(findings.open(fresh)).as("open, but nobody can say what it is now").isEmpty();

        x.approve("rb-later", "sa-ok").discover();
        evaluate();
        assertThat(findings.open(fresh)).as("verified again").isPresent();
        assertThat(DB.superuser("SELECT change FROM identivyr.governance_finding WHERE finding_key = '" + key("G03", "rb-later") + "'"))
                .isEqualTo("CLOSED_COMPLIANT");
        assertThat(findings.open(key("G03", "rb-later"))).as("resolved: it is approved now").isEmpty();
        x.bindings.remove("rb-new");
        x.subjects.remove("rb-new");
        x.discover();
        evaluate();
        assertThat(findings.open(fresh)).as("closed").isEmpty();

        x.binding("rb-new", List.of(Enterprise.subject("sa-ok"))).discover();
        evaluate();
        assertThat(findings.open(fresh)).as("back").isPresent();
        DB.superuser("SET session_replication_role = replica; UPDATE identivyr.governance_finding_event SET document = "
                + "jsonb_set(document::jsonb, '{exception}', '{\"reason\": \"x\"}')::text WHERE evaluation_sequence = 6 AND finding_key = '" + fresh + "'");
        assertThat(findings.open(fresh)).as("accepted").isEmpty();

        DB.superuser("SET session_replication_role = replica; DELETE FROM identivyr.governance_finding_event WHERE evaluation_sequence = 6");
        DB.superuser("SET session_replication_role = replica; UPDATE identivyr.governance_finding_event SET change = 'UNCHANGED' "
                + "WHERE evaluation_sequence = 5 AND finding_key = '" + fresh + "'");
        assertThat(DB.superuser("SELECT open FROM identivyr.governance_finding WHERE finding_key = '" + fresh + "'")).isEqualTo("t");
        assertThat(findings.open(fresh)).as("the last evaluation says nothing about it").isEmpty();
    }

    @Test
    @DisplayName("An account without a person and a person in two incompatible groups are open, and no remediation answers them")
    void nothingForPeople() throws SQLException {
        DB.superuser("SET session_replication_role = replica; DELETE FROM identivyr.governance_finding_event; DELETE FROM identivyr.governance_evaluation");
        var company = new PersonRulesIT.Company(new Enterprise(DB));
        x = company.p.x;
        x.accountsWithoutPerson = List.of(Map.of("source", x.ad, "allowed", List.of()));
        company.numbers.put("nobody", "-");
        company.run().publish();
        x.lab.advance(Duration.ofMinutes(5));
        evaluate();
        GovernanceFindings findings = new GovernanceFindings(x.lab.dataSource);
        for (String key : List.of(key("G06", GovernanceEvaluatorIT.guid("nobody")), key("G07", "E3"))) {
            assertThat(DB.superuser("SELECT change || ' ' || open FROM identivyr.governance_finding WHERE finding_key = '" + key + "'")).isEqualTo("OPENED true");
            assertThat(findings.open(key)).as(key).isEmpty();
        }

        // The document stops looking, which is no answer; then it says that the two groups go together.
        List<Object> pairs = x.incompatibleGroups;
        x.incompatibleGroups = null;
        evaluate();
        String conflict = key("G07", "E3");
        assertThat(DB.superuser("SELECT change FROM identivyr.governance_finding WHERE finding_key = '" + conflict + "'")).isEqualTo("NOT_VERIFIABLE");
        x.incompatibleGroups = List.of();
        evaluate();
        assertThat(DB.superuser("SELECT change || ' ' || document FROM identivyr.governance_finding WHERE finding_key = '" + conflict + "'"))
                .isEqualTo("CLOSED_ABSENT {\"reasons\":[{\"code\":\"pair-withdrawn\",\"detail\":\"\"}],\"evidence\":[],\"coverage\":[]}");
        x.incompatibleGroups = pairs;
        evaluate();
        assertThat(DB.superuser("SELECT change FROM identivyr.governance_finding WHERE finding_key = '" + conflict + "'")).isEqualTo("OPENED");
    }

    private void evaluate() throws SQLException {
        new GovernanceHistory(x.lab.dataSource).record(() -> x.evaluated(x.declarations(), GovernanceEvaluatorIT.BOUNDS));
    }

    private static String key(String rule, String object) {
        return DB.superuser("SELECT finding_key FROM identivyr.governance_finding WHERE rule = '" + rule + "' AND object_id = '" + object + "'");
    }
}
