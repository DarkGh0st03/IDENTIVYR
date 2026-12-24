package io.identivyr.app.core.projection;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.identivyr.app.core.governance.GovernanceHistory;
import io.identivyr.app.core.persistence.PlatformTestDatabase;
import io.identivyr.app.core.projection.GovernanceEvaluatorIT.Enterprise;
import io.identivyr.app.core.remediation.ObservedChanges;
import io.identivyr.app.core.remediation.ObservedChanges.After;
import io.identivyr.app.core.remediation.ObservedChanges.Change;
import io.identivyr.app.core.remediation.ObservedChanges.Page;
import io.identivyr.app.core.remediation.RecordedRemediations;
import io.identivyr.app.core.remediation.RemediationStoreUnavailableException;
import io.identivyr.observation.CoverageStatus;
import io.identivyr.observation.projection.CurrentStateProjection;
import java.sql.SQLException;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;
import tools.jackson.databind.node.ObjectNode;

/** FR-097 on what the real evaluation and the real remediation record: which changes came from the correction path. */
class ObservedChangesIT {

    private static final PlatformTestDatabase DB = PlatformTestDatabase.dedicated();

    private static final JsonMapper JSON = JsonMapper.builder().build();

    private Enterprise x;
    private ObservedChanges changes;
    private RecordedRemediations remediations;

    @AfterAll
    static void stop() {
        DB.close();
    }

    @BeforeEach
    void anEnterprise() throws SQLException {
        DB.superuser("SET session_replication_role = replica; DELETE FROM identivyr.governance_finding_event; DELETE FROM identivyr.governance_evaluation; "
                + "DELETE FROM identivyr.remediation_event; DELETE FROM identivyr.remediation");
        x = GovernanceEvaluatorIT.divergent(DB).discover();
        changes = new ObservedChanges(x.lab.dataSource);
        remediations = new RecordedRemediations(x.lab.dataSource, new CurrentStateProjection() {
            @Override
            public <T> T read(Reader<T> reader) {
                return x.lab.projection().read(reader);
            }
        }, x.k8s, new Clock() {
            @Override
            public ZoneId getZone() {
                return ZoneOffset.UTC;
            }

            @Override
            public Clock withZone(ZoneId zone) {
                return this;
            }

            @Override
            public Instant instant() {
                return x.lab.now;
            }
        });
        evaluate();
    }

    private void evaluate() throws SQLException {
        new GovernanceHistory(x.lab.dataSource).record(() -> x.evaluated(x.declarations(), GovernanceEvaluatorIT.BOUNDS));
        x.lab.advance(Duration.ofMinutes(1));
    }

    private void remove(String binding) {
        x.bindings.remove(binding);
        x.subjects.remove(binding);
    }

    private static String key(String binding) {
        return DB.superuser("SELECT finding_key FROM identivyr.governance_finding WHERE rule = 'G03' AND object_id = '" + binding + "'");
    }

    private List<Change> of(String binding) {
        return changes.read(Optional.of(key(binding)), Optional.empty(), 200).changes();
    }

    /** The last change of a binding, as {@code change verdict reason}. */
    private String last(String binding) {
        Change c = of(binding).getFirst();
        assertThat(c.path().madeBy()).isEqualTo(c.path().verdict().equals("OUTSIDE_REMEDIATION") ? "NOT_OBSERVED" : null);
        return c.change() + " " + c.path().verdict() + " " + c.path().reason();
    }

    @Test
    @DisplayName("The first evaluation finds what is there: nobody knows whether it changed")
    void theFirstEvaluation() {
        Page page = changes.read(Optional.empty(), Optional.empty(), 200);
        assertThat(page.latest().orElseThrow().sequence()).isEqualTo(1);
        assertThat(page.latest().orElseThrow().clustersNotEvaluable()).isEmpty();
        assertThat(page.changes()).isNotEmpty().allSatisfy(c -> {
            assertThat(c.finding()).startsWith("G03:");
            assertThat(c.path().verdict() + " " + c.path().reason()).isEqualTo("NOT_DETERMINABLE first-evaluation");
            assertThat(c.after()).isNull();
        });
    }

    @Test
    @DisplayName("A binding that somebody created, changed or deleted by hand: outside, by nobody that was observed")
    void byHand() throws SQLException {
        x.binding("rb-hand", List.of(Enterprise.subject("sa-ok"))).discover();
        evaluate();
        assertThat(last("rb-hand")).isEqualTo("OPENED OUTSIDE_REMEDIATION created-or-changed");
        Change created = of("rb-hand").getFirst();
        assertThat(List.of(created.source(), created.uid(), created.namespace(), created.name(), created.evaluation()))
                .isEqualTo(List.of(x.k8s, "rb-hand", "a", "rb-hand", 2L));
        assertThat(created.comparedWith()).isEqualTo(1);
        assertThat(created.after()).as("the evaluation before may have used an older discovery").isNull();
        assertThat(created.evaluatedAt()).isEqualTo(evaluatedAt(2));

        x.binding("rb-hand", List.of(Enterprise.subject("sa-ok"), Enterprise.subject("sa-none"))).discover();
        evaluate();
        assertThat(last("rb-hand")).isEqualTo("CHANGED OUTSIDE_REMEDIATION role-or-subjects-changed");

        remove("rb-hand");
        x.discover();
        evaluate();
        assertThat(last("rb-hand")).isEqualTo("CLOSED_ABSENT OUTSIDE_REMEDIATION deleted-without-an-operation");
        assertThat(of("rb-hand").getFirst().name()).as("known from what was shown").isEqualTo("rb-hand");
        assertThat(of("rb-hand").getFirst().comparedWith()).isEqualTo(3);
        assertThat(of("rb-hand").getFirst().after()).as("the discovery that last saw it").isEqualTo(seen(3)).isLessThan(evaluatedAt(3));
        evaluate();
        assertThat(of("rb-hand")).extracting(Change::change).as("no change, no entry").containsExactly("CLOSED_ABSENT", "CHANGED", "OPENED");

        x.binding("rb-hand", List.of(Enterprise.subject("sa-ok"))).discover(); // a cluster restored from a backup
        evaluate();
        assertThat(last("rb-hand")).isEqualTo("OPENED OUTSIDE_REMEDIATION created");
    }

    /** The start of the discovery that the evaluation used, from its first G03 finding. */
    private static String seen(int sequence) {
        return DB.superuser("SELECT jsonb_path_query_first(document::jsonb, '$.evidence[*] ? (@.role == \"binding\").observed.since') #>> '{}' "
                + "FROM identivyr.governance_finding_event WHERE rule = 'G03' AND change <> 'NOT_VERIFIABLE' AND evaluation_sequence = " + sequence + " LIMIT 1");
    }

    private static String evaluatedAt(int sequence) {
        return Instant.parse(DB.superuser("SELECT to_char(evaluated_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"') "
                + "FROM identivyr.governance_evaluation WHERE evaluation_sequence = " + sequence)).toString();
    }

    @Test
    @DisplayName("Another declaration is not a change of the binding, in either direction")
    void onlyTheDeclarationsChanged() throws SQLException {
        x.approve("rb-new", "sa-ok");
        evaluate();
        assertThat(last("rb-new")).isEqualTo("CLOSED_COMPLIANT NO_CHANGE_OBSERVED same-role-and-subjects");
        x.approved.removeLast();
        evaluate();
        assertThat(last("rb-new")).isEqualTo("OPENED NO_CHANGE_OBSERVED same-role-and-subjects");

        x.binding("rb-hand", List.of(Enterprise.subject("sa-ok"))).approve("rb-else", "sa-ok").discover();
        evaluate();
        assertThat(last("rb-hand")).as("never seen, and other declarations").isEqualTo("OPENED NOT_DETERMINABLE declarations-or-configuration-changed");
    }

    @Test
    @DisplayName("Corrected by hand to what is approved, and spoilt again")
    void correctedByHand() throws SQLException {
        x.binding("rb-more", List.of(Enterprise.subject("sa-ok"))).discover();
        evaluate();
        assertThat(last("rb-more")).isEqualTo("CLOSED_COMPLIANT OUTSIDE_REMEDIATION role-or-subjects-changed");
        x.binding("rb-more", List.of(Enterprise.subject("sa-ok"), Enterprise.subject("sa-none"))).discover();
        evaluate();
        assertThat(last("rb-more")).isEqualTo("OPENED OUTSIDE_REMEDIATION role-or-subjects-changed");
    }

    @Test
    @DisplayName("After an evaluation that could not judge every binding, one never seen may have been there before")
    void afterAnIncompleteEvaluation() throws SQLException {
        x.k8sRun().status(GovernanceEvaluatorIT.NS, "k8s.role-binding", CoverageStatus.PARTIAL).publish();
        x.lab.advance(Duration.ofMinutes(5));
        evaluate();
        assertThat(changes.read(Optional.empty(), Optional.empty(), 1).latest().orElseThrow().clustersNotEvaluable()).containsExactly(x.k8s);
        x.binding("rb-hand", List.of(Enterprise.subject("sa-ok"))).binding("rb-new", List.of(Enterprise.subject("sa-none"))).discover();
        evaluate();
        assertThat(last("rb-hand")).isEqualTo("OPENED NOT_DETERMINABLE previous-evaluation-incomplete");
        assertThat(of("rb-hand").getFirst().after()).isNull();
        assertThat(of("rb-hand").getFirst().comparedWith()).isNull();
        assertThat(last("rb-new")).as("compared with when it was last seen").isEqualTo("CHANGED OUTSIDE_REMEDIATION role-or-subjects-changed");
        assertThat(of("rb-new").getFirst().comparedWith()).isEqualTo(1);
        assertThat(of("rb-new").getFirst().after()).isEqualTo(seen(1));

        x.k8sRun().status(GovernanceEvaluatorIT.NS, "k8s.role-binding", CoverageStatus.PARTIAL).publish();
        x.lab.advance(Duration.ofMinutes(5));
        evaluate();
        x.approve("rb-new", "sa-none").discover();
        evaluate();
        assertThat(last("rb-new")).as("the same as when it was last judged").isEqualTo("CLOSED_COMPLIANT NO_CHANGE_OBSERVED same-role-and-subjects");
        assertThat(of("rb-new").getFirst().comparedWith()).isEqualTo(3);
    }

    @ParameterizedTest
    @CsvSource(delimiter = '|', value = {
        "rules_version = 'another'                            | declarations-or-configuration-changed",
        "projection_configuration_digest = repeat('0', 64)     | declarations-or-configuration-changed",
        "document = (document::jsonb - 'controls')::text      | previous-evaluation-incomplete",
        "document = replace(document, '\"rule\":\"G03\"', '\"rule\":\"G01\"') | previous-evaluation-incomplete",
        "document = replace(document, '\"source\":\"k8s', '\"source\":\"other') | previous-evaluation-incomplete"})
    @DisplayName("A binding never seen before is a change only if the evaluation before asked the same and could answer for its cluster")
    void whatTheEvaluationBeforeMustSay(String difference, String reason) throws SQLException {
        x.binding("rb-hand", List.of(Enterprise.subject("sa-ok"))).discover();
        evaluate();
        assertThat(last("rb-hand")).isEqualTo("OPENED OUTSIDE_REMEDIATION created-or-changed");
        String before = "SELECT rules_version || projection_configuration_digest || document FROM identivyr.governance_evaluation WHERE evaluation_sequence = 1";
        String was = DB.superuser(before);
        DB.superuser("SET session_replication_role = replica; UPDATE identivyr.governance_evaluation SET " + difference + " WHERE evaluation_sequence = 1");
        assertThat(DB.superuser(before)).isNotEqualTo(was);
        assertThat(last("rb-hand")).isEqualTo("OPENED NOT_DETERMINABLE " + reason);
    }

    @ParameterizedTest
    @CsvSource({"role-name", "role-kind", "namespace", "name", "kind"})
    @DisplayName("Another role, or one like it of another kind, or a subject of the same name elsewhere is another binding")
    void whatMakesABindingAnother(String value) throws SQLException {
        x.approve("rb-new", "sa-ok");
        evaluate();
        assertThat(last("rb-new")).isEqualTo("CLOSED_COMPLIANT NO_CHANGE_OBSERVED same-role-and-subjects");
        String before = "SELECT document FROM identivyr.governance_finding_event WHERE evaluation_sequence = 1 AND finding_key = '" + key("rb-new") + "'";
        JsonNode document = JSON.readTree(DB.superuser(before));
        for (JsonNode e : document.get("evidence")) {
            if (e.get("role").asString().equals(value.startsWith("role") ? "binding" : "subject")) {
                ((ObjectNode) e.get("values")).put(value, "other");
            }
        }
        DB.superuser("SET session_replication_role = replica; UPDATE identivyr.governance_finding_event SET document = '"
                + JSON.writeValueAsString(document).replace("'", "''") + "' WHERE evaluation_sequence = 1 AND finding_key = '" + key("rb-new") + "'");
        assertThat(last("rb-new")).isEqualTo("CLOSED_COMPLIANT OUTSIDE_REMEDIATION role-or-subjects-changed");
    }

    @Test
    @DisplayName("An evaluation that did not record which clusters it could judge does not say that it could judge them all")
    void controlsNotRecorded() {
        DB.superuser("SET session_replication_role = replica; UPDATE identivyr.governance_evaluation SET document = (document::jsonb - 'controls')::text");
        assertThat(changes.read(Optional.empty(), Optional.empty(), 1).latest().orElseThrow().clustersNotEvaluable()).isNull();
    }

    @Test
    @DisplayName("Deleted by the executor: the operation is named; another binding deleted by hand meanwhile stays outside")
    void throughThePath() throws SQLException {
        UUID operation = remediations.propose(key("rb-new"));
        remediations.concluded(operation, "APPLIED", x.lab.now);
        remove("rb-new");
        remove("rb-more");
        x.discover();
        evaluate();
        assertThat(last("rb-new")).isEqualTo("CLOSED_ABSENT THROUGH_REMEDIATION deleted-by-the-executor");
        assertThat(of("rb-new").getFirst().path().operation()).isEqualTo(operation.toString());
        assertThat(last("rb-more")).isEqualTo("CLOSED_ABSENT OUTSIDE_REMEDIATION deleted-without-an-operation");

        x.lab.advance(Duration.ofMinutes(5));
        x.discover();
        x.lab.advance(Duration.ofHours(25)); // the lab does not read the roles: it concludes at the end of the time
        remediations.advance();
        assertThat(DB.superuser("SELECT closed_at IS NOT NULL FROM identivyr.remediation")).isEqualTo("t");
        assertThat(last("rb-new")).as("also after its verification").isEqualTo("CLOSED_ABSENT THROUGH_REMEDIATION deleted-by-the-executor");
    }

    @Test
    @DisplayName("The deletion was accepted and the binding was still seen afterwards: the later absence is not explained by it")
    void stillThereAfterwards() throws SQLException {
        UUID operation = remediations.propose(key("rb-new"));
        remediations.concluded(operation, "APPLIED", x.lab.now);
        x.lab.advance(Duration.ofMinutes(5));
        x.discover();
        x.lab.advance(Duration.ofHours(25));
        remediations.advance();
        assertThat(DB.superuser("SELECT conclusion FROM identivyr.remediation_event ORDER BY number DESC LIMIT 1")).isEqualTo("NOT_SATISFIED");
        remove("rb-new");
        x.discover();
        evaluate();
        assertThat(last("rb-new")).isEqualTo("CLOSED_ABSENT NOT_DETERMINABLE seen-again-after-the-deletion");
    }

    @Test
    @DisplayName("A restored cluster brings the same UID back: each absence is explained only by a deletion of its own time")
    void theSameBindingAgain() throws SQLException {
        remove("rb-new");
        x.discover();
        evaluate(); // 2: by hand
        x.binding("rb-new", List.of(Enterprise.subject("sa-ok"))).discover();
        evaluate(); // 3: restored
        UUID operation = remediations.propose(key("rb-new"));
        x.lab.advance(Duration.ofMinutes(1));
        remediations.concluded(operation, "APPLIED", x.lab.now);
        remove("rb-new");
        x.lab.advance(Duration.ofMinutes(1));
        x.discover();
        evaluate(); // 4: by the path
        x.lab.advance(Duration.ofHours(25));
        remediations.advance();
        x.binding("rb-new", List.of(Enterprise.subject("sa-ok"))).discover();
        evaluate(); // 5: restored
        remove("rb-new");
        x.discover();
        evaluate(); // 6: by hand
        assertThat(of("rb-new")).extracting(c -> c.evaluation() + " " + c.path().verdict() + " " + c.path().reason()).containsExactly(
                "6 NOT_DETERMINABLE seen-again-after-the-deletion", "5 OUTSIDE_REMEDIATION created", "4 THROUGH_REMEDIATION deleted-by-the-executor",
                "3 OUTSIDE_REMEDIATION created", "2 OUTSIDE_REMEDIATION deleted-without-an-operation", "1 NOT_DETERMINABLE first-evaluation");
    }

    @Test
    @DisplayName("Deleted by the path and restored before any evaluation: the evaluation that still saw it counts")
    void restoredBeforeTheEvaluation() throws SQLException {
        UUID operation = remediations.propose(key("rb-new"));
        remediations.concluded(operation, "APPLIED", x.lab.now);
        x.lab.advance(Duration.ofMinutes(5));
        x.discover(); // it is there again
        evaluate();
        assertThat(DB.superuser("SELECT change FROM identivyr.governance_finding_event WHERE evaluation_sequence = 2 AND finding_key = '" + key("rb-new") + "'"))
                .isEqualTo("UNCHANGED");
        remove("rb-new");
        x.lab.advance(Duration.ofMinutes(5));
        x.discover();
        evaluate();
        assertThat(last("rb-new")).isEqualTo("CLOSED_ABSENT NOT_DETERMINABLE seen-again-after-the-deletion");
        assertThat(of("rb-new").getFirst().comparedWith()).isEqualTo(2);
        assertThat(of("rb-new").getFirst().after()).as("the absence itself is certain").isEqualTo(seen(2));
    }

    @Test
    @DisplayName("An approved binding leaves no trace: that it is again as it was approved once does not mean that it never changed")
    void approvedInBetween() throws SQLException {
        x.approve("rb-new", "sa-ok");
        evaluate(); // 2: compliant
        x.approved.removeLast();
        x.approve("rb-new", "sa-ok", "sa-none");
        x.binding("rb-new", List.of(Enterprise.subject("sa-ok"), Enterprise.subject("sa-none"))).discover();
        evaluate(); // 3: compliant, with another subject
        x.binding("rb-new", List.of(Enterprise.subject("sa-ok"))).discover();
        evaluate(); // 4: somebody took it away
        assertThat(last("rb-new")).isEqualTo("OPENED OUTSIDE_REMEDIATION created-or-changed");
        assertThat(of("rb-new").getFirst().comparedWith()).isEqualTo(3);
        assertThat(of("rb-new").getFirst().after()).isNull();
    }

    @Test
    @DisplayName("Recorded as approved, then judged under other declarations: no comparison is shown where none was possible")
    void lastRecordedAsApproved() throws SQLException {
        x.approve("rb-new", "sa-ok");
        evaluate(); // 2: compliant
        evaluate(); // 3: still compliant, which leaves no record
        x.approved.removeLast();
        evaluate(); // 4: no longer approved
        assertThat(last("rb-new")).isEqualTo("OPENED NOT_DETERMINABLE declarations-or-configuration-changed");
        assertThat(of("rb-new").getFirst().comparedWith()).isNull();
        assertThat(of("rb-new").getFirst().after()).isNull();
    }

    @ParameterizedTest
    @CsvSource({"FOUND_ABSENT, true", "PRECONDITION_CHANGED, true", "REFUSED, true", "UNKNOWN, false", "NOT_APPLIED, false"})
    @DisplayName("An attempt whose deletion is not proven proves nothing, also when the binding is gone")
    void anAttemptWithoutProof(String outcome, boolean concluded) throws SQLException {
        UUID operation = remediations.propose(key("rb-new"));
        if (concluded) {
            remediations.concluded(operation, outcome, x.lab.now);
        } else {
            remediations.attempted(operation, outcome, x.lab.now);
        }
        remove("rb-new");
        x.discover();
        evaluate();
        assertThat(last("rb-new")).isEqualTo("CLOSED_ABSENT NOT_DETERMINABLE attempt-without-proof");
        assertThat(of("rb-new").getFirst().path().operation()).isEqualTo(operation.toString());
    }

    @Test
    @DisplayName("Operations without an attempt: rejected leaves it outside, open or refused leaves it undecided, and a later proof decides")
    void withoutAnAttempt() throws SQLException {
        x.binding("rb-open", List.of(Enterprise.subject("sa-ok"))).discover();
        evaluate();
        UUID rejected = remediations.propose(key("rb-new"));
        remediations.ends(rejected, "REJECTED");
        UUID open = remediations.propose(key("rb-open"));
        UUID refused = remediations.refused(key("rb-role"));
        remove("rb-new");
        remove("rb-open");
        remove("rb-role");
        x.discover();
        evaluate();
        assertThat(last("rb-new")).isEqualTo("CLOSED_ABSENT OUTSIDE_REMEDIATION deleted-and-the-operation-was-never-attempted");
        assertThat(of("rb-new").getFirst().path().operation()).isEqualTo(rejected.toString());
        assertThat(last("rb-open")).isEqualTo("CLOSED_ABSENT NOT_DETERMINABLE operation-in-progress");
        assertThat(last("rb-role")).isEqualTo("CLOSED_ABSENT NOT_DETERMINABLE operation-not-followed");
        assertThat(of("rb-role").getFirst().path().operation()).isEqualTo(refused.toString());

        Instant before = x.lab.now.minus(Duration.ofSeconds(80)); // a minute before the evaluation, and learned only now
        remediations.attempted(open, null, null);
        assertThat(last("rb-open")).isEqualTo("CLOSED_ABSENT NOT_DETERMINABLE attempt-without-proof");
        remediations.concluded(open, "APPLIED", before);
        assertThat(last("rb-open")).as("the core learned it after the evaluation").isEqualTo("CLOSED_ABSENT THROUGH_REMEDIATION deleted-by-the-executor");
    }

    @Test
    @DisplayName("Pages: newest first, nothing twice and nothing missed, also when another evaluation is recorded meanwhile")
    void pages() throws SQLException {
        x.binding("rb-hand", List.of(Enterprise.subject("sa-ok"))).discover();
        evaluate();
        List<Change> whole = changes.read(Optional.empty(), Optional.empty(), 200).changes();
        assertThat(whole.getFirst().uid()).isEqualTo("rb-hand");
        for (int limit : List.of(1, 2, whole.size())) {
            List<Change> all = new ArrayList<>();
            Optional<After> after = Optional.empty();
            int pages = 0;
            do {
                Page page = changes.read(Optional.empty(), after, limit);
                all.addAll(page.changes());
                after = page.next();
                pages++;
            } while (after.isPresent());
            assertThat(all).isEqualTo(whole);
            assertThat(pages).isEqualTo((whole.size() + limit - 1) / limit);
        }
        Page first = changes.read(Optional.empty(), Optional.empty(), 2);
        remove("rb-hand");
        x.discover();
        evaluate();
        assertThat(changes.read(Optional.empty(), first.next(), 200).changes()).isEqualTo(whole.subList(2, whole.size()));
    }

    @Test
    void neverEvaluatedAndUnreadable() {
        DB.superuser("SET session_replication_role = replica; DELETE FROM identivyr.governance_finding_event; DELETE FROM identivyr.governance_evaluation");
        assertThat(changes.read(Optional.empty(), Optional.empty(), 200)).isEqualTo(new Page(Optional.empty(), List.of(), Optional.empty()));
        DB.superuser("REVOKE SELECT ON identivyr.governance_evaluation FROM identivyr_app");
        try {
            assertThatThrownBy(() -> changes.read(Optional.empty(), Optional.empty(), 200)).isInstanceOf(RemediationStoreUnavailableException.class);
        } finally {
            DB.superuser("GRANT SELECT ON identivyr.governance_evaluation TO identivyr_app");
        }
    }
}
