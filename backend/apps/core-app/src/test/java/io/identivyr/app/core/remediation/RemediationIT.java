package io.identivyr.app.core.remediation;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.identivyr.app.core.access.SourceLoader;
import io.identivyr.app.core.persistence.JdbcLedger;
import io.identivyr.app.core.persistence.LedgerComparisonTool;
import io.identivyr.app.core.persistence.LedgerComparisons;
import io.identivyr.app.core.persistence.PlatformTestDatabase;
import io.identivyr.app.core.projection.RemediationCluster;
import io.identivyr.app.core.remediation.RemediableFindings.RemediableFinding;
import io.identivyr.app.core.remediation.Remediation.Answered;
import io.identivyr.app.core.remediation.Remediation.Conclusion;
import io.identivyr.app.core.remediation.Remediation.State;
import io.identivyr.app.core.remediation.RemediationProperties.Source;
import io.identivyr.app.core.remediation.RemediationRefused.Reason;
import io.identivyr.approval.RoleBindingDeletion;
import io.identivyr.evidence.Actor;
import io.identivyr.evidence.LedgerEvent;
import io.identivyr.evidence.LedgerEventDraft;
import io.identivyr.evidence.Outcome;
import io.identivyr.evidence.Provenance;
import io.identivyr.observation.CoverageStatus;
import io.identivyr.remediation.RolePermissions.Answer;
import io.identivyr.remediation.RolePermissions.Gap;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.Callable;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.stream.IntStream;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;

/**
 * The course of a remediation on the real database, with the real observation store and projection (M4-C gates 1, 2, 3 and
 * 6). The authority is a stand-in that behaves as ADR-052 describes; its real channel is tested apart.
 */
class RemediationIT {

    private static final PlatformTestDatabase DB = PlatformTestDatabase.dedicated();
    private static final String FINDING = "G03:" + "a".repeat(64);
    private static final String EXECUTOR = "spiffe://identivyr.lab/executor/kubernetes";
    private static final String VERIFIER = "spiffe://identivyr.lab/verifier";
    private static final Duration MARGIN = Duration.ofSeconds(10);

    private RemediationCluster cluster = new RemediationCluster(DB);
    private final StandInAuthority authority = new StandInAuthority();
    private final JdbcLedger ledger = new JdbcLedger(cluster.dataSource());
    private boolean accessReview = true;
    private RemediationService service;

    @AfterAll
    static void stop() {
        DB.close();
    }

    @BeforeEach
    void start() {
        DB.superuser("SET session_replication_role = replica; DELETE FROM identivyr.remediation_access_review; "
                + "DELETE FROM identivyr.remediation_event; DELETE FROM identivyr.remediation");
        cluster.role("deployer", "apps|deployments,deployments/scale|get,update", "|secrets|get|db")
                .bind("uid-1", "deploy", "Role/deployer", "ServiceAccount/ci/robot").discover();
        restart();
    }

    /** A new process: nothing is kept but the database. */
    private void restart() {
        service = service();
    }

    private RemediationService service() {
        RemediationProperties properties = new RemediationProperties(false, null, null,
                List.of(new Source(cluster.source, EXECUTOR, accessReview)), VERIFIER, null, MARGIN, null, null);
        return new RemediationService(properties, new JdbcRemediationStore(cluster.dataSource(), ledger), ledger,
                new LedgerComparisons(cluster.dataSource(), cluster.clock()),
                new ClusterObservation(cluster.projection()), authority,
                new ResidualAccess(new SourceLoader(cluster.projection(), new SourceLoader.Bounds(1, 1000, 100, 100, Duration.ofSeconds(30)))),
                cluster.clock());
    }

    // --- The proposal

    @Test
    @DisplayName("The document says what was observed; the audit event and the questions are stored with it")
    void proposal() {
        long before = ledger.head().lastSequence();
        Remediation r = propose();

        RoleBindingDeletion d = r.document();
        assertThat(List.of(d.requester(), d.executor(), d.finding(), d.source(), d.clusterUid(), d.namespace(), d.name(), d.uid(),
                d.roleKind().kubernetes(), d.roleName(), d.serviceAccountNamespace(), d.serviceAccountName()))
                .containsExactly("person-1", EXECUTOR, FINDING, cluster.source, RemediationCluster.UID, "payments", "deploy", "uid-1",
                        "Role", "deployer", "ci", "robot");
        assertThat(Duration.between(d.createdAt(), d.expiresAt())).isEqualTo(Duration.ofHours(8));
        assertThat(r.digest()).isEqualTo(d.digest());
        assertThat(r.state()).isEqualTo(State.PROPOSED);
        assertThat(r.observationRun()).isEqualTo(cluster.lastRun());
        assertThat(r.permissions().gaps()).isEmpty();
        assertThat(r.permissions().questions()).extracting(q -> q.verb() + " " + q.resource() + "/" + q.subresource() + " " + q.apiGroup()
                + " " + q.name()).containsExactly("get secrets/  db", "get deployments/ apps ", "update deployments/ apps ",
                "get deployments/scale apps ", "update deployments/scale apps ");
        assertThat(r.impact()).contains("ServiceAccount ci/robot", "- get secrets, only db", "- update deployments/scale in apps")
                .matches("[ -~\\n]+");
        List<LedgerEvent> events = ledger.readAfter(before, 10, null);
        assertThat(events).singleElement().satisfies(e -> {
            assertThat(e.eventId()).isEqualTo(r.last().ledgerEventId());
            assertThat(e.payloadJson()).contains(r.digest(), "uid-1", cluster.lastRun().toString());
        });
    }

    @Test
    void theImpactOfALargeRoleIsCutAndSaysSo() {
        cluster.role("deployer", IntStream.range(0, 40).mapToObj(i -> "|configmaps|get|" + "n".repeat(200) + i).toArray(String[]::new)).discover();
        String impact = propose().impact();
        assertThat(impact.length()).isBetween(3600, 4000);
        assertThat(impact).contains("Permissions observed: 40.").containsPattern("\\n- and 2[0-9] more$");
    }

    @Test
    void whatCannotBeProposed() {
        refused(Reason.NO_REMEDIABLE_FINDING, key -> Optional.empty());
        refused(Reason.SOURCE_NOT_CONFIGURED, key -> Optional.of(new RemediableFinding(key, "NOT_DECLARED", "other", "uid-1", Set.of("ServiceAccount/ci/robot"))));
        refused(Reason.BINDING_NOT_CURRENT, finding("uid-none"));

        cluster.bind("uid-2", "two", "Role/deployer", "ServiceAccount/ci/robot", "ServiceAccount/ci/other")
                .bind("uid-3", "group", "Role/deployer", "Group//everyone").bind("uid-4", "nobody", "Role/deployer")
                .bind("uid-5", "Zahlen-äöü", "Role/deployer", "ServiceAccount/ci/robot").discover();
        for (String uid : List.of("uid-2", "uid-3", "uid-4")) {
            refused(Reason.NOT_ONE_SERVICE_ACCOUNT, finding(uid));
        }
        cluster.declares("uid-1", 2).discover(); // one of its two subjects was not read
        refused(Reason.NOT_ONE_SERVICE_ACCOUNT, finding("uid-1"));
        cluster.declares("uid-1", 1).discover();
        refused(Reason.NOT_EXPRESSIBLE, finding("uid-5"));
        for (Set<String> judged : List.of(Set.<String>of(), Set.of("ServiceAccount/ci/other"), Set.of("ServiceAccount/ci/robot", "User//ann"))) {
            refused(Reason.FINDING_OUTDATED, key -> Optional.of(new RemediableFinding(key, "NOT_DECLARED", cluster.source, "uid-1", judged)));
        }

        cluster.delete("uid-2").discover();
        refused(Reason.BINDING_NOT_CURRENT, finding("uid-2"));
        cluster.pass(Duration.ofDays(30)); // the discovery is stale
        refused(Reason.BINDING_NOT_CURRENT, finding("uid-1"));
        assertThat(DB.superuser("SELECT count(*) FROM identivyr.remediation")).isEqualTo("0");
    }

    @Test
    void anIncompleteDiscoveryIsNoBasis() {
        for (String type : List.of("k8s.role-binding", "k8s.binding-subject", "k8s.has-subject")) {
            cluster.coverage("namespace:payments", type, CoverageStatus.PARTIAL).discover();
            refused(Reason.BINDING_NOT_CURRENT, finding("uid-1"));
            cluster.coverage("namespace:payments", type, CoverageStatus.COMPLETE);
        }
    }

    @Test
    @DisplayName("A subject that only an earlier run saw is not one of the binding's")
    void whatOnlyAnEarlierRunSawIsNotThere() {
        cluster.bind("uid-1", "deploy", "Role/deployer", "ServiceAccount/ci/robot", "ServiceAccount/ci/other").discover();
        refused(Reason.NOT_ONE_SERVICE_ACCOUNT, finding("uid-1"));
        cluster.bind("uid-1", "deploy", "Role/deployer", "ServiceAccount/ci/robot").discover();
        assertThat(propose().document().serviceAccountName()).isEqualTo("robot");
    }

    @Test
    @DisplayName("A Role and a RoleBinding of the same names in another namespace are others")
    void sameNamesInAnotherNamespace() {
        cluster.roleElsewhere("deployer", "|pods|delete").bindElsewhere("another-1", "deploy", "Role/deployer", "ServiceAccount/ci/robot").discover();
        Remediation r = executed("APPLIED");
        assertThat(r.permissions().questions()).hasSize(5).noneMatch(q -> q.resource().equals("pods"));
        cluster.delete("uid-1");
        assertThat(conclude(r, Answer.DENIED)).isEqualTo(Conclusion.VERIFIED);
        assertThat(now(r).last().evidence()).doesNotContain("another-1", "RULES_CHANGED");
    }

    @Test
    @DisplayName("More objects than one page of the projection holds")
    void aLargeNamespace() {
        for (int i = 0; i < 1100; i++) {
            cluster.bind("bulk-" + i, "bulk-" + i, "Role/deployer", "ServiceAccount/ci/else");
        }
        cluster.discover();
        Remediation r = executed("APPLIED");
        assertThat(conclude(r, Answer.DENIED)).as("still there, on the second page").isEqualTo(Conclusion.NOT_SATISFIED);
        assertThat(now(r).last().evidence()).contains("\"bindingAbsent\":\"VIOLATED\"");
    }

    @Test
    void aProposalWhoseAuthorizationRanOutIsNotStored() {
        long before = ledger.head().lastSequence();
        assertThatThrownBy(() -> service.propose(finding("uid-1"), FINDING, "person-1", cluster.now(), this::audit))
                .isInstanceOfSatisfying(RemediationRefused.class, e -> assertThat(e.reason()).isEqualTo(Reason.DECISION_EXPIRED));
        assertThat(DB.superuser("SELECT count(*) FROM identivyr.remediation")).isEqualTo("0");
        assertThat(ledger.head().lastSequence()).isEqualTo(before);
    }

    @Test
    @DisplayName("Gate 6: many requests for one binding make one remediation")
    void noDoubleProposal() throws Exception {
        try (ExecutorService threads = Executors.newFixedThreadPool(8)) {
            List<Future<Object>> all = new ArrayList<>();
            for (int i = 0; i < 8; i++) {
                all.add(threads.submit((Callable<Object>) () -> {
                    try {
                        return propose();
                    } catch (RemediationRefused e) {
                        return e.reason();
                    }
                }));
            }
            List<Object> results = new ArrayList<>();
            for (Future<Object> f : all) {
                results.add(f.get());
            }
            assertThat(results).filteredOn(r -> r instanceof Remediation).hasSize(1);
            assertThat(results).filteredOn(r -> r == Reason.ALREADY_OPEN).hasSize(7);
        }
        service.advance();
        assertThat(authority.operations).hasSize(1);
    }

    // --- The whole course

    @Test
    @DisplayName("Gates 1 and 6: to VERIFIED, with a new process at every step")
    void verified() {
        Remediation r = propose();
        restart();
        service.advance();
        assertThat(now(r).state()).isEqualTo(State.SUBMITTED);
        StandInAuthority.Operation operation = authority.operations.get(r.id());
        assertThat(operation.document).isEqualTo(new String(r.document().canonicalBytes(), StandardCharsets.UTF_8));

        for (String state : List.of("AWAITING_REQUESTER", "PENDING_APPROVAL", "APPROVED")) {
            operation.state = state;
            restart();
            service.advance();
            service.advance();
            assertThat(now(r).last().reported().authorityState()).isEqualTo(state);
        }
        operation.attempt(null, null);
        restart();
        service.advance();
        operation.attempt("UNKNOWN", cluster.now());
        restart();
        service.advance();
        assertThat(now(r).state()).isEqualTo(State.SUBMITTED);
        assertThat(now(r).last().reported().outcome()).isEqualTo("UNKNOWN");

        cluster.delete("uid-1");
        Instant settled = cluster.now();
        operation.conclude("APPLIED", settled);
        restart();
        service.advance();
        assertThat(now(r).state()).isEqualTo(State.VERIFYING);
        assertThat(now(r).settledAt()).contains(settled);
        assertThat(service.toReview()).isEmpty();

        cluster.pass(MARGIN);
        restart();
        assertThat(service.toReview()).extracting(Remediation::id).containsExactly(r.id());
        answer(r, Answer.DENIED);
        restart();
        cluster.discover();
        service.advance();

        Remediation done = now(r);
        assertThat(done.state()).isEqualTo(State.CLOSED);
        assertThat(done.last().conclusion()).isEqualTo(Conclusion.VERIFIED);
        assertThat(done.last().evidence()).contains("\"accessRemoved\":\"SATISFIED\"", "\"bindingAbsent\":\"SATISFIED\"",
                "\"notRecreated\":\"SATISFIED\"", cluster.lastRun().toString(), "\"denied\":5");
        assertThat(done.closedAt()).isEqualTo(done.last().occurredAt());
        assertThat(done.events()).extracting(Remediation.Event::state).containsExactly(State.PROPOSED, State.SUBMITTED, State.SUBMITTED,
                State.SUBMITTED, State.SUBMITTED, State.SUBMITTED, State.SUBMITTED, State.VERIFYING, State.CLOSED);
        // The authority holds the position after the conclusion, and every state has its event in the ledger.
        assertThat(authority.lastCheckpoint.sequence()).isEqualTo(ledger.head().lastSequence());
        assertThat(authority.lastCheckpoint.hash()).isEqualTo(ledger.head().lastHash().hex());
        assertThat(DB.superuser("SELECT count(*) FROM identivyr.remediation_event e JOIN identivyr.ledger_event l ON l.event_id = "
                + "e.ledger_event_id AND l.target_id = '" + r.id() + "'")).isEqualTo("9");
        assertThat(outcomes(r)).containsOnly("SUCCESS");
        List<LedgerEvent> told = ledger.readAfter(0, 1000, null).stream().filter(e -> e.payloadJson().contains(r.digest())).toList();
        assertThat(told).extracting(LedgerEvent::eventType).endsWith("remediation.advanced", "remediation.concluded");
        assertThat(told.getLast().payloadJson()).contains("\"attempt\":1", "\"attemptOutcome\":\"APPLIED\"", "\"conclusion\":\"VERIFIED\"",
                "\"previous\":\"VERIFYING\"", "\"verification\":{", "\"reportedAt\":\"" + settled + "\"").doesNotContain("\"detail\"");
        assertThat(told.getFirst().payloadJson()).doesNotContain("verification\"", "conclusion");
        assertThat(service.advance()).isFalse();
    }

    @Test
    @DisplayName("FOUND_ABSENT is verified like APPLIED, and stays visible as what it is")
    void foundAbsent() {
        Remediation r = executed("FOUND_ABSENT");
        cluster.delete("uid-1");
        assertThat(conclude(r, Answer.DENIED)).isEqualTo(Conclusion.VERIFIED);
        assertThat(now(r).last().reported().outcome()).isEqualTo("FOUND_ABSENT");
    }

    @ParameterizedTest
    @ValueSource(strings = {"REJECTED", "WITHDRAWN", "REVOKED", "EXPIRED", "ATTEMPTS_EXHAUSTED"})
    void whatIsNotCarriedOutEndsWithoutAVerification(String state) {
        Remediation r = submitted();
        authority.operations.get(r.id()).state = state;
        service.advance();
        assertThat(now(r).last().conclusion()).isEqualTo(Conclusion.NOT_CHANGED);
        assertThat(now(r).last().reported().authorityState()).isEqualTo(state);
        assertThat(outcomes(r).getLast()).isEqualTo("FAILURE");
        assertThat(propose().id()).isNotEqualTo(r.id()); // the binding is free again
    }

    @ParameterizedTest
    @ValueSource(strings = {"PRECONDITION_CHANGED", "REFUSED"})
    void whatTheExecutorDidNotDoNeedsANewProposal(String outcome) {
        Remediation r = submitted();
        authority.operations.get(r.id()).conclude(outcome, cluster.now());
        service.advance();
        assertThat(now(r).last().conclusion()).isEqualTo(Conclusion.NOT_CHANGED);
        assertThat(now(r).last().reported().outcome()).isEqualTo(outcome);
    }

    @ParameterizedTest
    @ValueSource(booleans = {true, false})
    @DisplayName("Of several attempts the last one counts, in whatever order they are told")
    void theLastAttemptCounts(boolean inOrder) {
        Remediation r = submitted();
        Instant first = cluster.now();
        cluster.pass(Duration.ofMinutes(5));
        StandInAuthority.Operation operation = authority.operations.get(r.id());
        operation.conclude("NOT_APPLIED", first);
        operation.attempts.add(inOrder ? 1 : 0, new AuthorityClient.Attempt(2, "APPLIED", cluster.now()));
        service.advance();
        assertThat(now(r).state()).isEqualTo(State.VERIFYING);
        assertThat(now(r).settledAt()).contains(cluster.now());
        assertThat(now(r).last().reported().attempt()).isEqualTo(2);
    }

    @Test
    @DisplayName("One remediation that fails in an unforeseen way does not stop the others")
    void oneFailureDoesNotStopTheOthers() {
        cluster.bind("uid-20", "deploy2", "Role/deployer", "ServiceAccount/ci/robot").discover();
        Remediation first = propose();
        cluster.pass(Duration.ofSeconds(1));
        Remediation second = service.propose(finding("uid-20"), FINDING, "person-1", Instant.MAX, this::audit);
        service.advance();
        authority.broken = first.id();
        authority.operations.values().forEach(o -> o.state = "APPROVED");
        assertThat(service.advance()).isTrue();
        assertThat(now(first).last().reported().authorityState()).isNull();
        assertThat(now(second).last().reported().authorityState()).isEqualTo("APPROVED");
    }

    @ParameterizedTest
    @ValueSource(strings = {"UNKNOWN", "NOT_APPLIED"})
    void anOpenAttemptIsNeverVerified(String outcome) {
        Remediation r = submitted();
        authority.operations.get(r.id()).attempt(outcome, cluster.now());
        authority.operations.get(r.id()).state = outcome.equals("UNKNOWN") ? "EXECUTING" : "APPROVED";
        cluster.delete("uid-1");
        cluster.pass(Duration.ofDays(3));
        cluster.discover();
        service.advance();
        service.advance();
        assertThat(now(r).state()).isEqualTo(State.SUBMITTED);
        assertThat(service.toReview()).isEmpty();
    }

    // --- V1

    @Test
    @DisplayName("Gate 1: only a run that began after the outcome and the clock margin counts, whenever it ended")
    void anEarlierRunDoesNotCount() {
        Remediation r = submitted();
        cluster.delete("uid-1");
        authority.operations.get(r.id()).conclude("APPLIED", cluster.now().plusSeconds(30));
        cluster.discover(Duration.ofMinutes(1)); // begins before the outcome, ends long after it
        service.advance();
        answer(r, Answer.DENIED);
        service.advance();
        assertThat(now(r).state()).isEqualTo(State.VERIFYING);

        Instant settled = now(r).settledAt().orElseThrow();
        cluster.pass(Duration.between(cluster.now(), settled.plus(MARGIN)));
        service.advance();
        assertThat(now(r).state()).isEqualTo(State.VERIFYING);
        cluster.discover();
        service.advance();
        assertThat(now(r).last().conclusion()).isEqualTo(Conclusion.VERIFIED);
    }

    @Test
    @DisplayName("Whichever of the two clocks says earlier counts as the beginning of a run")
    void theClockOfTheReadPlaneCannotMakeARunLater() {
        Remediation r = executed("APPLIED");
        cluster.delete("uid-1");
        cluster.pass(MARGIN.minusMillis(1));
        cluster.clockError(Duration.ofMinutes(1)).discover(Duration.ofMinutes(2));
        answer(r, Answer.DENIED);
        service.advance();
        assertThat(now(r).state()).isEqualTo(State.VERIFYING);
        cluster.clockError(Duration.ofMinutes(-3)).discover();
        service.advance();
        assertThat(now(r).state()).isEqualTo(State.VERIFYING);
        cluster.clockError(Duration.ZERO).discover();
        service.advance();
        assertThat(now(r).last().conclusion()).isEqualTo(Conclusion.VERIFIED);
    }

    @Test
    void everyChangeSendsTheLedgersPositionAtOnce() {
        Remediation r = submitted();
        assertThat(authority.lastCheckpoint.sequence()).isEqualTo(ledger.head().lastSequence());
        authority.operations.get(r.id()).state = "APPROVED";
        assertThat(service.advance()).isTrue();
        assertThat(authority.lastCheckpoint.sequence()).isEqualTo(ledger.head().lastSequence());
    }

    @Test
    void aRunJustInsideTheMarginDoesNotCount() {
        Remediation r = executed("APPLIED");
        cluster.delete("uid-1");
        cluster.pass(MARGIN.minusMillis(1));
        cluster.discover();
        cluster.pass(Duration.ofSeconds(1));
        answer(r, Answer.DENIED);
        service.advance();
        assertThat(now(r).state()).isEqualTo(State.VERIFYING);
        cluster.discover();
        service.advance();
        assertThat(now(r).last().conclusion()).isEqualTo(Conclusion.VERIFIED);
    }

    @ParameterizedTest
    @ValueSource(strings = {"namespace:payments k8s.role-binding", "namespace:payments k8s.binding-subject",
            "namespace:payments k8s.has-subject", "namespace:payments k8s.role", "namespace:payments k8s.policy-rule",
            "namespace:payments k8s.has-rule", "cluster k8s.cluster-role-binding", "cluster k8s.binding-subject", "cluster k8s.has-subject"})
    void anIncompleteRunWaitsForAnother(String entry) {
        Remediation r = executed("APPLIED");
        cluster.delete("uid-1");
        cluster.pass(MARGIN);
        answer(r, Answer.DENIED);
        String[] e = entry.split(" ");
        cluster.coverage(e[0], e[1], CoverageStatus.PARTIAL).discover();
        service.advance();
        service.advance();
        assertThat(now(r).state()).isEqualTo(State.VERIFYING);
        cluster.pass(Duration.ofMinutes(1));
        cluster.coverage(e[0], e[1], CoverageStatus.COMPLETE).discover();
        service.advance();
        assertThat(now(r).last().conclusion()).isEqualTo(Conclusion.VERIFIED);
    }

    @Test
    @DisplayName("At the end of the time it concludes with what it has, and never with a success")
    void timeout() {
        Remediation r = executed("APPLIED");
        cluster.delete("uid-1");
        cluster.pass(Duration.ofHours(24).minusSeconds(1));
        service.advance();
        assertThat(now(r).state()).isEqualTo(State.VERIFYING);
        cluster.pass(Duration.ofSeconds(1));
        service.advance();
        assertThat(now(r).last().conclusion()).isEqualTo(Conclusion.UNKNOWN);
        assertThat(now(r).last().detail()).isEqualTo("timed-out");
    }

    /** Every answer is "no", and still it is not known what else there would have been to ask. */
    @ParameterizedTest
    @CsvSource({"Role/deployer, RULES_UNKNOWN", "ClusterRole/viewer, OTHER_BINDINGS_UNKNOWN"})
    void atTheEndOfTheTimeRulesThatWereNotReadAreStillMissing(String role, String gap) {
        cluster.clusterRole("viewer", "|pods|list").bindEverywhere("uid-7", "viewers", "viewer", "ServiceAccount/ci/robot").discover();
        Remediation r = executed("APPLIED");
        cluster.delete("uid-1").withoutItsRules(role);
        assertThat(conclude(r, Answer.DENIED)).as("a later run may read them").isNull();
        cluster.pass(Duration.ofHours(24));
        service.advance();
        assertThat(now(r).last().conclusion()).isEqualTo(Conclusion.PARTIALLY_VERIFIED);
        assertThat(now(r).last().detail()).isEqualTo("timed-out");
        assertThat(now(r).last().evidence()).contains("\"gaps\":[\"" + gap + "\"]");
    }

    @Test
    void atTheEndOfTheTimeAnIncompleteRunLeavesItUnknown() {
        Remediation r = executed("APPLIED");
        cluster.delete("uid-1").coverage("namespace:payments", "k8s.role-binding", CoverageStatus.PARTIAL);
        assertThat(conclude(r, Answer.DENIED)).isNull();
        cluster.pass(Duration.ofHours(24));
        service.advance();
        assertThat(now(r).last().conclusion()).isEqualTo(Conclusion.UNKNOWN);
        assertThat(now(r).last().evidence()).contains("OTHER_BINDINGS_UNKNOWN", "\"observationComplete\":false");
    }

    @Test
    @DisplayName("Waiting costs little: a run that is too old, or was not enough, is not read again")
    void onlyANewRunIsRead() {
        Remediation r = executed("APPLIED");
        cluster.delete("uid-1").discover();
        cluster.pass(MARGIN);
        answer(r, Answer.DENIED);
        int before = cluster.pagesRead.get();
        service.advance();
        assertThat(cluster.pagesRead.get()).as("too old").isEqualTo(before);
        cluster.withoutItsRules("Role/deployer").discover();
        service.advance();
        int once = cluster.pagesRead.get();
        assertThat(once).isGreaterThan(before);
        service.advance();
        assertThat(cluster.pagesRead.get()).as("read already").isEqualTo(once);
        assertThat(now(r).state()).isEqualTo(State.VERIFYING);
    }

    @Test
    void timeoutWithoutTheVerifier() {
        Remediation r = executed("APPLIED");
        cluster.delete("uid-1");
        cluster.pass(MARGIN);
        cluster.discover();
        service.advance();
        assertThat(now(r).state()).isEqualTo(State.VERIFYING);
        cluster.pass(Duration.ofHours(24));
        service.advance();
        assertThat(now(r).last().conclusion()).isEqualTo(Conclusion.PARTIALLY_VERIFIED);
        assertThat(outcomes(r).getLast()).isEqualTo("FAILURE");
        assertThat(now(r).last().detail()).isNull();
    }

    @Test
    void theBindingIsStillThere() {
        Remediation r = executed("APPLIED");
        assertThat(conclude(r, Answer.ALLOWED)).isEqualTo(Conclusion.NOT_SATISFIED);
        assertThat(now(r).last().evidence()).contains("\"bindingAbsent\":\"VIOLATED\"");
        assertThat(outcomes(r).getLast()).isEqualTo("FAILURE");
    }

    @Test
    @DisplayName("Gate 3: recreated with the same role and ServiceAccount is a violation; with another role the other conditions decide")
    void recreated() {
        Remediation r = executed("APPLIED");
        cluster.delete("uid-1").bind("uid-9", "deploy", "Role/deployer", "ServiceAccount/ci/robot", "ServiceAccount/ci/other");
        assertThat(conclude(r, Answer.DENIED)).isEqualTo(Conclusion.NOT_SATISFIED);
        assertThat(now(r).last().evidence()).contains("\"bindingAbsent\":\"SATISFIED\"", "\"notRecreated\":\"VIOLATED\"", "uid-9");

        cluster.bind("uid-20", "deploy2", "Role/deployer", "ServiceAccount/ci/robot").discover();
        Remediation second = service.propose(finding("uid-20"), FINDING, "person-1", Instant.MAX, this::audit);
        service.advance();
        authority.operations.get(second.id()).conclude("APPLIED", cluster.now());
        service.advance();
        cluster.delete("uid-20").role("reader", "|pods|get").bind("uid-21", "deploy2", "Role/reader", "ServiceAccount/ci/robot");
        assertThat(conclude(second, Answer.DENIED)).isEqualTo(Conclusion.VERIFIED);
        assertThat(now(second).last().evidence()).contains("\"bindingOfThatName\":\"uid-21\"");
    }

    // --- V2

    @Test
    @DisplayName("Gate 2: the binding is gone but the cluster still allows something: not satisfied")
    void anotherBindingStillAllows() {
        Remediation r = executed("APPLIED");
        cluster.delete("uid-1");
        cluster.pass(MARGIN);
        List<Answered> answers = new ArrayList<>(answers(r, Answer.DENIED));
        answers.set(3, new Answered(Answer.ALLOWED, 5));
        assertThat(service.reviewed(r.id(), answers, cluster.now(), cluster.now(), VERIFIER)).isTrue();
        cluster.discover();
        service.advance();
        assertThat(now(r).last().conclusion()).isEqualTo(Conclusion.NOT_SATISFIED);
        assertThat(now(r).last().evidence()).contains("\"bindingAbsent\":\"SATISFIED\"", "\"accessRemoved\":\"VIOLATED\"", "\"allowed\":1");
        assertThat(now(r).review().answers().get(3).times()).isEqualTo(5);
        assertThat(now(r).last().evidence()).as("the cluster's answer stands without an explanation").contains("\"stillGivenBy\":[]");
    }

    @Test
    @DisplayName("Mandate 7: when the cluster says yes, the bindings that give the access are named as our evaluation finds them")
    void residualPath() {
        Remediation r = executed("APPLIED");
        cluster.delete("uid-1").bind("uid-7", "other", "Role/deployer", "ServiceAccount/ci/robot")
                .bind("uid-8", "everyone", "Role/deployer", "Group//system:serviceaccounts:ci").bind("uid-9", "someone", "Role/deployer", "ServiceAccount/ci/else");
        cluster.pass(MARGIN);
        assertThat(service.reviewed(r.id(), answers(r, Answer.ALLOWED), cluster.now(), cluster.now(), VERIFIER)).isTrue();
        cluster.discover();
        service.advance();
        assertThat(now(r).last().conclusion()).isEqualTo(Conclusion.NOT_SATISFIED);
        String evidence = now(r).last().evidence();
        assertThat(evidence).contains("\"stillGivenBy\":[").doesNotContain("someone");
        assertThat(evidence).containsAnyOf("RoleBinding payments/other", "RoleBinding payments/everyone");
    }

    /**
     * The role gave {@code get secrets} without a name. A binding that gives it on one name only is invisible to the
     * question: the cluster says "no" to it, and "yes" to the same question about that name (seen on a real cluster).
     */
    @ParameterizedTest
    @CsvSource({"RoleBinding, ServiceAccount/ci/robot", "RoleBinding, Group//system:serviceaccounts:ci", "RoleBinding, Group//system:authenticated",
            "RoleBinding, User//system:serviceaccount:ci:robot", "ClusterRoleBinding, ServiceAccount/ci/robot",
            "ClusterRoleBinding, Group//system:serviceaccounts", "ClusterRoleBinding, Group//system:serviceaccounts:ci"})
    void aPartLeftByNameIsNeverVerified(String kind, String subject) {
        cluster.role("deployer", "|secrets|get|").clusterRole("one-secret", "|secrets|get,list|db").discover();
        Remediation r = executed("APPLIED");
        cluster.delete("uid-1");
        String shown = "ClusterRoleBinding named";
        if (kind.equals("RoleBinding")) {
            cluster.bind("uid-7", "named", "ClusterRole/one-secret", subject);
            shown = "RoleBinding payments/named";
        } else {
            cluster.bindEverywhere("uid-7", "named", "one-secret", subject);
        }
        assertThat(conclude(r, Answer.DENIED)).isEqualTo(Conclusion.PARTIALLY_VERIFIED);
        assertThat(now(r).last().evidence()).contains("\"gaps\":[\"NAMED_ACCESS_LEFT\"]", "\"stillGivenBy\":[\"" + shown + "\"]");
    }

    @Test
    void whatOthersHaveOrWhatIsNotAPartOfTheRoleIsNoReasonToDoubt() {
        cluster.role("deployer", "|secrets|get|").clusterRole("one-secret", "|secrets|get|db").clusterRole("other", "|configmaps|get|db", "|secrets|delete|db").discover();
        Remediation r = executed("APPLIED");
        cluster.delete("uid-1").bind("uid-7", "else", "ClusterRole/one-secret", "ServiceAccount/ci/else", "ServiceAccount/other/robot", "Group//system:serviceaccounts:other")
                .bindEverywhere("uid-8", "unrelated", "other", "ServiceAccount/ci/robot");
        assertThat(conclude(r, Answer.DENIED)).isEqualTo(Conclusion.VERIFIED);
    }

    @Test
    @DisplayName("A ClusterRoleBinding that only an earlier run saw gives nothing any more")
    void namedAccessThatIsGoneTooIsNoReasonToDoubt() {
        cluster.role("deployer", "|secrets|get|").clusterRole("one-secret", "|secrets|get|db")
                .bindEverywhere("uid-7", "named", "one-secret", "ServiceAccount/ci/robot").discover();
        Remediation r = executed("APPLIED");
        cluster.delete("uid-1").delete("uid-7");
        assertThat(conclude(r, Answer.DENIED)).isEqualTo(Conclusion.VERIFIED);
        assertThat(now(r).last().evidence()).doesNotContain("stillGivenBy");
    }

    @Test
    @DisplayName("A read plane that may not read ClusterRoleBindings cannot exclude them")
    void withoutTheClusterRoleBindingsTheBestIsPartial() {
        cluster = new RemediationCluster(DB, false).role("deployer", "|secrets|get|").bind("uid-1", "deploy", "Role/deployer", "ServiceAccount/ci/robot");
        cluster.discover();
        restart();
        Remediation r = executed("APPLIED");
        cluster.delete("uid-1");
        assertThat(conclude(r, Answer.DENIED)).isEqualTo(Conclusion.PARTIALLY_VERIFIED);
        assertThat(now(r).last().evidence()).contains("\"gaps\":[\"OTHER_BINDINGS_UNKNOWN\"]").doesNotContain("stillGivenBy");
    }

    @Test
    void anUnansweredQuestionIsNotANo() {
        Remediation r = executed("APPLIED");
        cluster.delete("uid-1");
        assertThat(conclude(r, Answer.UNKNOWN)).isEqualTo(Conclusion.PARTIALLY_VERIFIED);
        assertThat(now(r).last().evidence()).contains("\"allowed\":0", "\"denied\":0", "\"unanswered\":5");
    }

    @Test
    void withoutTheVerifierTheBestIsPartial() {
        accessReview = false;
        restart();
        Remediation r = executed("APPLIED");
        cluster.delete("uid-1");
        cluster.pass(MARGIN);
        assertThat(service.toReview()).isEmpty();
        assertThat(service.reviewed(r.id(), answers(r, Answer.DENIED), cluster.now(), cluster.now(), VERIFIER)).isFalse();
        cluster.discover();
        service.advance();
        assertThat(now(r).last().conclusion()).isEqualTo(Conclusion.PARTIALLY_VERIFIED);
    }

    @Test
    void aWildcardIsNeverFullyVerified() {
        cluster.clusterRole("everything", "*|*|*").bind("uid-1", "deploy", "ClusterRole/everything", "ServiceAccount/ci/robot").discover();
        Remediation r = executed("APPLIED");
        assertThat(r.permissions().gaps()).containsExactly(Gap.WILDCARD);
        cluster.delete("uid-1");
        assertThat(conclude(r, Answer.DENIED)).isEqualTo(Conclusion.PARTIALLY_VERIFIED);
    }

    @ParameterizedTest
    @ValueSource(booleans = {true, false})
    @DisplayName("If the role changed or is gone, a no to the old questions is not enough")
    void theRoleChanged(boolean removed) {
        Remediation r = executed("APPLIED");
        cluster.delete("uid-1");
        if (removed) {
            cluster.removeRole("Role/deployer");
        } else {
            cluster.role("deployer", "apps|deployments,deployments/scale|get,update", "|secrets|get|db", "|pods|get");
        }
        assertThat(conclude(r, Answer.DENIED)).isEqualTo(Conclusion.PARTIALLY_VERIFIED);
        assertThat(now(r).last().evidence()).contains("RULES_CHANGED");
    }

    @Test
    void aRoleThatWasNotObservedIsAskedNothing() {
        cluster = new RemediationCluster(DB, false).bind("uid-1", "deploy", "ClusterRole/edit", "ServiceAccount/ci/robot");
        cluster.discover();
        restart();
        Remediation r = executed("APPLIED");
        assertThat(r.permissions().questions()).isEmpty();
        assertThat(r.permissions().gaps()).containsExactly(Gap.RULES_UNKNOWN);
        assertThat(r.impact()).contains("were not completely observed");
        cluster.delete("uid-1").discover();
        cluster.pass(MARGIN);
        assertThat(service.toReview()).isEmpty();
        cluster.discover();
        service.advance();
        assertThat(now(r).state()).isEqualTo(State.VERIFYING); // a later run may know the role
        cluster.pass(Duration.ofHours(24));
        service.advance();
        assertThat(now(r).last().conclusion()).isEqualTo(Conclusion.PARTIALLY_VERIFIED);
    }

    @Test
    void answersAreTakenOnceAndOnlyWhenAsked() {
        Remediation r = submitted();
        assertThat(service.reviewed(r.id(), answers(r, Answer.DENIED), cluster.now(), cluster.now(), VERIFIER)).isFalse();
        authority.operations.get(r.id()).conclude("APPLIED", cluster.now());
        service.advance();
        assertThat(service.reviewed(r.id(), answers(r, Answer.DENIED), cluster.now(), cluster.now(), VERIFIER)).isFalse();
        cluster.pass(MARGIN);
        Instant now = cluster.now();
        assertThat(service.reviewed(r.id(), answers(r, Answer.DENIED).subList(1, 5), now, now, VERIFIER)).isFalse();
        assertThat(service.reviewed(r.id(), answers(r, Answer.DENIED), now, now.minusSeconds(1), VERIFIER)).isFalse();
        long before = ledger.head().lastSequence();
        // The verifier's clock is an hour behind: the core gave out the questions only after the margin, so they count.
        assertThat(service.reviewed(r.id(), answers(r, Answer.DENIED), now.minusSeconds(3600), now.minusSeconds(3599), VERIFIER)).isTrue();
        assertThat(service.reviewed(r.id(), answers(r, Answer.DENIED), now, now, VERIFIER)).isTrue();
        assertThat(service.reviewed(r.id(), answers(r, Answer.ALLOWED), now, now, VERIFIER)).isFalse();
        assertThat(ledger.head().lastSequence()).isEqualTo(before + 1);
        cluster.delete("uid-1").discover();
        service.advance();
        assertThat(now(r).last().conclusion()).isEqualTo(Conclusion.VERIFIED);
        assertThat(service.reviewed(r.id(), answers(r, Answer.DENIED), now, now, "someone")).isTrue();
        assertThat(service.reviewed(java.util.UUID.randomUUID(), List.of(), now, now, VERIFIER)).isFalse();
    }

    // --- The authority

    @Test
    @DisplayName("Gate 6: an authority that is away, or whose answer is lost, delays and never doubles")
    void lostAnswers() {
        Remediation r = propose();
        authority.away = true;
        service.advance();
        assertThat(now(r).state()).isEqualTo(State.PROPOSED);
        authority.away = false;
        authority.loseAnswers = true;
        service.advance();
        assertThat(authority.operations).hasSize(1);
        assertThat(now(r).state()).isEqualTo(State.PROPOSED);
        authority.loseAnswers = false;
        restart();
        service.advance();
        assertThat(now(r).state()).isEqualTo(State.SUBMITTED);
        assertThat(authority.operations).hasSize(1);

        authority.away = true;
        service.advance();
        authority.away = false;
        authority.operations.get(r.id()).state = "REJECTED";
        authority.refuseCheckpoints = true;
        service.advance();
        assertThat(now(r).state()).isEqualTo(State.CLOSED);
        authority.refuseCheckpoints = false;
        assertThat(service.advance()).isFalse();
        assertThat(authority.lastCheckpoint.sequence()).isEqualTo(ledger.head().lastSequence());
    }

    @ParameterizedTest
    @ValueSource(strings = {"not_covered", "expired", "conflict", "invalid", "checkpoint_rewound"})
    @DisplayName("Gate 5: a proposal that the authority refuses ends there")
    void refusedByTheAuthority(String code) {
        Remediation r = propose();
        authority.refuse = code;
        service.advance();
        assertThat(now(r).last().conclusion()).isEqualTo(Conclusion.NOT_ACCEPTED);
        assertThat(now(r).last().detail()).isEqualTo(code);
        assertThat(outcomes(r).getLast()).isEqualTo("FAILURE");
    }

    /** The authority looks at the ledger's position before it looks whether it has the operation already. */
    @Test
    void aRefusalAfterALostAnswerDoesNotHideAnOperationThatPeopleCanApprove() {
        Remediation r = propose();
        authority.loseAnswers = true;
        service.advance();
        authority.loseAnswers = false;
        authority.refuse = "checkpoint_rewound";
        authority.statusAway = true;
        service.advance();
        assertThat(now(r).state()).as("not known yet").isEqualTo(State.PROPOSED);
        authority.statusAway = false;
        service.advance();
        assertThat(now(r).state()).isEqualTo(State.SUBMITTED);
        assertThat(outcomes(r)).containsOnly("SUCCESS");
        authority.operations.get(r.id()).state = "PENDING_APPROVAL";
        service.advance();
        assertThat(now(r).last().reported().authorityState()).isEqualTo("PENDING_APPROVAL");
    }

    @Test
    @DisplayName("SR-030: after a comparison that found nothing wrong the position goes to the authority at the next turn, once; after any other it does not")
    void aGoodComparisonSendsThePosition() {
        LedgerComparisonTool tool = new LedgerComparisonTool(cluster.dataSource());
        service.advance();
        assertThat(authority.checkpoints).as("after a restart").isEqualTo(1);
        Map<Long, String> kept = Map.of(authority.lastCheckpoint.sequence(), authority.lastCheckpoint.hash());
        LedgerComparisonTool.append(cluster.dataSource());
        assertThat(tool.compare(Map.of(1L, "f".repeat(64)))).isEqualTo("DIFFERENT");
        service.advance();
        assertThat(authority.checkpoints).as("a difference sends nothing").isEqualTo(1);

        assertThat(tool.compare(kept)).as("not the list of before").isEqualTo("DIFFERENT");
        assertThat(tool.compare(kept, true)).isEqualTo("EQUAL");
        long compared = ledger.head().lastSequence();
        authority.away = true;
        service.advance();
        authority.away = false;
        service.advance();
        assertThat(authority.lastCheckpoint.sequence()).isEqualTo(compared);
        assertThat(authority.checkpoints).isEqualTo(2);
        LedgerComparisonTool.append(cluster.dataSource());
        service.advance();
        assertThat(authority.checkpoints).as("once").isEqualTo(2);
        assertThat(authority.rewound).isZero();
    }

    @Test
    @DisplayName("O4: proposals and comparisons at the same time: the authority is never given a lower position, and no proposal is lost")
    void comparisonsDoNotCrossProposals() throws Exception {
        service.advance();
        LedgerComparisonTool tool = new LedgerComparisonTool(cluster.dataSource());
        java.util.concurrent.atomic.AtomicBoolean done = new java.util.concurrent.atomic.AtomicBoolean();
        var comparing = java.util.concurrent.CompletableFuture.supplyAsync(() -> {
            int count = 0;
            while (!done.get()) {
                AuthorityClient.Checkpoint last = authority.lastCheckpoint;
                tool.compare(Map.of(last.sequence(), last.hash()));
                count++;
            }
            return count;
        });
        try {
            for (int i = 0; i < 25; i++) {
                Remediation r = propose();
                service.advance();
                assertThat(now(r).state()).isEqualTo(State.SUBMITTED);
                authority.operations.get(r.id()).state = "WITHDRAWN";
                service.advance();
                assertThat(now(r).last().conclusion()).isEqualTo(Conclusion.NOT_CHANGED);
            }
        } finally {
            done.set(true);
        }
        assertThat(comparing.get()).isGreaterThan(5);
        assertThat(authority.rewound).isZero();
    }

    @Test
    void anotherDocumentUnderTheNumberIsNotOurs() {
        Remediation r = propose();
        authority.loseAnswers = true;
        service.advance();
        authority.loseAnswers = false;
        authority.operations.get(r.id()).digest = "f".repeat(64);
        authority.refuse = "conflict";
        service.advance();
        assertThat(now(r).last().conclusion()).isEqualTo(Conclusion.NOT_ACCEPTED);
    }

    @Test
    void aFullAuthorityIsAskedAgain() {
        Remediation r = propose();
        authority.refuse = "too_many_open";
        service.advance();
        assertThat(now(r).state()).isEqualTo(State.PROPOSED);
        authority.refuse = null;
        service.advance();
        assertThat(now(r).state()).isEqualTo(State.SUBMITTED);
    }

    @Test
    @DisplayName("Another document, an operation the authority does not know, a state it never had: recorded once, nothing concluded")
    void anAuthorityThatContradicts() {
        Remediation r = submitted();
        StandInAuthority.Operation operation = authority.operations.get(r.id());
        operation.conclude("APPLIED", cluster.now());
        String digest = operation.digest;
        operation.digest = "f".repeat(64);
        expectProblem(r, "other-document");
        operation.digest = digest;
        operation.state = "SOMETHING";
        expectProblem(r, "unexpected-state");
        operation.conclude("SOMETHING", cluster.now());
        expectProblem(r, "unexpected-outcome");
        authority.operations.clear();
        expectProblem(r, "unknown-to-authority");
        authority.operations.put(r.id(), operation);
        operation.conclude("APPLIED", cluster.now());
        service.advance();
        assertThat(now(r).state()).isEqualTo(State.VERIFYING);
    }

    private void expectProblem(Remediation r, String detail) {
        service.advance();
        int events = now(r).events().size();
        service.advance();
        assertThat(now(r).events()).hasSize(events);
        assertThat(now(r).state()).isEqualTo(State.SUBMITTED);
        assertThat(now(r).last().detail()).isEqualTo(detail);
        assertThat(outcomes(r).getLast()).isEqualTo("FAILURE");
    }

    @Test
    @DisplayName("Two processes that follow the same remediation record each step once")
    void twoProcesses() throws Exception {
        Remediation r = propose();
        RemediationService other = service();
        try (ExecutorService threads = Executors.newFixedThreadPool(2)) {
            for (Future<Boolean> f : threads.invokeAll(List.<Callable<Boolean>>of(service::advance, other::advance))) {
                f.get();
            }
        }
        assertThat(now(r).events()).extracting(Remediation.Event::state).startsWith(State.PROPOSED, State.SUBMITTED);
        assertThat(now(r).events()).filteredOn(e -> e.reported().equals(Remediation.Reported.NOTHING)).hasSize(2);
        JdbcRemediationStore store = new JdbcRemediationStore(cluster.dataSource(), ledger);
        long before = ledger.head().lastSequence();
        Remediation.Event first = now(r).events().getFirst();
        assertThat(store.record(r.id(), first, new JdbcRemediationStore.Step(State.SUBMITTED, null, Remediation.Reported.NOTHING, null, null,
                audit(new io.identivyr.evidence.Target("remediation", r.id().toString()), io.identivyr.evidence.Payload.empty(), cluster.now()))))
                .isFalse();
        assertThat(ledger.head().lastSequence()).isEqualTo(before);
    }

    // --- The database

    @ParameterizedTest
    @EnumSource(Conclusion.class)
    @DisplayName("V10: a conclusion is only possible from its state, and nothing recorded can be changed")
    void guards(Conclusion conclusion) {
        Remediation r = submitted();
        String id = r.id().toString();
        for (String sql : List.of("UPDATE remediation_event SET detail = 'x' WHERE operation_id = '" + id + "'",
                "DELETE FROM remediation_event WHERE operation_id = '" + id + "'", "DELETE FROM remediation WHERE operation_id = '" + id + "'",
                "UPDATE remediation SET digest = digest WHERE operation_id = '" + id + "'",
                "UPDATE remediation SET closed_at = now() WHERE operation_id = '" + id + "'", "TRUNCATE remediation_access_review",
                "INSERT INTO remediation_access_review VALUES ('" + id + "', '[]', now(), now(), now(), 'x')",
                "INSERT INTO remediation_event (operation_id, number, state, occurred_at, ledger_event_id) VALUES ('" + id
                        + "', 3, 'SUBMITTED', now(), gen_random_uuid())")) {
            assertThatThrownBy(() -> {
                try (var c = DB.app(); var s = c.createStatement()) {
                    s.execute(sql);
                }
            }).as(sql).isInstanceOf(java.sql.SQLException.class);
            if (!sql.contains("gen_random_uuid")) {
                assertThatThrownBy(() -> DB.superuser("SET search_path = identivyr; " + sql)).as("superuser: " + sql)
                        .isInstanceOf(IllegalStateException.class);
            }
        }
        JdbcRemediationStore store = new JdbcRemediationStore(cluster.dataSource(), ledger);
        boolean allowed = conclusion == Conclusion.NOT_CHANGED;
        JdbcRemediationStore.Step step = new JdbcRemediationStore.Step(State.CLOSED, conclusion, Remediation.Reported.NOTHING, null,
                conclusion.ordinal() >= Conclusion.VERIFIED.ordinal() ? "{}" : null,
                audit(new io.identivyr.evidence.Target("remediation", id), io.identivyr.evidence.Payload.empty(), cluster.now()));
        if (allowed) {
            assertThat(store.record(r.id(), r.last(), step)).isTrue();
            assertThat(now(r).closedAt()).isNotNull();
        } else {
            assertThatThrownBy(() -> store.record(r.id(), r.last(), step)).isInstanceOf(RemediationStoreUnavailableException.class);
            assertThat(now(r).closedAt()).isNull();
        }
    }

    @Test
    @DisplayName("V10: what the core's own database user cannot store either")
    void whatDoesNotBelongTogether() {
        Remediation r = submitted();
        String id = r.id().toString();
        cluster.bind("uid-20", "deploy2", "Role/deployer", "ServiceAccount/ci/robot").discover();
        Remediation other = service.propose(finding("uid-20"), FINDING, "person-1", Instant.MAX, this::audit);

        String event = "INSERT INTO remediation_event (operation_id, number, state, conclusion, occurred_at, ledger_event_id) VALUES ('" + id + "', 3, ";
        assertThat(denied(event + "'SUBMITTED', NULL, now(), '" + ledger.append(about(other)).eventId() + "')")).contains("is not in the ledger");
        assertThat(denied(event + "'CLOSED', 'NOT_CHANGED', now(), '" + ledger.append(about(r)).eventId() + "')")).contains("and its events disagree");
        assertThat(denied("INSERT INTO remediation SELECT gen_random_uuid(), finding_key, finding_condition, source_system, 'uid-30', document, '"
                + "f".repeat(64) + "', impact, requester, questions, question_gaps, rules_digest, observation_run, proposed_at, NULL FROM remediation "
                + "WHERE operation_id = '" + id + "'")).contains("remediation_digest_ck");

        authority.operations.get(r.id()).conclude("APPLIED", cluster.now());
        service.advance();
        assertThat(denied(event.replace("', 3, ", "', 4, ") + "'CLOSED', 'VERIFIED', now(), '" + ledger.append(about(r)).eventId() + "')"))
                .contains("remediation_event_verified_ck");
        cluster.delete("uid-1");
        assertThat(conclude(r, Answer.DENIED)).isEqualTo(Conclusion.VERIFIED);
        assertThat(denied("UPDATE remediation SET closed_at = closed_at WHERE operation_id = '" + id + "'")).contains("can only be closed, once");
        assertThat(denied(event.replace("', 3, ", "', 5, ") + "'CLOSED', 'NOT_CHANGED', now(), '" + ledger.append(about(r)).eventId() + "')"))
                .contains("cannot go from CLOSED to CLOSED");
    }

    private LedgerEventDraft about(Remediation r) {
        return audit(new io.identivyr.evidence.Target("remediation", r.id().toString()), io.identivyr.evidence.Payload.empty(), cluster.now());
    }

    /** What the database answers to the core's user. */
    private static String denied(String sql) {
        try (var c = DB.app(); var s = c.createStatement()) {
            s.execute(sql);
        } catch (java.sql.SQLException e) {
            return e.getMessage();
        }
        throw new AssertionError("allowed: " + sql);
    }

    @Test
    void theLatestAreListedNewestFirst() {
        Remediation first = submitted();
        authority.operations.get(first.id()).state = "REJECTED";
        service.advance();
        cluster.pass(Duration.ofSeconds(5));
        Remediation second = propose();
        assertThat(service.latest(10)).extracting(Remediation::id).containsExactly(second.id(), first.id());
        assertThat(service.latest(1)).extracting(Remediation::id).containsExactly(second.id());
        assertThat(service.find(first.id())).contains(now(first));
    }

    // ------------------------------------------------------------------------------------------------------------

    private RemediableFindings finding(String bindingUid) {
        return key -> Optional.of(new RemediableFinding(key, "NOT_DECLARED", cluster.source, bindingUid, Set.of("ServiceAccount/ci/robot")));
    }

    private Remediation propose() {
        return service.propose(finding("uid-1"), FINDING, "person-1", Instant.MAX, this::audit);
    }

    private void refused(Reason reason, RemediableFindings findings) {
        assertThatThrownBy(() -> service.propose(findings, FINDING, "person-1", Instant.MAX, this::audit))
                .isInstanceOfSatisfying(RemediationRefused.class, e -> assertThat(e.reason()).isEqualTo(reason));
    }

    private LedgerEventDraft audit(io.identivyr.evidence.Target target, io.identivyr.evidence.Payload payload, Instant at) {
        return LedgerEventDraft.audit("admin.remediation.propose").occurredAt(at).actor(Actor.human("person-1")).correlationId("it")
                .provenance(new Provenance("identivyr-core", "admin-api")).target(target).outcome(Outcome.SUCCESS).payload(payload).build();
    }

    private Remediation submitted() {
        Remediation r = propose();
        service.advance();
        return now(r);
    }

    /** Submitted, and reported by the executor now. */
    private Remediation executed(String outcome) {
        Remediation r = submitted();
        authority.operations.get(r.id()).conclude(outcome, cluster.now());
        service.advance();
        assertThat(now(r).state()).isEqualTo(State.VERIFYING);
        return now(r);
    }

    private Remediation now(Remediation r) {
        return service.find(r.id()).orElseThrow();
    }

    /** What the ledger says about each of its steps, in order. */
    private static List<String> outcomes(Remediation r) {
        return List.of(DB.superuser("SELECT string_agg(l.outcome, ',' ORDER BY e.number) FROM identivyr.remediation_event e "
                + "JOIN identivyr.ledger_event l ON l.event_id = e.ledger_event_id WHERE e.operation_id = '" + r.id() + "'").split(","));
    }

    private static List<Answered> answers(Remediation r, Answer answer) {
        return r.permissions().questions().stream().map(q -> new Answered(answer, 1)).toList();
    }

    private void answer(Remediation r, Answer answer) {
        assertThat(service.reviewed(r.id(), answers(r, answer), cluster.now(), cluster.now(), VERIFIER)).isTrue();
    }

    /** After the margin: the verifier's answers, a new complete run, and the conclusion. */
    private Conclusion conclude(Remediation r, Answer answer) {
        cluster.pass(MARGIN);
        answer(r, answer);
        cluster.discover();
        service.advance();
        return now(r).last().conclusion();
    }
}
