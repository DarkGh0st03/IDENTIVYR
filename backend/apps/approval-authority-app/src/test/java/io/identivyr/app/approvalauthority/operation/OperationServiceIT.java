package io.identivyr.app.approvalauthority.operation;

import static io.identivyr.app.approvalauthority.support.Authority.APPROVER;
import static io.identivyr.app.approvalauthority.support.Authority.CLUSTER;
import static io.identivyr.app.approvalauthority.support.Authority.CORE;
import static io.identivyr.app.approvalauthority.support.Authority.EXECUTOR;
import static io.identivyr.app.approvalauthority.support.Authority.OTHER_CLUSTER;
import static io.identivyr.app.approvalauthority.support.Authority.OTHER_EXECUTOR;
import static io.identivyr.app.approvalauthority.support.Authority.REQUESTER;
import static io.identivyr.app.approvalauthority.support.Authority.SOURCE;
import static io.identivyr.app.approvalauthority.support.Authority.checkpoint;
import static io.identivyr.app.approvalauthority.support.Authority.operation;
import static io.identivyr.app.approvalauthority.support.Authority.verifiedLedger;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatCode;
import static org.assertj.core.api.Assertions.catchThrowableOfType;

import io.identivyr.app.approvalauthority.operation.OperationService.Checkpoint;
import io.identivyr.app.approvalauthority.operation.OperationService.Issued;
import io.identivyr.app.approvalauthority.operation.OperationService.Overview;
import io.identivyr.app.approvalauthority.operation.OperationView.State;
import io.identivyr.app.approvalauthority.operation.Refusal.Reason;
import io.identivyr.app.approvalauthority.support.Authority;
import io.identivyr.app.approvalauthority.support.AuthorityTestDatabase;
import io.identivyr.app.approvalauthority.support.MutableClock;
import io.identivyr.approval.AttemptOutcome;
import io.identivyr.approval.ExecutionGrant;
import io.identivyr.approval.RoleBindingDeletion;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Proxy;
import java.sql.Connection;
import java.sql.SQLException;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.Callable;
import java.util.concurrent.CyclicBarrier;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import javax.sql.DataSource;
import org.assertj.core.api.ThrowableAssert.ThrowingCallable;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.postgresql.ds.PGSimpleDataSource;
import org.springframework.dao.DataAccessResourceFailureException;

/** The authority's rules on its real database: who may decide, when a grant exists, races, and interruptions. */
class OperationServiceIT {

    private static final AuthorityTestDatabase DATABASE = AuthorityTestDatabase.shared();
    private static final DataSource DATA_SOURCE = dataSource(DATABASE.url());

    private final MutableClock clock = new MutableClock();
    private final OperationService service = Authority.service(DATA_SOURCE, Authority.properties(), clock);

    @BeforeEach
    void empty() {
        DATABASE.reset();
    }

    // --- The path of one operation ------------------------------------------------------------------------

    @Test
    void anApprovedOperationGivesASignedGrantForItsExecutorAndDocument() throws Exception {
        RoleBindingDeletion o = submitted();
        assertThat(state(o)).isEqualTo(State.AWAITING_REQUESTER);
        service.confirm(requester(), o.operationId(), o.digest());
        assertThat(state(o)).isEqualTo(State.PENDING_APPROVAL);
        service.approve(approver(), o.operationId(), o.digest());
        assertThat(state(o)).isEqualTo(State.APPROVED);

        UUID grantId = UUID.randomUUID();
        Issued issued = service.claim(EXECUTOR, o.operationId(), grantId);

        assertThat(issued.issued()).isTrue();
        assertThat(issued.document()).isEqualTo(o.canonicalBytes());
        ExecutionGrant grant = Authority.verifier(EXECUTOR, clock).verify(issued.grant(), RoleBindingDeletion.parse(issued.document()));
        assertThat(grant.grantId()).isEqualTo(grantId);
        assertThat(grant.approver()).isEqualTo(APPROVER);
        assertThat(grant.requester()).isEqualTo(REQUESTER);
        assertThat(grant.attempt()).isEqualTo(1);
        assertThat(Duration.between(grant.issuedAt(), grant.expiresAt())).isEqualTo(Duration.ofSeconds(60));
        assertThat(state(o)).isEqualTo(State.EXECUTING);

        service.report(EXECUTOR, o.operationId(), grantId, AttemptOutcome.APPLIED);
        assertThat(state(o)).isEqualTo(State.CONCLUDED);
        assertThat(service.work(EXECUTOR)).isEmpty();
        assertThat(verifiedLedger(DATABASE)).containsExactly("approval.operation.submitted", "approval.operation.confirmed",
                "approval.operation.approved", "approval.grant.issued", "approval.attempt.reported");
        assertThat(DATABASE.superuser("SELECT count(*) FROM approval.decision d JOIN approval.core_checkpoint c "
                + "ON c.sequence = d.core_sequence AND c.hash = d.core_hash")).isEqualTo("2");
    }

    /** The proof of who approved: the person who decided, not the one who asked, when they signed in, and what they saw. */
    @Test
    void theLedgerSaysWhoDecidedAndAboutWhat() throws Exception {
        RoleBindingDeletion o = submitted();
        Instant now = clock.instant();
        service.confirm(new Person(REQUESTER, "rita", now.minusSeconds(97), Instant.MAX), o.operationId(), o.digest());
        service.approve(new Person(APPROVER, "ada", now.minusSeconds(31), Instant.MAX), o.operationId(), o.digest());
        UUID grantId = UUID.randomUUID();
        service.claim(EXECUTOR, o.operationId(), grantId);
        service.revoke(new Person(APPROVER, "ada", now.minusSeconds(31), Instant.MAX), o.operationId(), o.digest());

        assertThat(DATABASE.superuser("SELECT string_agg(event_type || ' ' || actor_type || ' ' || actor_id || ' ' || (payload::json->>'digest'), chr(10) ORDER BY sequence) "
                + "FROM approval.ledger_event WHERE target_id = '" + o.operationId() + "' AND event_type <> 'approval.operation.submitted'").lines())
                .containsExactly("approval.operation.confirmed HUMAN " + REQUESTER + " " + o.digest(),
                        "approval.operation.approved HUMAN " + APPROVER + " " + o.digest(),
                        "approval.grant.issued SYSTEM " + EXECUTOR + " " + o.digest(),
                        "approval.operation.revoked HUMAN " + APPROVER + " " + o.digest());
        assertThat(DATABASE.superuser("SELECT string_agg(actor_id || ' ' || actor_name || ' ' || extract(epoch FROM decided_at - auth_time)::int, ',' ORDER BY auth_time, kind) "
                + "FROM approval.decision WHERE kind <> 'REVOKED'"))
                .matches(REQUESTER + " rita (97|98)," + APPROVER + " ada (31|32)");
    }

    // --- Submission --------------------------------------------------------------------------------------

    @Test
    void aSubmissionIsIdempotentAndItsContentIsFixed() throws Exception {
        RoleBindingDeletion o = operation(clock);
        Checkpoint c = checkpoint();
        assertThat(service.submit(CORE, o.operationId(), o.canonicalBytes(), "impact", c)).isTrue();
        assertThat(service.submit(CORE, o.operationId(), o.canonicalBytes(), "impact", c)).isFalse();

        RoleBindingDeletion changed = with(o, "kube-admin", o.requester());
        refused(Reason.CONFLICT, () -> submit(changed));
        assertThat(service.find(o.operationId()).orElseThrow().document()).isEqualTo(o);
        assertThat(verifiedLedger(DATABASE)).containsExactly("approval.operation.submitted");
    }

    @Test
    void aSubmissionThatIsNotExactlyAnOperationIsRefused() {
        RoleBindingDeletion o = operation(clock);
        refused(Reason.INVALID, () -> service.submit(CORE, o.operationId(), "{}".getBytes(), "", checkpoint()));
        refused(Reason.INVALID, () -> service.submit(CORE, UUID.randomUUID(), o.canonicalBytes(), "", checkpoint()));
        for (String impact : new String[] {null, "\u202Eabc", "tab\t", "x".repeat(OperationService.MAX_IMPACT + 1)}) {
            refused(Reason.INVALID, () -> service.submit(CORE, o.operationId(), o.canonicalBytes(), impact, checkpoint()));
        }
        assertThatCode(() -> service.submit(CORE, o.operationId(), o.canonicalBytes(), "~\n" + "x".repeat(OperationService.MAX_IMPACT - 2),
                checkpoint())).doesNotThrowAnyException();
    }

    @Test
    void onlyConfiguredClustersExecutorsAndNamespacesAreCovered() {
        Instant now = clock.instant();
        Duration day = Duration.ofHours(1);
        for (RoleBindingDeletion o : List.of(
                operation(now, "unknown", CLUSTER, EXECUTOR, "payments", "b", REQUESTER, day),
                operation(now, SOURCE, OTHER_CLUSTER, EXECUTOR, "payments", "b", REQUESTER, day),
                operation(now, SOURCE, CLUSTER, OTHER_EXECUTOR, "payments", "b", REQUESTER, day),
                operation(now, SOURCE, CLUSTER, EXECUTOR, "kube-system", "b", REQUESTER, day),
                operation(now, SOURCE, CLUSTER, EXECUTOR, "identivyr-system", "b", REQUESTER, day))) {
            refused(Reason.NOT_COVERED, () -> submit(o));
        }
    }

    @Test
    void aSubmissionMustEndWithinTheAllowedTime() {
        Instant now = clock.instant();
        refused(Reason.EXPIRED, () -> submit(operation(now.minusSeconds(60), SOURCE, CLUSTER, EXECUTOR, "p", "b", REQUESTER,
                Duration.ofSeconds(60))));
        refused(Reason.EXPIRED, () -> submit(operation(now.plusSeconds(60), SOURCE, CLUSTER, EXECUTOR, "p", "b", REQUESTER,
                Duration.ofHours(24))));
        submit(operation(now, SOURCE, CLUSTER, EXECUTOR, "p", "b", REQUESTER, Duration.ofHours(24)));
    }

    @Test
    void aHostileCoreCannotFillTheList() {
        for (int i = 0; i < 20; i++) {
            submitted();
        }
        refused(Reason.TOO_MANY_OPEN, this::submitted);
        // Decided and expired operations do not count.
        clock.advance(Duration.ofHours(9));
        submitted();
    }

    @Test
    void draftsThatExpireAtOnceCountForAnHour() {
        for (int i = 0; i < 20; i++) {
            submit(operation(clock.instant(), SOURCE, CLUSTER, EXECUTOR, "p", "b", REQUESTER, Duration.ofSeconds(3)));
            clock.advance(Duration.ofSeconds(4));
        }
        refused(Reason.TOO_MANY_OPEN, this::submitted);
        clock.advance(OperationService.MIN_PLACE.minusSeconds(95));
        refused(Reason.TOO_MANY_OPEN, this::submitted);
        clock.advance(Duration.ofSeconds(20));
        submitted();
    }

    @Test
    void manySubmissionsAtTheSameTimeRespectTheLimit() throws Exception {
        for (int i = 0; i < 18; i++) {
            submitted();
        }
        Checkpoint c = checkpoint();
        List<Object> results = together(8, () -> {
            RoleBindingDeletion o = operation(clock);
            return service.submit(CORE, o.operationId(), o.canonicalBytes(), "", c);
        });
        assertThat(results).filteredOn(Boolean.TRUE::equals).hasSize(2);
        assertThat(results).filteredOn(Reason.TOO_MANY_OPEN::equals).hasSize(6);
    }

    /** Whatever the core submits afterwards, what may still be executed or approved stays where a person finds it. */
    @Test
    void theCoreCannotHideAnOperationThatIsActive() {
        RoleBindingDeletion running = approved();
        UUID grant = UUID.randomUUID();
        service.claim(EXECUTOR, running.operationId(), grant);
        RoleBindingDeletion approved = approved();
        RoleBindingDeletion pending = submitted();
        service.confirm(requester(), pending.operationId(), pending.digest());
        RoleBindingDeletion rejected = submitted();
        service.confirm(requester(), rejected.operationId(), rejected.digest());
        service.reject(approver(), rejected.operationId(), rejected.digest());
        OperationService wide = Authority.service(DATA_SOURCE, Authority.properties(200), clock);
        for (int i = 0; i < 150; i++) {
            clock.advance(Duration.ofSeconds(1));
            RoleBindingDeletion o = operation(clock);
            wide.submit(CORE, o.operationId(), o.canonicalBytes(), "", checkpoint());
        }

        Overview overview = wide.overview();
        assertThat(ids(overview.active())).containsExactly(approved.operationId(), running.operationId(), pending.operationId());
        assertThat(overview.drafts()).hasSize(150);
        assertThat(ids(overview.past())).containsExactly(rejected.operationId());

        // An attempt without an outcome stays among them when its approval is over; drafts nobody confirmed leave no trace here.
        clock.advance(Duration.ofHours(9));
        overview = wide.overview();
        assertThat(ids(overview.active())).containsExactly(running.operationId());
        assertThat(overview.drafts()).isEmpty();
        assertThat(ids(overview.past())).containsExactlyInAnyOrder(approved.operationId(), pending.operationId(), rejected.operationId());

        // Nor does it leave them when the executor cannot say what became of it: the deletion may have happened.
        service.report(EXECUTOR, running.operationId(), grant, AttemptOutcome.UNKNOWN);
        assertThat(ids(wide.overview().active())).containsExactly(running.operationId());
        assertThat(ids(wide.overview().past())).doesNotContain(running.operationId());
    }

    private static List<UUID> ids(List<OperationView> views) {
        return views.stream().map(v -> v.document().operationId()).toList();
    }

    /** Every decision writes the last checkpoint in the ledger: the largest one accepted must not make that impossible. */
    @Test
    void theLargestCheckpointStopsNoDecision() throws Exception {
        byte[] hash = new byte[32];
        refused(Reason.INVALID, () -> new Checkpoint(Checkpoint.MAX_SEQUENCE + 1, hash));
        RoleBindingDeletion approved = approved();
        RoleBindingDeletion rejected = submitted();
        RoleBindingDeletion other = submitted();
        service.recordCheckpoint(CORE, new Checkpoint(Checkpoint.MAX_SEQUENCE, hash));

        service.revoke(approver(), approved.operationId(), approved.digest());
        for (RoleBindingDeletion o : List.of(rejected, other)) {
            service.confirm(requester(), o.operationId(), o.digest());
        }
        service.reject(approver(), rejected.operationId(), rejected.digest());
        service.approve(approver(), other.operationId(), other.digest());
        refused(Reason.CHECKPOINT_REWOUND, () -> service.recordCheckpoint(CORE, checkpoint()));

        assertThat(state(approved)).isEqualTo(State.REVOKED);
        assertThat(state(other)).isEqualTo(State.APPROVED);
        assertThat(verifiedLedger(DATABASE)).endsWith("approval.operation.revoked", "approval.operation.confirmed",
                "approval.operation.confirmed", "approval.operation.rejected", "approval.operation.approved", "approval.checkpoint.rejected");
    }

    @Test
    void theCoresLedgerOnlyGoesForward() throws Exception {
        Checkpoint first = checkpoint();
        Checkpoint second = checkpoint();
        service.recordCheckpoint(CORE, second);
        service.recordCheckpoint(CORE, second);
        byte[] other = second.hash().clone();
        other[31] = 1;
        refused(Reason.CHECKPOINT_REWOUND, () -> service.recordCheckpoint(CORE, first));
        refused(Reason.CHECKPOINT_REWOUND, () -> service.recordCheckpoint(CORE, new Checkpoint(second.sequence(), other)));
        RoleBindingDeletion o = operation(clock);
        refused(Reason.CHECKPOINT_REWOUND, () -> service.submit(CORE, o.operationId(), o.canonicalBytes(), "", first));
        assertThat(service.find(o.operationId())).isEmpty();
        assertThat(verifiedLedger(DATABASE)).containsOnly("approval.checkpoint.rejected").hasSize(3);
        assertThat(DATABASE.superuser("SELECT count(*) FROM approval.core_checkpoint")).isEqualTo("1");
        refused(Reason.INVALID, () -> new Checkpoint(0, new byte[32]));
        refused(Reason.INVALID, () -> new Checkpoint(1, new byte[31]));
        refused(Reason.INVALID, () -> new Checkpoint(1, null));
    }

    // --- Decisions --------------------------------------------------------------------------------------

    @Test
    void onlyTheNamedRequesterConfirmsAndWithdraws() throws Exception {
        RoleBindingDeletion o = submitted();
        refused(Reason.NOT_THE_REQUESTER, () -> service.confirm(approver(), o.operationId(), o.digest()));
        refused(Reason.NOT_THE_REQUESTER, () -> service.withdraw(approver(), o.operationId(), o.digest()));
        assertThat(state(o)).isEqualTo(State.AWAITING_REQUESTER);
        assertThat(verifiedLedger(DATABASE)).containsExactly("approval.operation.submitted", "approval.decision.denied",
                "approval.decision.denied");
        service.withdraw(requester(), o.operationId(), o.digest());
        assertThat(state(o)).isEqualTo(State.WITHDRAWN);
        refused(Reason.WRONG_STATE, () -> service.confirm(requester(), o.operationId(), o.digest()));

        RoleBindingDeletion pending = confirmed();
        service.withdraw(requester(), pending.operationId(), pending.digest());
        refused(Reason.WRONG_STATE, () -> service.approve(approver(), pending.operationId(), pending.digest()));
    }

    @Test
    void theRequesterNeverApproves() throws Exception {
        RoleBindingDeletion o = confirmed();
        refused(Reason.SELF_APPROVAL, () -> service.approve(requester(), o.operationId(), o.digest()));
        assertThat(state(o)).isEqualTo(State.PENDING_APPROVAL);
        refused(Reason.WRONG_STATE, () -> service.claim(EXECUTOR, o.operationId(), UUID.randomUUID()));
        assertThat(verifiedLedger(DATABASE)).last().isEqualTo("approval.decision.denied");
    }

    @Test
    void anotherAccountOfTheRequesterIsNotASecondPerson() {
        Person again = person(Authority.REQUESTER_AGAIN, "requester2");
        RoleBindingDeletion o = confirmed();
        refused(Reason.SELF_APPROVAL, () -> service.approve(again, o.operationId(), o.digest()));
        assertThat(state(o)).isEqualTo(State.PENDING_APPROVAL);
        service.reject(again, o.operationId(), o.digest());

        // It is not the requester either.
        RoleBindingDeletion other = submitted();
        refused(Reason.NOT_THE_REQUESTER, () -> service.confirm(again, other.operationId(), other.digest()));
    }

    @Test
    void anAccountThatNobodyDeclaredNeitherApprovesNorIsApproved() throws Exception {
        Person unknown = person(Authority.UNDECLARED, "unknown");
        RoleBindingDeletion o = confirmed();
        refused(Reason.UNDECLARED_ACCOUNT, () -> service.approve(unknown, o.operationId(), o.digest()));
        assertThat(state(o)).isEqualTo(State.PENDING_APPROVAL);
        assertThat(verifiedLedger(DATABASE)).last().isEqualTo("approval.decision.denied");
        service.approve(approver(), o.operationId(), o.digest());

        Instant now = clock.instant();
        RoleBindingDeletion theirs = operation(now, SOURCE, CLUSTER, EXECUTOR, "payments", "undeclared", Authority.UNDECLARED, Duration.ofHours(1));
        submit(theirs);
        service.confirm(unknown, theirs.operationId(), theirs.digest());
        refused(Reason.UNDECLARED_ACCOUNT, () -> service.approve(approver(), theirs.operationId(), theirs.digest()));
        service.reject(approver(), theirs.operationId(), theirs.digest());
    }

    @Test
    void anApprovalGivesNoGrantOnceAnAccountIsNoLongerDeclared() {
        RoleBindingDeletion o = approved();
        var p = Authority.properties();
        for (String left : List.of(REQUESTER, APPROVER)) {
            var changed = Authority.service(DATA_SOURCE, new AuthorityProperties(p.identity(), p.signingKeyId(), p.signingKeyFile(), p.targets(),
                    null, null, null, null, 2, 20, List.of(java.util.Set.of(left))), clock);
            refused(Reason.UNDECLARED_ACCOUNT, () -> changed.claim(EXECUTOR, o.operationId(), UUID.randomUUID()));
        }
        service.claim(EXECUTOR, o.operationId(), UUID.randomUUID());
    }

    /** What the executor does just before it deletes: it asks again for the grant that it holds. */
    @Test
    void aGrantAlreadyIssuedIsNotGivenAgainOnceAnAccountIsNoLongerDeclared() {
        RoleBindingDeletion o = approved();
        UUID grant = UUID.randomUUID();
        service.claim(EXECUTOR, o.operationId(), grant);
        var p = Authority.properties();
        var changed = Authority.service(DATA_SOURCE, new AuthorityProperties(p.identity(), p.signingKeyId(), p.signingKeyFile(), p.targets(),
                null, null, null, null, 2, 20, List.of(java.util.Set.of(REQUESTER))), clock);
        refused(Reason.UNDECLARED_ACCOUNT, () -> changed.claim(EXECUTOR, o.operationId(), grant));
    }

    @Test
    void anAccountRecognisedAfterTheApprovalStopsTheGrants() {
        RoleBindingDeletion o = approved();
        var p = Authority.properties();
        var informed = Authority.service(DATA_SOURCE, new AuthorityProperties(p.identity(), p.signingKeyId(), p.signingKeyFile(), p.targets(),
                null, null, null, null, 2, 20, List.of(java.util.Set.of(REQUESTER, APPROVER))), clock);
        refused(Reason.SELF_APPROVAL, () -> informed.claim(EXECUTOR, o.operationId(), UUID.randomUUID()));
        service.claim(EXECUTOR, o.operationId(), UUID.randomUUID());
    }

    /** Whoever writes the requester as the approver, bypassing every trigger, gets no grant. */
    @Test
    void noGrantIsIssuedWhenTheApproverIsTheRequester() throws Exception {
        for (String self : List.of(REQUESTER, Authority.REQUESTER_AGAIN)) {
            RoleBindingDeletion o = approved();
            DATABASE.superuser("SET session_replication_role = replica; UPDATE approval.decision SET actor_id = '" + self
                    + "' WHERE kind = 'APPROVED' AND operation_id = '" + o.operationId() + "'");
            refused(Reason.SELF_APPROVAL, () -> service.claim(EXECUTOR, o.operationId(), UUID.randomUUID()));
            assertThat(DATABASE.superuser("SELECT count(*) FROM approval.attempt WHERE operation_id = '" + o.operationId() + "'"))
                    .isEqualTo("0");
        }
    }

    /** The state says approved and the decisions do not, as whoever writes the database can arrange: no grant. */
    @ParameterizedTest
    @ValueSource(strings = {"DELETE FROM approval.decision WHERE kind = 'CONFIRMED'", "DELETE FROM approval.decision WHERE kind = 'APPROVED'",
        "UPDATE approval.decision SET actor_id = 'someone-else' WHERE kind = 'CONFIRMED'",
        "INSERT INTO approval.decision SELECT operation_id, 'REVOKED', actor_id, actor_name, auth_time, digest, core_sequence, core_hash, decided_at "
                + "FROM approval.decision WHERE kind = 'APPROVED'",
        "UPDATE approval.decision SET kind = 'REJECTED' WHERE kind = 'APPROVED'"})
    void noGrantIsIssuedWhenTheDecisionsDoNotApprove(String change) {
        RoleBindingDeletion o = approved();
        DATABASE.superuser("SET session_replication_role = replica; " + change);
        refused(Reason.WRONG_STATE, () -> service.claim(EXECUTOR, o.operationId(), UUID.randomUUID()));
        assertThat(DATABASE.superuser("SELECT count(*) FROM approval.attempt")).isEqualTo("0");
    }

    @Test
    void nothingIsApprovedBeforeItsRequesterConfirms() {
        RoleBindingDeletion o = submitted();
        refused(Reason.WRONG_STATE, () -> service.approve(approver(), o.operationId(), o.digest()));
        refused(Reason.WRONG_STATE, () -> service.reject(approver(), o.operationId(), o.digest()));
        refused(Reason.WRONG_STATE, () -> service.revoke(approver(), o.operationId(), o.digest()));
    }

    @Test
    void aDecisionIsAboutTheContentThePersonSaw() {
        RoleBindingDeletion o = confirmed();
        refused(Reason.DIGEST_MISMATCH, () -> service.approve(approver(), o.operationId(), "0".repeat(64)));
        refused(Reason.NOT_FOUND, () -> service.approve(approver(), UUID.randomUUID(), o.digest()));
        assertThat(state(o)).isEqualTo(State.PENDING_APPROVAL);
    }

    @Test
    void aRejectionIsFinal() {
        RoleBindingDeletion o = confirmed();
        service.reject(approver(), o.operationId(), o.digest());
        assertThat(state(o)).isEqualTo(State.REJECTED);
        refused(Reason.WRONG_STATE, () -> service.approve(approver(), o.operationId(), o.digest()));
        refused(Reason.WRONG_STATE, () -> service.claim(EXECUTOR, o.operationId(), UUID.randomUUID()));
    }

    @Test
    void anExpiredOperationIsNeitherConfirmedNorApproved() {
        RoleBindingDeletion waiting = submitted();
        RoleBindingDeletion pending = confirmed();
        clock.advance(Duration.ofHours(8));
        assertThat(state(waiting)).isEqualTo(State.EXPIRED);
        assertThat(state(pending)).isEqualTo(State.EXPIRED);
        refused(Reason.EXPIRED, () -> service.confirm(requester(), waiting.operationId(), waiting.digest()));
        refused(Reason.EXPIRED, () -> service.approve(approver(), pending.operationId(), pending.digest()));
    }

    @Test
    void aDecisionThatTookTooLongIsNotRecorded() throws Exception {
        RoleBindingDeletion o = confirmed();
        Person late = new Person(APPROVER, "approver", clock.instant(), clock.instant());
        refused(Reason.UNVERIFIABLE, () -> service.approve(late, o.operationId(), o.digest()));
        refused(Reason.UNVERIFIABLE, () -> service.halt(late, true));
        assertThat(state(o)).isEqualTo(State.PENDING_APPROVAL);
        assertThat(service.halted()).isFalse();
        assertThat(verifiedLedger(DATABASE)).hasSize(2);
    }

    @Test
    void aConfigurationMadeStricterAppliesToWhatWasSubmittedBefore() {
        RoleBindingDeletion waiting = submitted();
        RoleBindingDeletion pending = confirmed();
        RoleBindingDeletion approved = approved();
        var p = Authority.properties();
        var stricter = Authority.service(DATA_SOURCE, new AuthorityProperties(p.identity(), p.signingKeyId(), p.signingKeyFile(), p.targets(),
                java.util.Set.of("payments"), null, null, null, 2, 20, p.people()), clock);
        refused(Reason.NOT_COVERED, () -> stricter.confirm(requester(), waiting.operationId(), waiting.digest()));
        refused(Reason.NOT_COVERED, () -> stricter.approve(approver(), pending.operationId(), pending.digest()));
        refused(Reason.NOT_COVERED, () -> stricter.claim(EXECUTOR, approved.operationId(), UUID.randomUUID()));
    }

    // --- Grants ----------------------------------------------------------------------------------------

    @Test
    void anotherExecutorSeesAndGetsNothing() {
        RoleBindingDeletion o = approved();
        assertThat(service.work(OTHER_EXECUTOR)).isEmpty();
        refused(Reason.NOT_FOUND, () -> service.claim(OTHER_EXECUTOR, o.operationId(), UUID.randomUUID()));
        UUID grant = UUID.randomUUID();
        service.claim(EXECUTOR, o.operationId(), grant);
        refused(Reason.NOT_FOUND, () -> service.report(OTHER_EXECUTOR, o.operationId(), grant, AttemptOutcome.APPLIED));
    }

    @Test
    void anApprovalExpires() {
        RoleBindingDeletion o = approved();
        clock.advance(Duration.ofMinutes(59).plusSeconds(30));
        Issued issued = service.claim(EXECUTOR, o.operationId(), UUID.randomUUID());
        // A grant never outlives the approval it comes from.
        Instant ends = service.find(o.operationId()).orElseThrow().approvalExpiresAt();
        assertThat(service.find(o.operationId()).orElseThrow().attempts().getFirst().expiresAt()).isBeforeOrEqualTo(ends);
        assertThat(issued.issued()).isTrue();

        RoleBindingDeletion other = approved();
        clock.advance(Duration.ofHours(1));
        assertThat(state(other)).isEqualTo(State.EXPIRED);
        assertThat(service.work(EXECUTOR)).extracting(v -> v.document().operationId()).containsExactly(o.operationId());
        refused(Reason.EXPIRED, () -> service.claim(EXECUTOR, other.operationId(), UUID.randomUUID()));
    }

    @Test
    void aRevokedApprovalGivesNoGrantAndTheOneIssuedCannotBeAskedAgain() {
        RoleBindingDeletion before = approved();
        service.revoke(approver(), before.operationId(), before.digest());
        assertThat(state(before)).isEqualTo(State.REVOKED);
        refused(Reason.WRONG_STATE, () -> service.claim(EXECUTOR, before.operationId(), UUID.randomUUID()));

        RoleBindingDeletion during = approved();
        UUID grant = UUID.randomUUID();
        service.claim(EXECUTOR, during.operationId(), grant);
        service.revoke(requester(), during.operationId(), during.digest());
        refused(Reason.WRONG_STATE, () -> service.claim(EXECUTOR, during.operationId(), grant));
        // What the executor did is still a fact to record.
        assertThat(service.work(EXECUTOR)).hasSize(1);
        service.report(EXECUTOR, during.operationId(), grant, AttemptOutcome.NOT_APPLIED);
        assertThat(state(during)).isEqualTo(State.REVOKED);
        assertThat(service.work(EXECUTOR)).isEmpty();
    }

    @Test
    void theHaltStopsEveryGrantUntilItIsLifted() throws Exception {
        RoleBindingDeletion o = approved();
        RoleBindingDeletion open = approved();
        UUID grant = UUID.randomUUID();
        service.claim(EXECUTOR, open.operationId(), grant);
        service.halt(requester(), true);
        service.halt(approver(), true);
        assertThat(service.halted()).isTrue();
        assertThat(service.work(EXECUTOR)).extracting(v -> v.document().operationId()).containsExactly(open.operationId());
        refused(Reason.HALTED, () -> service.claim(EXECUTOR, o.operationId(), UUID.randomUUID()));
        refused(Reason.HALTED, () -> service.claim(EXECUTOR, open.operationId(), grant));
        service.report(EXECUTOR, open.operationId(), grant, AttemptOutcome.NOT_APPLIED);
        service.halt(approver(), false);
        assertThat(service.claim(EXECUTOR, o.operationId(), UUID.randomUUID()).issued()).isTrue();
        assertThat(verifiedLedger(DATABASE)).containsOnlyOnce("approval.halt.set", "approval.halt.lifted");
    }

    @Test
    void aRepeatedClaimGivesTheSameGrantWhileItLasts() throws Exception {
        RoleBindingDeletion o = approved();
        UUID grant = UUID.randomUUID();
        Issued first = service.claim(EXECUTOR, o.operationId(), grant);
        Issued again = service.claim(EXECUTOR, o.operationId(), grant);
        assertThat(again.grant()).isEqualTo(first.grant());
        assertThat(again.issued()).isFalse();
        refused(Reason.ATTEMPT_OPEN, () -> service.claim(EXECUTOR, o.operationId(), UUID.randomUUID()));
        clock.advance(Duration.ofSeconds(60));
        refused(Reason.GRANT_ENDED, () -> service.claim(EXECUTOR, o.operationId(), grant));
        // Expiry alone never opens another attempt: only the executor knows what happened.
        refused(Reason.ATTEMPT_OPEN, () -> service.claim(EXECUTOR, o.operationId(), UUID.randomUUID()));
        assertThat(verifiedLedger(DATABASE)).containsOnlyOnce("approval.grant.issued");
    }

    @Test
    void attemptsAreLimitedAndNeedTheOutcomeOfTheOneBefore() {
        RoleBindingDeletion o = approved();
        UUID first = UUID.randomUUID();
        service.claim(EXECUTOR, o.operationId(), first);
        service.report(EXECUTOR, o.operationId(), first, AttemptOutcome.UNKNOWN);
        assertThat(state(o)).isEqualTo(State.EXECUTING);
        refused(Reason.GRANT_ENDED, () -> service.claim(EXECUTOR, o.operationId(), first));
        refused(Reason.ATTEMPT_OPEN, () -> service.claim(EXECUTOR, o.operationId(), UUID.randomUUID()));
        service.report(EXECUTOR, o.operationId(), first, AttemptOutcome.NOT_APPLIED);
        refused(Reason.GRANT_ENDED, () -> service.claim(EXECUTOR, o.operationId(), first));

        UUID second = UUID.randomUUID();
        service.claim(EXECUTOR, o.operationId(), second);
        assertThat(service.find(o.operationId()).orElseThrow().openAttempt().orElseThrow().number()).isEqualTo(2);
        service.report(EXECUTOR, o.operationId(), second, AttemptOutcome.NOT_APPLIED);
        assertThat(state(o)).isEqualTo(State.ATTEMPTS_EXHAUSTED);
        assertThat(service.work(EXECUTOR)).isEmpty();
        refused(Reason.ATTEMPTS_EXHAUSTED, () -> service.claim(EXECUTOR, o.operationId(), UUID.randomUUID()));
    }

    @Test
    void aGrantIdentifierIsUsedOnce() {
        RoleBindingDeletion a = approved();
        RoleBindingDeletion b = approved();
        UUID grant = UUID.randomUUID();
        service.claim(EXECUTOR, a.operationId(), grant);
        refused(Reason.CONFLICT, () -> service.claim(EXECUTOR, b.operationId(), grant));
        assertThat(service.find(b.operationId()).orElseThrow().attempts()).isEmpty();
    }

    @ParameterizedTest
    @EnumSource(AttemptOutcome.class)
    void onlyAnUnknownOutcomeCanChange(AttemptOutcome outcome) throws Exception {
        RoleBindingDeletion o = approved();
        UUID grant = UUID.randomUUID();
        refused(Reason.NOT_FOUND, () -> service.report(EXECUTOR, o.operationId(), grant, outcome));
        service.claim(EXECUTOR, o.operationId(), grant);
        service.report(EXECUTOR, o.operationId(), grant, outcome);
        service.report(EXECUTOR, o.operationId(), grant, outcome);
        assertThat(verifiedLedger(DATABASE)).containsOnlyOnce("approval.attempt.reported");
        assertThat(state(o)).isEqualTo(outcome.concludes() ? State.CONCLUDED
                : outcome == AttemptOutcome.UNKNOWN ? State.EXECUTING : State.APPROVED);
        for (AttemptOutcome other : AttemptOutcome.values()) {
            if (other != outcome && outcome != AttemptOutcome.UNKNOWN) {
                refused(Reason.OUTCOME_FINAL, () -> service.report(EXECUTOR, o.operationId(), grant, other));
            }
        }
        if (outcome.concludes()) {
            refused(Reason.WRONG_STATE, () -> service.claim(EXECUTOR, o.operationId(), UUID.randomUUID()));
            refused(Reason.WRONG_STATE, () -> service.revoke(approver(), o.operationId(), o.digest()));
        }
    }

    @Test
    void anUnknownOutcomeIsResolvedAfterRevocationToo() {
        RoleBindingDeletion o = approved();
        UUID grant = UUID.randomUUID();
        service.claim(EXECUTOR, o.operationId(), grant);
        service.report(EXECUTOR, o.operationId(), grant, AttemptOutcome.UNKNOWN);
        service.revoke(approver(), o.operationId(), o.digest());
        service.report(EXECUTOR, o.operationId(), grant, AttemptOutcome.FOUND_ABSENT);
        assertThat(state(o)).isEqualTo(State.CONCLUDED);
    }

    /** Whoever changes the stored operation, bypassing every trigger, gets no grant for it. */
    @Test
    void anOperationChangedInTheDatabaseGivesNoGrant() {
        RoleBindingDeletion o = approved();
        RoleBindingDeletion changed = with(o, "kube-admin", o.requester());
        String bytes = java.util.HexFormat.of().formatHex(changed.canonicalBytes());
        DATABASE.superuser("SET session_replication_role = replica; UPDATE approval.operation SET document = decode('" + bytes
                + "', 'hex'), digest = '" + changed.digest() + "'");
        // Consistent with itself, so the grant would name the new digest: the decisions still name the old one.
        refused(Reason.DIGEST_MISMATCH, () -> service.claim(EXECUTOR, o.operationId(), UUID.randomUUID()));
        DATABASE.superuser("SET session_replication_role = replica; ALTER TABLE approval.operation DROP CONSTRAINT operation_digest_ck; "
                + "UPDATE approval.operation SET digest = '" + o.digest() + "'");
        try {
            assertThat(catchThrowableOfType(DataAccessResourceFailureException.class,
                    () -> service.claim(EXECUTOR, o.operationId(), UUID.randomUUID()))).isNotNull();
        } finally {
            DATABASE.reset();
            DATABASE.superuser("ALTER TABLE approval.operation ADD CONSTRAINT operation_digest_ck CHECK (digest = encode(sha256(document), 'hex'))");
        }
    }

    // --- At the same time -------------------------------------------------------------------------------

    @Test
    void simultaneousClaimsGiveOneGrant() throws Exception {
        for (int round = 0; round < 15; round++) {
            RoleBindingDeletion o = approved();
            List<Object> results = together(4, () -> service.claim(EXECUTOR, o.operationId(), UUID.randomUUID()).grant());
            assertThat(results).filteredOn(r -> r instanceof String).hasSize(1);
            assertThat(results).filteredOn(r -> r == Reason.ATTEMPT_OPEN).hasSize(3);
            assertThat(service.find(o.operationId()).orElseThrow().attempts()).hasSize(1);
        }
    }

    @Test
    void simultaneousRepetitionsOfOneClaimGiveTheSameGrant() throws Exception {
        RoleBindingDeletion o = approved();
        UUID grant = UUID.randomUUID();
        List<Object> results = together(4, () -> service.claim(EXECUTOR, o.operationId(), grant).grant());
        assertThat(results).allMatch(String.class::isInstance);
        assertThat(java.util.Set.copyOf(results)).hasSize(1);
    }

    @Test
    void opposedDecisionsAtTheSameTimeLeaveOne() throws Exception {
        for (int round = 0; round < 10; round++) {
            RoleBindingDeletion o = confirmed();
            List<Object> results = together(List.of(
                    () -> done(() -> service.approve(approver(), o.operationId(), o.digest())),
                    () -> done(() -> service.reject(approver(), o.operationId(), o.digest())),
                    () -> done(() -> service.withdraw(requester(), o.operationId(), o.digest()))));
            assertThat(results).filteredOn("done"::equals).hasSize(1);
            assertThat(results).filteredOn(r -> r == Reason.WRONG_STATE).hasSize(2);
        }
        assertThat(verifiedLedger(DATABASE)).hasSize(30);
    }

    @Test
    void aClaimAndARevocationOrHaltAtTheSameTimeAreOrdered() throws Exception {
        for (int round = 0; round < 10; round++) {
            RoleBindingDeletion o = approved();
            boolean halt = round % 2 == 0;
            List<Object> results = together(List.of(
                    () -> service.claim(EXECUTOR, o.operationId(), UUID.randomUUID()).grant(),
                    () -> done(() -> {
                        if (halt) {
                            service.halt(approver(), true);
                        } else {
                            service.revoke(approver(), o.operationId(), o.digest());
                        }
                    })));
            assertThat(results.get(1)).isEqualTo("done");
            assertThat(results.get(0)).satisfiesAnyOf(r -> assertThat(r).isInstanceOf(String.class),
                    r -> assertThat(r).isIn(Reason.HALTED, Reason.WRONG_STATE));
            refused(halt ? Reason.HALTED : Reason.WRONG_STATE, () -> service.claim(EXECUTOR, o.operationId(), UUID.randomUUID()));
            service.halt(approver(), false);
        }
        verifiedLedger(DATABASE);
    }

    // --- Interruptions ----------------------------------------------------------------------------------

    /**
     * Every step is interrupted at each of its database calls in turn, the commit included, both before the call reaches
     * the server and after it was carried out without an answer. A new instance then repeats the step. Each decision and
     * each attempt must exist exactly once, and the ledger must agree.
     */
    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void anInterruptedStepIsNeitherLostNorDoubled(boolean carriedOut) throws Exception {
        int interruptions = 0;
        for (int at = 1; ; at++) {
            DATABASE.reset();
            RoleBindingDeletion o = operation(clock);
            Checkpoint c = checkpoint();
            UUID grant = UUID.randomUUID();
            List<Step> steps = List.of(
                    s -> s.submit(CORE, o.operationId(), o.canonicalBytes(), "", c),
                    s -> s.confirm(requester(), o.operationId(), o.digest()),
                    s -> s.approve(approver(), o.operationId(), o.digest()),
                    s -> s.claim(EXECUTOR, o.operationId(), grant),
                    s -> s.report(EXECUTOR, o.operationId(), grant, AttemptOutcome.APPLIED));
            int interrupted = 0;
            for (Step step : steps) {
                try {
                    step.on(Authority.service(interrupting(at, carriedOut), Authority.properties(), clock));
                } catch (DataAccessResourceFailureException e) {
                    interrupted++;
                    try {
                        step.on(service);
                    } catch (Refusal again) {
                        // The step had been committed: a decision cannot be repeated.
                        assertThat(carriedOut).isTrue();
                        assertThat(again.reason()).isEqualTo(Reason.WRONG_STATE);
                    }
                }
            }
            if (interrupted == 0) {
                break;
            }
            interruptions += interrupted;
            assertThat(state(o)).isEqualTo(State.CONCLUDED);
            assertThat(verifiedLedger(DATABASE)).containsExactly("approval.operation.submitted", "approval.operation.confirmed",
                    "approval.operation.approved", "approval.grant.issued", "approval.attempt.reported");
            assertThat(DATABASE.superuser("SELECT (SELECT count(*) FROM approval.decision), (SELECT count(*) FROM approval.attempt)"))
                    .isEqualTo("2|1");
        }
        assertThat(interruptions).isGreaterThan(30);
    }

    @Test
    void withoutItsDatabaseTheAuthorityDoesNothing() {
        OperationService down = Authority.service(dataSource("jdbc:postgresql://127.0.0.1:1/approval"), Authority.properties(), clock);
        RoleBindingDeletion o = operation(clock);
        for (ThrowingCallable call : List.<ThrowingCallable>of(
                () -> down.claim(EXECUTOR, o.operationId(), UUID.randomUUID()),
                () -> down.approve(approver(), o.operationId(), o.digest()),
                () -> down.work(EXECUTOR), down::halted)) {
            assertThat(catchThrowableOfType(DataAccessResourceFailureException.class, call)).hasMessageNotContaining("127.0.0.1");
        }
    }

    // --- Help ------------------------------------------------------------------------------------------

    private interface Step {
        void on(OperationService service);
    }

    private static DataSource dataSource(String url) {
        PGSimpleDataSource source = new PGSimpleDataSource();
        source.setURL(url);
        source.setUser("approval_app");
        source.setPassword(DATABASE.appPassword());
        return source;
    }

    /** A data source whose calls that reach the server are counted; the one numbered {@code at} fails. */
    private static DataSource interrupting(int at, boolean carriedOut) {
        int[] count = {0};
        return (DataSource) Proxy.newProxyInstance(OperationServiceIT.class.getClassLoader(), new Class<?>[] {DataSource.class},
                (p, method, args) -> interrupted(DATA_SOURCE.getConnection(), Connection.class, count, at, carriedOut));
    }

    private static Object interrupted(Object target, Class<?> type, int[] count, int at, boolean carriedOut) {
        return Proxy.newProxyInstance(OperationServiceIT.class.getClassLoader(), new Class<?>[] {type}, (p, method, args) -> {
            boolean counted = method.getName().startsWith("execute") || method.getName().equals("commit");
            boolean fails = counted && ++count[0] == at;
            if (fails && !carriedOut) {
                ((AutoCloseable) (target instanceof java.sql.Statement s ? s.getConnection() : target)).close();
                throw new SQLException("interrupted", "08006");
            }
            try {
                Object result = method.invoke(target, args);
                if (fails) {
                    ((AutoCloseable) (target instanceof java.sql.Statement s ? s.getConnection() : target)).close();
                    throw new SQLException("interrupted", "08006");
                }
                return result instanceof java.sql.PreparedStatement s
                        ? interrupted(s, java.sql.PreparedStatement.class, count, at, carriedOut) : result;
            } catch (InvocationTargetException e) {
                throw e.getCause();
            }
        });
    }

    private static Object done(Runnable action) {
        action.run();
        return "done";
    }

    private static List<Object> together(int n, Callable<Object> call) throws Exception {
        return together(java.util.Collections.nCopies(n, call));
    }

    /** Runs all at once; a refusal is given as its reason. */
    private static List<Object> together(List<Callable<Object>> calls) throws Exception {
        CyclicBarrier start = new CyclicBarrier(calls.size());
        try (var threads = Executors.newFixedThreadPool(calls.size())) {
            List<Future<Object>> futures = new ArrayList<>();
            for (Callable<Object> call : calls) {
                futures.add(threads.submit(() -> {
                    start.await();
                    try {
                        return call.call();
                    } catch (Refusal e) {
                        return e.reason();
                    }
                }));
            }
            List<Object> results = new ArrayList<>();
            for (Future<Object> f : futures) {
                results.add(f.get());
            }
            return results;
        }
    }

    private static void refused(Reason reason, ThrowingCallable call) {
        Refusal refusal = catchThrowableOfType(Refusal.class, call);
        assertThat(refusal).isNotNull();
        assertThat(refusal.reason()).isEqualTo(reason);
    }

    private static RoleBindingDeletion with(RoleBindingDeletion o, String name, String requester) {
        return new RoleBindingDeletion(o.operationId(), requester, o.executor(), o.finding(), o.source(), o.clusterUid(), o.namespace(), name,
                o.uid(), o.roleKind(), o.roleName(), o.serviceAccountNamespace(), o.serviceAccountName(), o.createdAt(), o.expiresAt());
    }

    private Person requester() {
        return person(REQUESTER, "requester");
    }

    private Person approver() {
        return person(APPROVER, "approver");
    }

    private Person person(String id, String name) {
        return new Person(id, name, clock.instant(), clock.instant().plusSeconds(10));
    }

    private State state(RoleBindingDeletion o) {
        return service.find(o.operationId()).orElseThrow().state(clock.instant());
    }

    private void submit(RoleBindingDeletion o) {
        service.submit(CORE, o.operationId(), o.canonicalBytes(), "", checkpoint());
    }

    private RoleBindingDeletion submitted() {
        RoleBindingDeletion o = operation(clock);
        submit(o);
        return o;
    }

    private RoleBindingDeletion confirmed() {
        RoleBindingDeletion o = submitted();
        service.confirm(requester(), o.operationId(), o.digest());
        return o;
    }

    private RoleBindingDeletion approved() {
        RoleBindingDeletion o = confirmed();
        service.approve(approver(), o.operationId(), o.digest());
        return o;
    }
}
