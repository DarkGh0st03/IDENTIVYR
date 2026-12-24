package io.identivyr.app.approvalauthority.operation;

import io.identivyr.app.approvalauthority.operation.OperationView.Attempt;
import io.identivyr.app.approvalauthority.operation.OperationView.Decision;
import io.identivyr.app.approvalauthority.operation.OperationView.DecisionKind;
import io.identivyr.app.approvalauthority.operation.OperationView.State;
import io.identivyr.app.approvalauthority.operation.Refusal.Reason;
import io.identivyr.app.approvalauthority.persistence.AuthorityLedger;
import io.identivyr.approval.AttemptOutcome;
import io.identivyr.approval.ExecutionGrant;
import io.identivyr.approval.GrantSigner;
import io.identivyr.approval.RoleBindingDeletion;
import io.identivyr.evidence.Actor;
import io.identivyr.evidence.LedgerEventDraft;
import io.identivyr.evidence.Outcome;
import io.identivyr.evidence.Payload;
import io.identivyr.evidence.Provenance;
import io.identivyr.evidence.Target;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.regex.Pattern;
import javax.sql.DataSource;
import org.springframework.dao.DataAccessResourceFailureException;

/**
 * Every rule of the Approval Authority (ADR-052): what may be submitted, who may decide, when a grant is issued.
 *
 * <p>Each change is one transaction that locks the operation, checks, writes, and appends its ledger event; it commits
 * completely or not at all, so a restart finds either the whole decision or none of it. Locks are always taken in the
 * same order: checkpoint, operation, control, ledger. The database checks the essential rules again
 * ({@code V2__approval.sql}).
 */
public final class OperationService {

    static final int MAX_IMPACT = 4000;
    public static final int LIST_LIMIT = 100;

    /** Printable ASCII and line breaks: text from the core cannot reorder or hide what is around it. */
    private static final Pattern IMPACT = Pattern.compile("[ -~\\n]{0," + MAX_IMPACT + "}");
    private static final long CHECKPOINT_LOCK = 0x4944564155434B50L;
    private static final long SUBMISSION_LOCK = 0x4944564155535542L;
    /** A draft takes its place for at least this time, so that drafts of a second cannot follow each other without end. */
    static final Duration MIN_PLACE = Duration.ofHours(1);

    private final DataSource dataSource;
    private final AuthorityProperties properties;
    private final GrantSigner signer;
    private final Clock clock;

    public OperationService(DataSource dataSource, AuthorityProperties properties, GrantSigner signer, Clock clock) {
        this.dataSource = dataSource;
        this.properties = properties;
        this.signer = signer;
        this.clock = clock;
    }

    /** Position and hash of the core's last ledger event. */
    public record Checkpoint(long sequence, byte[] hash) {

        /** The largest integer that a ledger event can hold: every decision records the last checkpoint in this ledger. */
        public static final long MAX_SEQUENCE = (1L << 53) - 1;

        public Checkpoint {
            if (sequence < 1 || sequence > MAX_SEQUENCE || hash == null || hash.length != 32) {
                throw new Refusal(Reason.INVALID);
            }
        }
    }

    /** A grant and the document it is for. {@code issued} is false when the same request is answered again. */
    public record Issued(String grant, byte[] document, boolean issued) {
    }

    // --- The core -------------------------------------------------------------------------------------------

    /**
     * Stores a draft. It gives no right: its requester has to confirm it here. Repeating the same submission changes
     * nothing.
     *
     * @return true if it is new
     */
    public boolean submit(String core, UUID id, byte[] document, String impact, Checkpoint checkpoint) {
        RoleBindingDeletion operation;
        try {
            operation = RoleBindingDeletion.parse(document);
        } catch (IllegalArgumentException e) {
            throw new Refusal(Reason.INVALID);
        }
        if (!operation.operationId().equals(id) || impact == null || !IMPACT.matcher(impact).matches()) {
            throw new Refusal(Reason.INVALID);
        }
        recordCheckpoint(core, checkpoint);
        return transaction(c -> {
            // One submission at a time: the limit below holds also for a core that sends many at once.
            lock(c, SUBMISSION_LOCK);
            Instant now = clock.instant();
            Optional<OperationView> existing = find(c, operation.operationId(), true);
            if (existing.isPresent()) {
                if (existing.get().digest().equals(operation.digest())) {
                    return false;
                }
                throw new Refusal(Reason.CONFLICT);
            }
            requireCovered(operation);
            if (!now.isBefore(operation.expiresAt()) || operation.expiresAt().isAfter(now.plus(properties.maxOperationLifetime()))) {
                throw new Refusal(Reason.EXPIRED);
            }
            try (PreparedStatement s = c.prepareStatement("SELECT count(*) FROM operation "
                    + "WHERE state IN ('AWAITING_REQUESTER', 'PENDING_APPROVAL') AND (expires_at > ? OR submitted_at > ?)")) {
                s.setObject(1, utc(now));
                s.setObject(2, utc(now.minus(MIN_PLACE)));
                if (one(s) >= properties.maxOpenOperations()) {
                    throw new Refusal(Reason.TOO_MANY_OPEN);
                }
            }
            try (PreparedStatement s = c.prepareStatement("INSERT INTO operation (operation_id, document, digest, requester, "
                    + "executor, expires_at, max_attempts, impact, submitted_at, state) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)")) {
                s.setObject(1, operation.operationId());
                s.setBytes(2, document);
                s.setString(3, operation.digest());
                s.setString(4, operation.requester());
                s.setString(5, operation.executor());
                s.setObject(6, utc(operation.expiresAt()));
                s.setInt(7, properties.maxAttempts());
                s.setString(8, impact);
                s.setObject(9, utc(now));
                s.setString(10, State.AWAITING_REQUESTER.name());
                s.executeUpdate();
            }
            append(c, "approval.operation.submitted", Actor.system(core), "service", operation.operationId(), Outcome.SUCCESS,
                    Payload.builder().put("digest", operation.digest()).put("coreSequence", checkpoint.sequence()));
            return true;
        });
    }

    /**
     * Records what the core says is the last event of its ledger. Only forward: a lower position, or another hash at the
     * last one, is refused and recorded in this ledger.
     */
    public void recordCheckpoint(String core, Checkpoint checkpoint) {
        boolean accepted = transaction(c -> {
            lock(c, CHECKPOINT_LOCK);
            Checkpoint last = lastCheckpoint(c).orElse(null);
            if (last != null && last.sequence() == checkpoint.sequence() && Arrays.equals(last.hash(), checkpoint.hash())) {
                return true;
            }
            if (last != null && last.sequence() >= checkpoint.sequence()) {
                append(c, "approval.checkpoint.rejected", Actor.system(core), "service", null, Outcome.DENIED, Payload.builder()
                        .put("coreSequence", checkpoint.sequence()).put("coreHash", hex(checkpoint.hash()))
                        .put("recordedSequence", last.sequence()).put("recordedHash", hex(last.hash())));
                return false;
            }
            try (PreparedStatement s = c.prepareStatement("INSERT INTO core_checkpoint (sequence, hash, recorded_at) VALUES (?, ?, ?)")) {
                s.setLong(1, checkpoint.sequence());
                s.setBytes(2, checkpoint.hash());
                s.setObject(3, utc(clock.instant()));
                s.executeUpdate();
            }
            return true;
        });
        if (!accepted) {
            throw new Refusal(Reason.CHECKPOINT_REWOUND);
        }
    }

    // --- People --------------------------------------------------------------------------------------------

    /** The requester confirms that this operation is theirs. */
    public void confirm(Person person, UUID id, String digest) {
        decide(person, id, digest, DecisionKind.CONFIRMED, State.PENDING_APPROVAL);
    }

    /** The requester takes the request back before it is approved. */
    public void withdraw(Person person, UUID id, String digest) {
        decide(person, id, digest, DecisionKind.WITHDRAWN, State.WITHDRAWN);
    }

    public void approve(Person person, UUID id, String digest) {
        decide(person, id, digest, DecisionKind.APPROVED, State.APPROVED);
    }

    public void reject(Person person, UUID id, String digest) {
        decide(person, id, digest, DecisionKind.REJECTED, State.REJECTED);
    }

    /** Ends an approval: no other grant. One already issued stays usable until it expires, at most 60 seconds. */
    public void revoke(Person person, UUID id, String digest) {
        decide(person, id, digest, DecisionKind.REVOKED, State.REVOKED);
    }

    private void decide(Person person, UUID id, String digest, DecisionKind kind, State next) {
        try {
            transaction(c -> {
                OperationView v = find(c, id, true).orElseThrow(() -> new Refusal(Reason.NOT_FOUND));
                Instant now = clock.instant();
                if (!v.digest().equals(digest)) {
                    throw new Refusal(Reason.DIGEST_MISMATCH);
                }
                boolean requester = person.id().equals(v.document().requester());
                if ((kind == DecisionKind.CONFIRMED || kind == DecisionKind.WITHDRAWN) && !requester) {
                    throw new Refusal(Reason.NOT_THE_REQUESTER);
                }
                if (kind == DecisionKind.APPROVED) {
                    requireTwoPeople(person.id(), v);
                }
                boolean allowed = switch (kind) {
                    case CONFIRMED -> v.stored() == State.AWAITING_REQUESTER;
                    case WITHDRAWN -> v.stored() == State.AWAITING_REQUESTER || v.stored() == State.PENDING_APPROVAL;
                    case APPROVED, REJECTED -> v.stored() == State.PENDING_APPROVAL;
                    case REVOKED -> v.stored() == State.APPROVED;
                };
                if (!allowed) {
                    throw new Refusal(Reason.WRONG_STATE);
                }
                Instant approvalEnds = null;
                if (kind == DecisionKind.CONFIRMED || kind == DecisionKind.APPROVED) {
                    requireCovered(v.document());
                    if (!now.isBefore(v.document().expiresAt())) {
                        throw new Refusal(Reason.EXPIRED);
                    }
                }
                if (kind == DecisionKind.APPROVED) {
                    approvalEnds = earliest(now.plus(properties.approvalValidity()), v.document().expiresAt());
                }
                Checkpoint core = lastCheckpoint(c).orElseThrow(() -> new Refusal(Reason.WRONG_STATE));
                try (PreparedStatement s = c.prepareStatement("INSERT INTO decision (operation_id, kind, actor_id, actor_name, "
                        + "auth_time, digest, core_sequence, core_hash, decided_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)")) {
                    s.setObject(1, id);
                    s.setString(2, kind.name());
                    s.setString(3, person.id());
                    s.setString(4, person.name());
                    s.setObject(5, utc(person.authenticatedAt()));
                    s.setString(6, v.digest());
                    s.setLong(7, core.sequence());
                    s.setBytes(8, core.hash());
                    s.setObject(9, utc(now));
                    s.executeUpdate();
                }
                move(c, id, next, approvalEnds);
                append(c, "approval.operation." + kind.name().toLowerCase(java.util.Locale.ROOT), Actor.human(person.id()), "web", id,
                        Outcome.SUCCESS, Payload.builder().put("digest", v.digest()).put("coreSequence", core.sequence())
                                .put("coreHash", hex(core.hash())));
                requireInTime(person);
                return null;
            });
        } catch (Refusal e) {
            if (Set.of(Reason.SELF_APPROVAL, Reason.UNDECLARED_ACCOUNT, Reason.NOT_THE_REQUESTER).contains(e.reason())) {
                recordDenied(person.id(), id, e.reason());
            }
            throw e;
        }
    }

    /** Stops or allows new grants, for every operation. */
    public void halt(Person person, boolean halted) {
        transaction(c -> {
            try (PreparedStatement s = c.prepareStatement(
                    "UPDATE control SET halted = ?, changed_by = ?, changed_at = ? WHERE id = 1 AND halted <> ?")) {
                s.setBoolean(1, halted);
                s.setString(2, person.id());
                s.setObject(3, utc(clock.instant()));
                s.setBoolean(4, halted);
                if (s.executeUpdate() == 0) {
                    return null;
                }
            }
            append(c, halted ? "approval.halt.set" : "approval.halt.lifted", Actor.human(person.id()), "web", null, Outcome.SUCCESS,
                    Payload.builder());
            requireInTime(person);
            return null;
        });
    }

    /** Records a refused decision. Losing this record changes no decision, so a failure is not reported. */
    public void recordDenied(String personId, UUID operation, Reason reason) {
        try {
            transaction(c -> {
                append(c, "approval.decision.denied", Actor.human(personId), "web", operation, Outcome.DENIED,
                        Payload.builder().put("reason", reason.code()));
                return null;
            });
        } catch (DataAccessResourceFailureException e) {
            // The decision was refused in any case.
        }
    }

    // --- The executor -------------------------------------------------------------------------------------

    /** Approved operations of this executor that wait for a grant, or for the outcome of an attempt. */
    public List<OperationView> work(String executor) {
        return transaction(c -> {
            Instant now = clock.instant();
            boolean halted = halted(c, false);
            List<OperationView> work = new ArrayList<>();
            try (PreparedStatement s = c.prepareStatement("SELECT operation_id FROM operation o WHERE executor = ? AND ("
                    + "state = 'APPROVED' AND approval_expires_at > ? OR EXISTS (SELECT 1 FROM attempt a WHERE "
                    + "a.operation_id = o.operation_id AND (a.outcome IS NULL OR a.outcome = 'UNKNOWN'))) "
                    + "ORDER BY submitted_at LIMIT " + LIST_LIMIT)) {
                s.setString(1, executor);
                s.setObject(2, utc(now));
                for (UUID id : ids(s)) {
                    OperationView v = find(c, id, false).orElseThrow();
                    State state = v.state(now);
                    if (state == State.EXECUTING || state == State.APPROVED && !halted) {
                        work.add(v);
                    }
                }
            }
            return work;
        });
    }

    /**
     * Issues the grant of one attempt, named by the executor. Asking again with the same name gives the same grant while
     * it lasts, so a lost answer costs nothing; another name is another attempt, and is refused while one is open.
     */
    public Issued claim(String executor, UUID id, UUID grantId) {
        return transaction(c -> {
            OperationView v = ofExecutor(c, executor, id);
            Instant now = clock.instant();
            if (halted(c, true)) {
                throw new Refusal(Reason.HALTED);
            }
            if (v.stored() != State.APPROVED) {
                throw new Refusal(Reason.WRONG_STATE);
            }
            if (v.decisions().stream().anyMatch(d -> !d.digest().equals(v.digest()))) {
                throw new Refusal(Reason.DIGEST_MISMATCH);
            }
            if (!approvedByItsDecisions(v)) {
                throw new Refusal(Reason.WRONG_STATE);
            }
            requireCovered(v.document());
            // Again: the declared people may have changed after the approval.
            requireTwoPeople(approver(v), v);
            Optional<Attempt> open = v.openAttempt();
            if (open.isPresent()) {
                Attempt a = open.get();
                if (!a.grantId().equals(grantId)) {
                    throw new Refusal(Reason.ATTEMPT_OPEN);
                }
                if (a.outcome().isPresent() || !now.isBefore(a.expiresAt())) {
                    throw new Refusal(Reason.GRANT_ENDED);
                }
                return new Issued(sign(v, a), v.document().canonicalBytes(), false);
            }
            if (v.attempts().stream().anyMatch(a -> a.grantId().equals(grantId))) {
                throw new Refusal(Reason.GRANT_ENDED);
            }
            if (v.attempts().size() >= v.maxAttempts()) {
                throw new Refusal(Reason.ATTEMPTS_EXHAUSTED);
            }
            Instant issuedAt = now.truncatedTo(ChronoUnit.SECONDS);
            Instant expiresAt = earliest(issuedAt.plus(properties.grantLifetime()), v.approvalExpiresAt()).truncatedTo(ChronoUnit.SECONDS);
            if (!now.isBefore(expiresAt)) {
                throw new Refusal(Reason.EXPIRED);
            }
            Attempt a = new Attempt(v.attempts().size() + 1, grantId, issuedAt, expiresAt, Optional.empty(), Optional.empty());
            // Signed before it is stored: a key that fails leaves no attempt behind.
            String grant = sign(v, a);
            try (PreparedStatement s = c.prepareStatement(
                    "INSERT INTO attempt (operation_id, number, grant_id, issued_at, expires_at) VALUES (?, ?, ?, ?, ?) ON CONFLICT (grant_id) DO NOTHING")) {
                s.setObject(1, id);
                s.setInt(2, a.number());
                s.setObject(3, grantId);
                s.setObject(4, utc(issuedAt));
                s.setObject(5, utc(expiresAt));
                if (s.executeUpdate() == 0) {
                    throw new Refusal(Reason.CONFLICT);
                }
            }
            append(c, "approval.grant.issued", Actor.system(executor), "service", id, Outcome.SUCCESS, Payload.builder()
                    .put("grantId", grantId.toString()).put("attempt", a.number()).put("digest", v.digest())
                    .put("expiresAt", expiresAt.toString()));
            return new Issued(grant, v.document().canonicalBytes(), true);
        });
    }

    /** The executor says how an attempt ended. Accepted after expiry and revocation too: it is a fact, not a request. */
    public void report(String executor, UUID id, UUID grantId, AttemptOutcome outcome) {
        transaction(c -> {
            OperationView v = ofExecutor(c, executor, id);
            Attempt a = v.attempts().stream().filter(x -> x.grantId().equals(grantId)).findFirst()
                    .orElseThrow(() -> new Refusal(Reason.NOT_FOUND));
            if (a.outcome().isPresent()) {
                if (a.outcome().get() == outcome) {
                    return null;
                }
                if (!outcome.mayReplace(a.outcome().get())) {
                    throw new Refusal(Reason.OUTCOME_FINAL);
                }
            }
            try (PreparedStatement s = c.prepareStatement("UPDATE attempt SET outcome = ?, reported_at = ? WHERE grant_id = ?")) {
                s.setString(1, outcome.name());
                s.setObject(2, utc(clock.instant()));
                s.setObject(3, grantId);
                s.executeUpdate();
            }
            if (outcome.concludes()) {
                move(c, id, State.CONCLUDED, v.approvalExpiresAt());
            }
            append(c, "approval.attempt.reported", Actor.system(executor), "service", id, Outcome.SUCCESS, Payload.builder()
                    .put("grantId", grantId.toString()).put("attempt", a.number()).put("outcome", outcome.name()));
            return null;
        });
    }

    // --- Reading -----------------------------------------------------------------------------------------

    public Optional<OperationView> find(UUID id) {
        return transaction(c -> find(c, id, false));
    }

    /**
     * What the authority's own page lists.
     *
     * @param active approved, being executed, or waiting for an approval: always all of them, whatever the core submits
     * @param drafts what the core submitted and nobody confirmed, all of them: there are at most {@code maxOpenOperations}
     * @param past the last {@value #LIST_LIMIT} on which a person decided something. A draft that ends unconfirmed is not here
     */
    public record Overview(List<OperationView> active, List<OperationView> drafts, List<OperationView> past) {
    }

    private static final String ACTIVE = "(o.state = 'APPROVED' AND o.approval_expires_at > ? OR o.state = 'PENDING_APPROVAL' "
            + "AND o.expires_at > ? OR EXISTS (SELECT 1 FROM attempt a WHERE a.operation_id = o.operation_id "
            + "AND (a.outcome IS NULL OR a.outcome = 'UNKNOWN')))";

    public Overview overview() {
        return transaction(c -> {
            Instant now = clock.instant();
            return new Overview(
                    list(c, now, "SELECT o.operation_id FROM operation o WHERE " + ACTIVE
                            + " ORDER BY o.state = 'PENDING_APPROVAL', o.submitted_at DESC", 2),
                    list(c, now, "SELECT operation_id FROM operation WHERE state = 'AWAITING_REQUESTER' AND expires_at > ? "
                            + "ORDER BY submitted_at DESC", 1),
                    list(c, now, "SELECT o.operation_id FROM operation o WHERE NOT " + ACTIVE + " AND EXISTS (SELECT 1 FROM decision d "
                            + "WHERE d.operation_id = o.operation_id) ORDER BY o.submitted_at DESC LIMIT " + LIST_LIMIT, 2));
        });
    }

    private static List<OperationView> list(Connection c, Instant now, String sql, int times) throws SQLException {
        List<OperationView> views = new ArrayList<>();
        try (PreparedStatement s = c.prepareStatement(sql)) {
            for (int i = 1; i <= times; i++) {
                s.setObject(i, utc(now));
            }
            for (UUID id : ids(s)) {
                views.add(find(c, id, false).orElseThrow());
            }
        }
        return views;
    }

    public boolean halted() {
        return transaction(c -> halted(c, false));
    }

    /** The number of attempts for each outcome reported so far; {@code NONE} while the executor has said nothing. */
    public Map<String, Long> attemptsByOutcome() {
        return transaction(c -> {
            Map<String, Long> attempts = new HashMap<>();
            try (PreparedStatement s = c.prepareStatement("SELECT coalesce(outcome, 'NONE'), count(*) FROM attempt GROUP BY 1");
                    ResultSet row = s.executeQuery()) {
                while (row.next()) {
                    attempts.put(row.getString(1), row.getLong(2));
                }
            }
            return attempts;
        });
    }

    // --- Rules and statements ----------------------------------------------------------------------------

    /** The authority's own configuration, checked at every step: a change of it applies to what is already approved. */
    private void requireCovered(RoleBindingDeletion o) {
        boolean covered = properties.targets().stream().anyMatch(t -> t.source().equals(o.source())
                && t.clusterUid().equals(o.clusterUid()) && t.executor().equals(o.executor()));
        if (!covered || properties.protectedNamespaces().contains(o.namespace())) {
            throw new Refusal(Reason.NOT_COVERED);
        }
    }

    private void requireInTime(Person person) {
        if (!clock.instant().isBefore(person.decideBefore())) {
            throw new Refusal(Reason.UNVERIFIABLE);
        }
    }

    private String sign(OperationView v, Attempt a) {
        return signer.sign(new ExecutionGrant(a.grantId(), properties.identity(), v.document().executor(), v.document().operationId(),
                v.document().digest(), v.document().requester(), approver(v), a.number(), a.issuedAt(), a.expiresAt()));
    }

    /** The state alone is not enough for a grant: the decisions have to say the same. */
    private static boolean approvedByItsDecisions(OperationView v) {
        return v.decisions().stream().anyMatch(d -> d.kind() == DecisionKind.CONFIRMED && d.actorId().equals(v.document().requester()))
                && v.decisions().stream().anyMatch(d -> d.kind() == DecisionKind.APPROVED)
                && v.decisions().stream().allMatch(d -> d.kind() == DecisionKind.CONFIRMED || d.kind() == DecisionKind.APPROVED);
    }

    private static String approver(OperationView v) {
        return v.decisions().stream().filter(d -> d.kind() == DecisionKind.APPROVED).map(Decision::actorId).findFirst().orElseThrow();
    }

    /** Why this account cannot approve this operation, whatever its state; empty if it is another declared person's. */
    public Optional<Reason> cannotApprove(String account, OperationView v) {
        return properties.cannotApprove(account, v.document().requester());
    }

    private void requireTwoPeople(String approver, OperationView v) {
        cannotApprove(approver, v).ifPresent(reason -> {
            throw new Refusal(reason);
        });
    }

    /** Another executor's operation does not exist, as far as this one is told. */
    private static OperationView ofExecutor(Connection c, String executor, UUID id) throws SQLException {
        return find(c, id, true).filter(v -> v.document().executor().equals(executor)).orElseThrow(() -> new Refusal(Reason.NOT_FOUND));
    }

    private static Optional<OperationView> find(Connection c, UUID id, boolean lock) throws SQLException {
        try (PreparedStatement s = c.prepareStatement("SELECT document, digest, impact, state, submitted_at, approval_expires_at, "
                + "max_attempts FROM operation WHERE operation_id = ?" + (lock ? " FOR UPDATE" : ""))) {
            s.setObject(1, id);
            try (ResultSet row = s.executeQuery()) {
                if (!row.next()) {
                    return Optional.empty();
                }
                RoleBindingDeletion document = RoleBindingDeletion.parse(row.getBytes(1));
                if (!document.digest().equals(row.getString(2)) || !document.operationId().equals(id)) {
                    throw new SQLException("the stored operation is not consistent", "XX001");
                }
                return Optional.of(new OperationView(document, row.getString(2), row.getString(3), State.valueOf(row.getString(4)),
                        time(row, 5), time(row, 6), row.getInt(7), decisions(c, id), attempts(c, id)));
            }
        }
    }

    private static List<Decision> decisions(Connection c, UUID id) throws SQLException {
        List<Decision> decisions = new ArrayList<>();
        try (PreparedStatement s = c.prepareStatement(
                "SELECT kind, actor_id, actor_name, digest, decided_at FROM decision WHERE operation_id = ? ORDER BY decided_at")) {
            s.setObject(1, id);
            try (ResultSet row = s.executeQuery()) {
                while (row.next()) {
                    decisions.add(new Decision(DecisionKind.valueOf(row.getString(1)), row.getString(2), row.getString(3), row.getString(4),
                            time(row, 5)));
                }
            }
        }
        return List.copyOf(decisions);
    }

    private static List<Attempt> attempts(Connection c, UUID id) throws SQLException {
        List<Attempt> attempts = new ArrayList<>();
        try (PreparedStatement s = c.prepareStatement(
                "SELECT number, grant_id, issued_at, expires_at, outcome, reported_at FROM attempt WHERE operation_id = ? ORDER BY number")) {
            s.setObject(1, id);
            try (ResultSet row = s.executeQuery()) {
                while (row.next()) {
                    attempts.add(new Attempt(row.getInt(1), row.getObject(2, UUID.class), time(row, 3), time(row, 4),
                            Optional.ofNullable(row.getString(5)).map(AttemptOutcome::valueOf), Optional.ofNullable(time(row, 6))));
                }
            }
        }
        return List.copyOf(attempts);
    }

    private static void move(Connection c, UUID id, State state, Instant approvalExpiresAt) throws SQLException {
        try (PreparedStatement s = c.prepareStatement("UPDATE operation SET state = ?, "
                + "approval_expires_at = coalesce(approval_expires_at, ?) WHERE operation_id = ?")) {
            s.setString(1, state.name());
            s.setObject(2, approvalExpiresAt == null ? null : utc(approvalExpiresAt), java.sql.Types.TIMESTAMP_WITH_TIMEZONE);
            s.setObject(3, id);
            s.executeUpdate();
        }
    }

    /** With {@code lock}, a halt waits for this transaction and the next claim waits for the halt. */
    private static boolean halted(Connection c, boolean lock) throws SQLException {
        try (PreparedStatement s = c.prepareStatement("SELECT halted FROM control WHERE id = 1" + (lock ? " FOR SHARE" : ""));
                ResultSet row = s.executeQuery()) {
            return !row.next() || row.getBoolean(1);
        }
    }

    private static Optional<Checkpoint> lastCheckpoint(Connection c) throws SQLException {
        try (PreparedStatement s = c.prepareStatement("SELECT sequence, hash FROM core_checkpoint ORDER BY sequence DESC LIMIT 1");
                ResultSet row = s.executeQuery()) {
            return row.next() ? Optional.of(new Checkpoint(row.getLong(1), row.getBytes(2))) : Optional.empty();
        }
    }

    private void append(Connection c, String type, Actor actor, String channel, UUID operation, Outcome outcome, Payload.Builder payload)
            throws SQLException {
        AuthorityLedger.append(c, LedgerEventDraft.audit(type).occurredAt(clock.instant()).actor(actor)
                .correlationId(UUID.randomUUID().toString()).provenance(new Provenance("approval-authority", channel))
                .target(operation == null ? null : new Target("operation", operation.toString())).outcome(outcome)
                .payload(payload.build()).build());
    }

    private static void lock(Connection c, long key) throws SQLException {
        try (PreparedStatement s = c.prepareStatement("SELECT pg_advisory_xact_lock(?)")) {
            s.setLong(1, key);
            s.execute();
        }
    }

    private static List<UUID> ids(PreparedStatement s) throws SQLException {
        List<UUID> ids = new ArrayList<>();
        try (ResultSet row = s.executeQuery()) {
            while (row.next()) {
                ids.add(row.getObject(1, UUID.class));
            }
        }
        return ids;
    }

    private static long one(PreparedStatement s) throws SQLException {
        try (ResultSet row = s.executeQuery()) {
            row.next();
            return row.getLong(1);
        }
    }

    private static Instant earliest(Instant a, Instant b) {
        return a.isBefore(b) ? a : b;
    }

    private static OffsetDateTime utc(Instant instant) {
        return OffsetDateTime.ofInstant(instant.truncatedTo(ChronoUnit.MICROS), ZoneOffset.UTC);
    }

    private static Instant time(ResultSet row, int column) throws SQLException {
        OffsetDateTime value = row.getObject(column, OffsetDateTime.class);
        return value == null ? null : value.toInstant();
    }

    private static String hex(byte[] bytes) {
        return HexFormat.of().formatHex(bytes);
    }

    private interface Work<T> {
        T in(Connection c) throws SQLException;
    }

    /** One transaction. Any failure rolls it back; a database failure is reported as unavailable, without its details. */
    private <T> T transaction(Work<T> work) {
        try (Connection c = dataSource.getConnection()) {
            c.setAutoCommit(false);
            try {
                T result = work.in(c);
                c.commit();
                return result;
            } catch (SQLException | RuntimeException e) {
                try {
                    c.rollback();
                } catch (SQLException rollback) {
                    e.addSuppressed(rollback);
                }
                throw e;
            }
        } catch (SQLException e) {
            throw new DataAccessResourceFailureException("the authority's database refused or failed (SQL state " + e.getSQLState() + ")", e);
        }
    }
}
