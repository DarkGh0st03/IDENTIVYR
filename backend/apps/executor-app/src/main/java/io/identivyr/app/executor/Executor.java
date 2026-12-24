package io.identivyr.app.executor;

import io.identivyr.app.executor.authority.ApprovalAuthority;
import io.identivyr.app.executor.authority.ApprovalAuthority.Denied;
import io.identivyr.app.executor.authority.ApprovalAuthority.Granted;
import io.identivyr.app.executor.authority.ApprovalAuthority.UnavailableException;
import io.identivyr.app.executor.authority.ApprovalAuthority.Work;
import io.identivyr.app.executor.kubernetes.KubernetesTarget;
import io.identivyr.app.executor.kubernetes.KubernetesTarget.Deletion;
import io.identivyr.app.executor.kubernetes.KubernetesTarget.Found;
import io.identivyr.app.executor.kubernetes.KubernetesTarget.UnreadableException;
import io.identivyr.approval.AttemptOutcome;
import io.identivyr.approval.ExecutionGrant;
import io.identivyr.approval.GrantRejectedException;
import io.identivyr.approval.GrantVerifier;
import io.identivyr.approval.RoleBindingDeletion;
import io.identivyr.remediation.ExecutionLedger;
import io.identivyr.remediation.ExecutionLedger.Entry;
import io.identivyr.remediation.ExecutionState;
import io.identivyr.remediation.PreconditionCheck;
import io.identivyr.remediation.PreconditionCheck.Holds;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Optional;
import java.util.UUID;
import java.util.function.BooleanSupplier;
import java.util.function.Consumer;

/**
 * Carries out approved deletions (M4-B, ADR-053). One {@link #pass}:
 *
 * <ol>
 *   <li>settles what an earlier run left open, by observing the cluster and never by repeating the deletion;
 *   <li>reports every outcome the Approval Authority has not acknowledged;
 *   <li>if nothing is left open and nothing is halted, asks for a grant for each waiting operation and carries it out.
 * </ol>
 *
 * <p>The order inside an attempt is what makes it safe: verify the grant, record it as used, read the target and
 * compare, record {@code APPLYING}, ask the authority and check again that the grant still holds, delete with
 * preconditions, record what the cluster's answer proves. Whatever is not proven is {@code UNKNOWN}.
 */
public final class Executor {

    /** How a pass ended, with its exit status. */
    public enum Result {
        /** Nothing is left to do or to report. */
        DONE(0),
        /** An attempt is still unknown: nothing new was started. */
        UNSETTLED(3),
        /** The authority could not be reached, or refused a report or sent a grant that does not verify. */
        AUTHORITY(4),
        /** The local halt is in force: nothing new was started. */
        HALTED(6);

        private final int status;

        Result(int status) {
            this.status = status;
        }

        public int status() {
            return status;
        }
    }

    private final ExecutionLedger ledger;
    private final ApprovalAuthority authority;
    private final KubernetesTarget target;
    private final GrantVerifier verifier;
    private final TargetRules rules;
    private final BooleanSupplier halted;
    private final int maxAttempts;
    private final Duration quietPeriod;
    private final Clock clock;
    private final Consumer<Duration> pause;
    private final Consumer<String> log;

    /**
     * @param halted the local halt; anything but a certain "no" must answer true
     * @param quietPeriod how long after an uncertain deletion the binding must still be there before it is taken as
     *     not deleted: the request may still be on its way, or in progress at the API server
     * @param pause waits
     * @param log receives operation and grant identifiers, states and fixed codes only
     */
    public Executor(ExecutionLedger ledger, ApprovalAuthority authority, KubernetesTarget target, GrantVerifier verifier,
            TargetRules rules, BooleanSupplier halted, int maxAttempts, Duration quietPeriod, Clock clock, Consumer<Duration> pause,
            Consumer<String> log) {
        this.ledger = ledger;
        this.authority = authority;
        this.target = target;
        this.verifier = verifier;
        this.rules = rules;
        this.halted = halted;
        this.maxAttempts = maxAttempts;
        this.quietPeriod = quietPeriod;
        this.clock = clock;
        this.pause = pause;
        this.log = log;
    }

    public Result pass() {
        for (Entry entry : ledger.unsettled()) {
            settle(entry);
        }
        try {
            boolean refused = !report();
            if (!ledger.unsettled().isEmpty()) {
                return Result.UNSETTLED;
            }
            for (Work work : authority.work()) {
                if (halted.getAsBoolean()) {
                    log.accept("halted: nothing new is started");
                    return Result.HALTED;
                }
                refused |= !take(work);
                refused |= !report();
                if (!ledger.unsettled().isEmpty()) {
                    return Result.UNSETTLED;
                }
            }
            return refused ? Result.AUTHORITY : Result.DONE;
        } catch (UnavailableException e) {
            log.accept("approval authority: " + e.getMessage());
            return Result.AUTHORITY;
        }
    }

    /** An attempt that an earlier run, or an uncertain answer, left open. Only observes. */
    private void settle(Entry open) {
        Entry entry = open;
        if (entry.state() != ExecutionState.UNKNOWN) {
            entry = move(entry, entry.state().afterRestart());
        }
        // Before observing: a reading that began within the quiet period may be older than its end.
        Instant start = clock.instant();
        ExecutionState settled = observe(entry.operation()).map(PreconditionCheck::settleUnknown).orElse(ExecutionState.UNKNOWN);
        if (settled == ExecutionState.UNKNOWN) {
            return;
        }
        if (settled == ExecutionState.NOT_APPLIED && start.isBefore(entry.changedAt().plus(quietPeriod))) {
            log.accept(name(entry) + " the binding is still there; too early to conclude");
            return;
        }
        move(entry, settled);
    }

    /** For an attempt that is known to have changed nothing. */
    private static ExecutionState unchanged(PreconditionCheck.Result observed) {
        return switch (observed) {
            case Holds h -> ExecutionState.NOT_APPLIED;
            case PreconditionCheck.Absent a -> ExecutionState.FOUND_ABSENT;
            case PreconditionCheck.Changed c -> ExecutionState.PRECONDITION_CHANGED;
        };
    }

    /** The target now, compared with what was approved; empty if it cannot be read. */
    private Optional<PreconditionCheck.Result> observe(RoleBindingDeletion operation) {
        try {
            String cluster = target.clusterUid();
            return Optional.of(evaluate(operation, cluster, read(operation, cluster)));
        } catch (UnreadableException e) {
            log.accept("operation " + operation.operationId() + ": target not readable: " + e.getMessage());
            return Optional.empty();
        }
    }

    /** @return false if the authority refused a report: a person must look at it */
    private boolean report() throws UnavailableException {
        boolean accepted = true;
        for (Entry entry : ledger.unreported()) {
            AttemptOutcome outcome = entry.state().outcome().orElseThrow();
            Optional<String> refusal = authority.report(entry.operation().operationId(), entry.grantId(), outcome);
            if (refusal.isEmpty()) {
                ledger.acknowledged(entry.grantId(), entry.state());
            } else {
                log.accept(name(entry) + " report of " + outcome + " refused: " + refusal.get());
                accepted = false;
            }
        }
        return accepted;
    }

    /** @return false if the authority sent something that cannot be used */
    private boolean take(Work work) throws UnavailableException {
        UUID operationId = work.operationId();
        if (work.open().isPresent()) {
            ApprovalAuthority.Open open = work.open().get();
            if (ledger.used(open.grantId())) {
                return true; // Ours, and reported above, or left to a person.
            }
            if (open.unknown()) {
                // Only this executor reports UNKNOWN: its ledger has lost the attempt, so it can say nothing about it.
                log.accept("operation " + operationId + ": attempt " + open.grantId() + " is missing from the ledger");
                return false;
            }
            return ask(work, open.grantId(), true);
        }
        Optional<Entry> known = ledger.find(operationId);
        ExecutionState.Next next = ExecutionState.next(known.map(Entry::state), known.map(Entry::attempts).orElse(0), maxAttempts);
        if (next != ExecutionState.Next.ATTEMPT) {
            log.accept("operation " + operationId + ": no attempt, " + next);
            return false;
        }
        return ask(work, UUID.randomUUID(), false);
    }

    /**
     * @param issued whether the authority had already issued this grant. The ledger does not know it, but a ledger that
     *     was lost or restored would not know either that it was used
     */
    private boolean ask(Work work, UUID grantId, boolean issued) throws UnavailableException {
        UUID operationId = work.operationId();
        switch (authority.grant(operationId, grantId)) {
            case Granted granted -> {
                return attempt(operationId, grantId, granted, issued);
            }
            case Denied denied -> {
                log.accept("operation " + operationId + ": no grant: " + denied.code());
                // Ended, revoked, no longer covered: the authority never gives this grant again, and still waits for its outcome.
                if (issued && !denied.halted()) {
                    return settleUnrecorded(work, grantId);
                }
                return true;
            }
        }
    }

    /**
     * A grant that was issued and is refused now, and that the ledger does not know. Usually an earlier run stopped
     * before recording it, so it was never used. But a ledger that was lost or restored knows nothing of a grant that was, so
     * this too is settled by observing. When the grant was used is unknown: the quiet period is waited out here.
     */
    private boolean settleUnrecorded(Work work, UUID grantId) throws UnavailableException {
        String name = "operation " + work.operationId() + " (" + grantId + "): ";
        RoleBindingDeletion operation;
        try {
            operation = RoleBindingDeletion.parse(work.document().getBytes(StandardCharsets.UTF_8));
        } catch (IllegalArgumentException e) {
            log.accept(name + "document refused");
            return false;
        }
        if (!operation.operationId().equals(work.operationId()) || !rules.allows(operation)) {
            log.accept(name + "a grant that is over and not in the ledger, for a target that is not observed");
            return false;
        }
        ExecutionState settled = observe(operation).map(PreconditionCheck::settleUnknown).orElse(ExecutionState.UNKNOWN);
        if (settled == ExecutionState.NOT_APPLIED) {
            log.accept(name + "a grant that is over and not in the ledger; observing again after the quiet period");
            pause.accept(quietPeriod);
            settled = observe(operation).map(PreconditionCheck::settleUnknown).orElse(ExecutionState.UNKNOWN);
        }
        log.accept(name + "not in the ledger, observed: " + settled);
        // UNKNOWN is not reported: the attempt stays open, and the next run observes again.
        return settled != ExecutionState.UNKNOWN
                && authority.report(work.operationId(), grantId, settled.outcome().orElseThrow()).isEmpty();
    }

    private boolean attempt(UUID operationId, UUID grantId, Granted granted, boolean issued) {
        RoleBindingDeletion operation;
        ExecutionGrant grant;
        try {
            operation = RoleBindingDeletion.parse(granted.document().getBytes(StandardCharsets.UTF_8));
            grant = verifier.verify(granted.token(), operation);
        } catch (IllegalArgumentException e) {
            log.accept("operation " + operationId + ": document refused");
            return false;
        } catch (GrantRejectedException e) {
            log.accept("operation " + operationId + ": grant refused: " + e.reason());
            return false;
        }
        if (!grant.operationId().equals(operationId) || !grant.grantId().equals(grantId)) {
            log.accept("operation " + operationId + ": the grant is not the one asked for");
            return false;
        }
        Entry entry;
        try {
            if (!rules.allows(operation)) {
                log.accept(name(ledger.refuse(grant, operation)) + " REFUSED: protected or not covered");
                return true;
            }
            entry = ledger.claim(grant, operation);
        } catch (IllegalStateException e) {
            log.accept("operation " + operationId + ": grant not usable: " + e.getMessage());
            return false;
        }
        carryOut(entry, granted.token(), issued);
        return true;
    }

    /** From a recorded grant to the end of its attempt. */
    private void carryOut(Entry claimed, String token, boolean issued) {
        RoleBindingDeletion operation = claimed.operation();
        Holds holds;
        try {
            String cluster = target.clusterUid();
            Optional<Found> found = read(operation, cluster);
            switch (evaluate(operation, cluster, found)) {
                case PreconditionCheck.Absent a -> {
                    move(claimed, ExecutionState.FOUND_ABSENT);
                    return;
                }
                case PreconditionCheck.Changed c -> {
                    log.accept(name(claimed) + " changed: " + c.differences());
                    // "Changed by others, not by me" can be said only of a grant that was certainly not used before.
                    move(claimed, issued ? PreconditionCheck.settleUnknown(c) : ExecutionState.PRECONDITION_CHANGED);
                    return;
                }
                case Holds h -> holds = h;
            }
            if (found.orElseThrow().held()) {
                log.accept(name(claimed) + " the binding is held by a finalizer");
                move(claimed, unchanged(ExecutionState.REFUSED, issued));
                return;
            }
        } catch (UnreadableException e) {
            log.accept(name(claimed) + " target not readable: " + e.getMessage());
            move(claimed, ExecutionState.UNKNOWN);
            return;
        }
        Entry applying = move(claimed, ExecutionState.APPLYING);
        // Last look at what may have changed while reading and recording: nothing has been sent yet.
        if (!confirmed(applying, token) || !mayStillAct(applying, token)) {
            move(applying, unchanged(ExecutionState.NOT_APPLIED, issued));
            return;
        }
        // The same again once connected. The ledger answers on the session that holds the lock: if that is lost, another
        // executor may have settled this attempt.
        Deletion deletion = target.delete(operation.namespace(), operation.name(), holds.uid(), holds.resourceVersion(),
                () -> mayStillAct(applying, token) && ledger.find(operation.operationId()).equals(Optional.of(applying)));
        log.accept(name(claimed) + " deletion " + deletion);
        move(applying, switch (deletion) {
            case ACKNOWLEDGED -> ExecutionState.APPLIED;
            case REFUSED -> observe(operation).map(o -> issued ? PreconditionCheck.settleUnknown(o) : unchanged(o))
                    .map(s -> unchanged(s, issued)).orElse(ExecutionState.UNKNOWN);
            case UNCERTAIN -> ExecutionState.UNKNOWN;
        });
    }

    /**
     * What this run may say of an attempt it changed nothing in. With a grant {@code issued} before, a deletion that an
     * earlier run sent may still be on its way: that the binding is there is then no proof until the quiet period is over.
     */
    private static ExecutionState unchanged(ExecutionState state, boolean issued) {
        return issued && (state == ExecutionState.NOT_APPLIED || state == ExecutionState.REFUSED) ? ExecutionState.UNKNOWN : state;
    }

    /** Asks for the same grant again: the authority refuses it after a revocation or a halt. No answer counts as a refusal. */
    private boolean confirmed(Entry entry, String token) {
        String answer;
        try {
            switch (authority.grant(entry.operation().operationId(), entry.grantId())) {
                case Granted granted when granted.token().equals(token) -> {
                    return true;
                }
                case Granted granted -> answer = "another grant";
                case Denied denied -> answer = denied.code();
            }
        } catch (UnavailableException e) {
            answer = e.getMessage();
        }
        log.accept(name(entry) + " grant not confirmed: " + answer);
        return false;
    }

    private boolean mayStillAct(Entry entry, String token) {
        try {
            verifier.verify(token, entry.operation());
        } catch (GrantRejectedException e) {
            log.accept(name(entry) + " grant no longer valid: " + e.reason());
            return false;
        }
        return !halted.getAsBoolean();
    }

    private Optional<Found> read(RoleBindingDeletion operation, String cluster) throws UnreadableException {
        return target.read(cluster, operation.namespace(), operation.name());
    }

    private static PreconditionCheck.Result evaluate(RoleBindingDeletion operation, String cluster, Optional<Found> found) {
        return PreconditionCheck.evaluate(operation, cluster, found.map(Found::binding));
    }

    private Entry move(Entry entry, ExecutionState to) {
        Entry moved = ledger.move(entry.operation().operationId(), entry.grantId(), entry.state(), to);
        log.accept(name(moved) + " " + to);
        return moved;
    }

    private static String name(Entry entry) {
        return "operation " + entry.operation().operationId() + " attempt " + entry.attempts() + " (" + entry.grantId() + "):";
    }
}
