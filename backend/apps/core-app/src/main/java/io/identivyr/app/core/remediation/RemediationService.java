package io.identivyr.app.core.remediation;

import io.identivyr.app.core.persistence.JdbcLedger;
import io.identivyr.app.core.persistence.LedgerComparisons;
import io.identivyr.app.core.remediation.AuthorityClient.Attempt;
import io.identivyr.app.core.remediation.AuthorityClient.Checkpoint;
import io.identivyr.app.core.remediation.AuthorityClient.RefusedException;
import io.identivyr.app.core.remediation.AuthorityClient.Status;
import io.identivyr.app.core.remediation.AuthorityClient.UnavailableException;
import io.identivyr.app.core.remediation.ClusterObservation.After;
import io.identivyr.app.core.remediation.ClusterObservation.Current;
import io.identivyr.app.core.remediation.JdbcRemediationStore.Step;
import io.identivyr.app.core.remediation.RemediableFindings.RemediableFinding;
import io.identivyr.app.core.remediation.Remediation.AccessReview;
import io.identivyr.app.core.remediation.Remediation.Answered;
import io.identivyr.app.core.remediation.Remediation.Conclusion;
import io.identivyr.app.core.remediation.Remediation.Event;
import io.identivyr.app.core.remediation.Remediation.Reported;
import io.identivyr.app.core.remediation.Remediation.State;
import io.identivyr.app.core.remediation.RemediationRefused.Reason;
import io.identivyr.approval.RoleBindingDeletion;
import io.identivyr.evidence.Actor;
import io.identivyr.evidence.LedgerEvent;
import io.identivyr.evidence.LedgerEventDraft;
import io.identivyr.evidence.LedgerHead;
import io.identivyr.evidence.Outcome;
import io.identivyr.evidence.Payload;
import io.identivyr.evidence.Provenance;
import io.identivyr.evidence.Target;
import io.identivyr.remediation.AccessQuestion;
import io.identivyr.remediation.NamespaceReading;
import io.identivyr.remediation.ObservedRoleBinding;
import io.identivyr.remediation.ObservedRoleBinding.Subject;
import io.identivyr.remediation.RolePermissions;
import io.identivyr.remediation.RolePermissions.Answer;
import io.identivyr.remediation.RolePermissions.Gap;
import io.identivyr.remediation.RolePermissions.Rule;
import io.identivyr.remediation.VerificationResult;
import io.identivyr.remediation.VerificationResult.Condition;
import io.identivyr.remediation.VerificationResult.Evidence;
import java.time.Clock;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.TreeSet;
import java.util.UUID;
import java.util.function.Function;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * The course of a remediation (ADR-054). A person proposes; everything after that is {@link #advance}, which takes each open
 * remediation from the database, asks what has changed, and records at most one step. It keeps nothing that matters in
 * memory, so it goes on after a restart from wherever it was, and every request it sends can be repeated.
 */
public final class RemediationService {

    static final String TARGET = "remediation";
    private static final Logger LOG = LoggerFactory.getLogger(RemediationService.class);
    private static final Provenance PROVENANCE = new Provenance("identivyr-core", "remediation");
    private static final Actor CORE = Actor.system("identivyr-core");

    private final RemediationProperties properties;
    private final JdbcRemediationStore store;
    private final JdbcLedger ledger;
    private final LedgerComparisons comparisons;
    private final ClusterObservation observation;
    private final AuthorityClient authority;
    private final ResidualAccess residual;
    private final Clock clock;
    /** The last ledger position that the authority has acknowledged. After a restart it is sent again. */
    private long acknowledged;
    /** Runs already found insufficient, not to read them again at every turn. */
    private final Map<UUID, UUID> insufficient = new HashMap<>();

    RemediationService(RemediationProperties properties, JdbcRemediationStore store, JdbcLedger ledger, LedgerComparisons comparisons,
            ClusterObservation observation, AuthorityClient authority, ResidualAccess residual, Clock clock) {
        this.properties = properties;
        this.store = store;
        this.ledger = ledger;
        this.comparisons = comparisons;
        this.observation = observation;
        this.authority = authority;
        this.residual = residual;
        this.clock = clock;
    }

    // --- Proposal ---------------------------------------------------------------------------------------------

    /**
     * Proposes to delete the binding of an open finding. The document says what the read plane observed; nothing in it
     * comes from the request but the finding's key.
     *
     * @param audit the audit event of the request, given what is proposed and when
     * @param deadline until when the authorization of the request holds
     * @throws RemediationRefused if it cannot be proposed; nothing is stored
     */
    public Remediation propose(RemediableFindings findings, String findingKey, String requester, Instant deadline, Audit audit) {
        RemediableFinding finding = findings.open(findingKey).orElseThrow(() -> new RemediationRefused(Reason.NO_REMEDIABLE_FINDING));
        RemediationProperties.Source source = properties.source(finding.source())
                .orElseThrow(() -> new RemediationRefused(Reason.SOURCE_NOT_CONFIGURED));
        Current current = observation.current(finding.source(), finding.bindingUid())
                .orElseThrow(() -> new RemediationRefused(Reason.BINDING_NOT_CURRENT));
        ObservedRoleBinding binding = current.binding();
        if (current.declaredSubjects() != 1 || binding.subjects().size() != 1 || !isServiceAccount(binding.subjects().getFirst())) {
            throw new RemediationRefused(Reason.NOT_ONE_SERVICE_ACCOUNT);
        }
        Subject account = binding.subjects().getFirst();
        if (!finding.subjects().equals(Set.of(account.kind() + "/" + account.namespace() + "/" + account.name()))) {
            throw new RemediationRefused(Reason.FINDING_OUTDATED);
        }
        Instant now = clock.instant().truncatedTo(ChronoUnit.MICROS);
        Instant created = now.truncatedTo(ChronoUnit.SECONDS);
        RoleBindingDeletion document;
        try {
            document = new RoleBindingDeletion(UUID.randomUUID(), requester, source.executor(), finding.key(), finding.source(),
                    binding.clusterUid(), binding.namespace(), binding.name(), binding.uid(), role(binding.roleKind()), binding.roleName(),
                    account.namespace(), account.name(), created, created.plus(properties.operationLifetime()));
        } catch (IllegalArgumentException e) {
            throw new RemediationRefused(Reason.NOT_EXPRESSIBLE);
        }
        RolePermissions permissions = current.rules().map(RolePermissions::of).orElseGet(RolePermissions::unknown);
        LedgerEventDraft event = audit.of(new Target(TARGET, document.operationId().toString()), Payload.builder()
                .put("digest", document.digest()).put("finding", finding.key()).put("source", finding.source())
                .put("cluster", document.clusterUid()).put("namespace", document.namespace()).put("binding", document.name())
                .put("bindingUid", document.uid()).put("observationRun", current.run().toString()).build(), now);
        store.create(document, finding.condition(), impact(document, permissions), permissions,
                current.rules().map(ClusterObservation::digest).orElse(null), current.run(), event, deadline, clock)
                .orElseThrow(() -> new RemediationRefused(Reason.ALREADY_OPEN));
        return store.find(document.operationId()).orElseThrow();
    }

    /** Makes the audit event of a proposal. */
    @FunctionalInterface
    public interface Audit {
        LedgerEventDraft of(Target target, Payload payload, Instant at);
    }

    private static boolean isServiceAccount(Subject s) {
        return s.kind().equals("ServiceAccount") && s.apiGroup().isEmpty();
    }

    private static RoleBindingDeletion.RoleKind role(String kind) {
        for (RoleBindingDeletion.RoleKind k : RoleBindingDeletion.RoleKind.values()) {
            if (k.kubernetes().equals(kind)) {
                return k;
            }
        }
        throw new IllegalArgumentException("not a role kind");
    }

    /** For the approver, who sees it marked as indicative. Printable ASCII, because the document's names are. */
    private static String impact(RoleBindingDeletion d, RolePermissions permissions) {
        StringBuilder text = new StringBuilder("Deleting this RoleBinding takes from ServiceAccount " + d.serviceAccountNamespace() + "/"
                + d.serviceAccountName() + " what " + d.roleKind().kubernetes() + " " + d.roleName() + " gives it in namespace "
                + d.namespace() + ", unless another binding gives the same.");
        if (permissions.gaps().contains(Gap.RULES_UNKNOWN)) {
            return text.append("\nThe rules of the role were not completely observed.").toString();
        }
        text.append("\nPermissions observed: ").append(permissions.questions().size())
                .append(permissions.gaps().isEmpty() ? "." : ", and others that cannot be listed.");
        int shown = 0;
        for (AccessQuestion q : permissions.questions()) {
            String line = "\n- " + q.verb() + " " + q.resource() + (q.subresource().isEmpty() ? "" : "/" + q.subresource())
                    + (q.apiGroup().isEmpty() ? "" : " in " + q.apiGroup()) + (q.name().isEmpty() ? "" : ", only " + q.name());
            if (text.length() + line.length() > 3900) {
                text.append("\n- and ").append(permissions.questions().size() - shown).append(" more");
                break;
            }
            text.append(line);
            shown++;
        }
        return text.toString();
    }

    // --- Reading ----------------------------------------------------------------------------------------------

    public Optional<Remediation> find(UUID operation) {
        return store.find(operation);
    }

    public List<Remediation> latest(int limit) {
        return store.latest(limit);
    }

    // --- The course -------------------------------------------------------------------------------------------

    /**
     * Looks once at every open remediation, then sends the ledger position to the authority if it has moved because of
     * them. One that fails does not stop the others.
     *
     * @return whether anything was recorded
     */
    public synchronized boolean advance() {
        boolean moved = false;
        List<Remediation> open = store.open();
        insufficient.keySet().retainAll(open.stream().map(Remediation::id).toList());
        for (Remediation r : open) {
            try {
                Optional<Step> step = switch (r.state()) {
                    case PROPOSED -> submit(r);
                    case SUBMITTED -> follow(r);
                    case VERIFYING -> verify(r);
                    case CLOSED -> Optional.empty();
                };
                if (step.isPresent() && store.record(r.id(), r.last(), step.get())) {
                    moved = true;
                    LOG.info("Remediation {}: {} {}", r.id(), step.get().state(),
                            step.get().conclusion() == null ? "" : step.get().conclusion());
                }
            } catch (UnavailableException e) {
                LOG.warn("Remediation {} waits: the approval authority gave no usable answer ({})", r.id(), e.getMessage());
            } catch (RuntimeException e) {
                LOG.warn("Remediation {} waits: {}", r.id(), e.getClass().getSimpleName());
            }
        }
        checkpoint(moved);
        return moved;
    }

    /**
     * At every outcome, after a comparison of the ledger that found nothing wrong, and once after a restart. What is not
     * acknowledged is sent again at the next turn. Only this process sends positions, one after the other: from two of them
     * the authority could get a lower one last, and refuse the proposal that came with it.
     */
    private void checkpoint(boolean moved) {
        try {
            if (!moved && acknowledged > 0 && !comparisons.goodAfter(acknowledged)) {
                return;
            }
            Checkpoint head = head();
            if (head.sequence() > acknowledged) {
                acknowledged = 0;
                authority.checkpoint(head);
                acknowledged = head.sequence();
            }
        } catch (RefusedException e) {
            LOG.error("The approval authority refuses this ledger's position ({}): the ledger may have been rewritten", e.code());
        } catch (UnavailableException e) {
            LOG.warn("The ledger position was not sent to the approval authority ({})", e.getMessage());
        }
    }

    private Checkpoint head() {
        LedgerHead head = ledger.head();
        return new Checkpoint(head.lastSequence(), head.lastHash().hex());
    }

    private Optional<Step> submit(Remediation r) throws UnavailableException {
        try {
            authority.submit(r.id(), new String(r.document().canonicalBytes(), java.nio.charset.StandardCharsets.UTF_8), r.impact(), head());
        } catch (RefusedException e) {
            if (e.code().equals("too_many_open")) {
                return Optional.empty(); // there will be room
            }
            // The proposal contains the checkpoint, and the authority looks at that first. So a refusal does not say that an
            // earlier sending, whose answer was lost, was not taken: only the authority's own list does.
            Optional<Status> taken = authority.status(r.id());
            if (taken.isPresent() && taken.get().digest().equals(r.digest())) {
                return Optional.of(step(r, State.SUBMITTED, null, Reported.NOTHING, null, null, Outcome.SUCCESS));
            }
            return Optional.of(step(r, State.CLOSED, Conclusion.NOT_ACCEPTED, Reported.NOTHING, e.code(), null, Outcome.FAILURE));
        }
        return Optional.of(step(r, State.SUBMITTED, null, Reported.NOTHING, null, null, Outcome.SUCCESS));
    }

    private Optional<Step> follow(Remediation r) throws UnavailableException {
        Optional<Status> answer = authority.status(r.id());
        if (answer.isEmpty()) {
            return problem(r, "unknown-to-authority");
        }
        Status status = answer.get();
        if (!status.digest().equals(r.digest())) {
            return problem(r, "other-document");
        }
        Attempt attempt = status.attempts().stream().max(Comparator.comparingInt(Attempt::number)).orElse(null);
        Reported reported = attempt == null ? new Reported(status.state(), null, null, null)
                : new Reported(status.state(), attempt.number(), attempt.outcome(),
                        attempt.reportedAt() == null ? null : attempt.reportedAt().truncatedTo(ChronoUnit.MICROS));
        switch (status.state()) {
            case "CONCLUDED" -> {
                return switch (reported.outcome() == null ? "" : reported.outcome()) {
                    // Neither is a result: whether the access is gone is what the verification is for.
                    case "APPLIED", "FOUND_ABSENT" -> Optional.of(step(r, State.VERIFYING, null, reported, null, null, Outcome.SUCCESS));
                    case "PRECONDITION_CHANGED", "REFUSED" -> Optional.of(unchanged(r, reported));
                    default -> problem(r, "unexpected-outcome");
                };
            }
            case "REJECTED", "WITHDRAWN", "REVOKED", "EXPIRED", "ATTEMPTS_EXHAUSTED" -> {
                return Optional.of(unchanged(r, reported));
            }
            case "AWAITING_REQUESTER", "PENDING_APPROVAL", "APPROVED", "EXECUTING" -> {
                return reported.equals(r.last().reported()) && r.last().detail() == null ? Optional.empty()
                        : Optional.of(step(r, State.SUBMITTED, null, reported, null, null, Outcome.SUCCESS));
            }
            default -> {
                return problem(r, "unexpected-state");
            }
        }
    }

    private Step unchanged(Remediation r, Reported reported) {
        return step(r, State.CLOSED, Conclusion.NOT_CHANGED, reported, null, null, Outcome.FAILURE);
    }

    /** Something that needs a person. Recorded once; the remediation stays open, because nothing is known to be over. */
    private Optional<Step> problem(Remediation r, String detail) {
        if (detail.equals(r.last().detail())) {
            return Optional.empty();
        }
        LOG.error("Remediation {}: {}", r.id(), detail);
        return Optional.of(step(r, State.SUBMITTED, null, r.last().reported(), detail, null, Outcome.FAILURE));
    }

    // --- Verification -----------------------------------------------------------------------------------------

    private Optional<Step> verify(Remediation r) {
        Instant settled = countsFrom(r);
        boolean over = !clock.instant().isBefore(r.settledAt().orElseThrow().plus(properties.verificationTimeout()));
        if (asked(r) && r.review() == null && !over) {
            return Optional.empty();
        }
        After after = observation.latest(r.document(), settled, over ? null : insufficient.get(r.id())).orElse(null);
        if (!over && after == null) {
            return Optional.empty();
        }
        List<Evidence> evidence = new ArrayList<>();
        RolePermissions permissions = r.permissions();
        if (after != null) {
            evidence.addAll(after.reading().evidence(r.document()));
            if (after.rules().isEmpty()) {
                permissions = permissions.with(Gap.RULES_UNKNOWN);
            } else if (r.rulesDigest() != null && !ClusterObservation.digest(after.rules().get()).equals(r.rulesDigest())) {
                permissions = permissions.with(Gap.RULES_CHANGED);
            }
            if (after.others().isEmpty()) {
                permissions = permissions.with(Gap.OTHER_BINDINGS_UNKNOWN);
            } else if (!byName(r, after).isEmpty()) {
                permissions = permissions.with(Gap.NAMED_ACCESS_LEFT);
            }
        }
        evidence.addAll(permissions.evidence(answers(r), askedAt(r, settled)));
        VerificationResult result = VerificationResult.of(settled, evidence);
        boolean known = after != null && after.rules().isPresent() && (after.others().isPresent() || !after.othersReadable())
                && result.statuses().get(Condition.BINDING_ABSENT) != VerificationResult.Status.UNDETERMINED
                && result.statuses().get(Condition.NOT_RECREATED) != VerificationResult.Status.UNDETERMINED;
        if (!known && !over) {
            insufficient.put(r.id(), after.run()); // a later run may say more
            return Optional.empty();
        }
        return Optional.of(step(r, State.CLOSED, Conclusion.valueOf(result.outcome().name()), r.last().reported(),
                over && !known ? "timed-out" : null, evidence(r, result, after, permissions, settled),
                result.outcome() == VerificationResult.Outcome.VERIFIED ? Outcome.SUCCESS : Outcome.FAILURE));
    }

    /** Observations that began earlier say nothing about the effect. */
    private Instant countsFrom(Remediation r) {
        return r.settledAt().orElseThrow().plus(properties.clockMargin());
    }

    private boolean asked(Remediation r) {
        return !r.permissions().questions().isEmpty()
                && properties.source(r.document().source()).map(RemediationProperties.Source::accessReview).orElse(false);
    }

    private static Map<AccessQuestion, Answer> answers(Remediation r) {
        Map<AccessQuestion, Answer> answers = new HashMap<>();
        for (int i = 0; r.review() != null && i < r.review().answers().size(); i++) {
            answers.put(r.permissions().questions().get(i), r.review().answers().get(i).answer());
        }
        return answers;
    }

    /**
     * The questions of a remediation are given to the verifier only after {@link #countsFrom} on this clock, so its answers
     * are never older than that, whatever its own clock says.
     */
    private static Instant askedAt(Remediation r, Instant settled) {
        return r.review() == null || r.review().askedAt().isBefore(settled) ? settled : r.review().askedAt();
    }

    private Payload evidence(Remediation r, VerificationResult result, After after, RolePermissions permissions, Instant settled) {
        Payload.Builder conditions = Payload.builder();
        result.statuses().forEach((condition, status) -> conditions.put(condition == Condition.BINDING_ABSENT ? "bindingAbsent"
                : condition == Condition.NOT_RECREATED ? "notRecreated" : "accessRemoved", status.name()));
        Payload.Builder all = Payload.builder().put("conditions", conditions.build()).put("countsFrom", settled.toString())
                .put("questions", permissions.questions().size())
                .put("gaps", permissions.gaps().stream().map(Enum::name).sorted().toList());
        if (after != null) {
            NamespaceReading reading = after.reading();
            all.put("observationRun", after.run().toString()).put("observationStartedAt", reading.startedAt().toString())
                    .put("observationComplete", reading.complete());
            reading.bindings().stream().filter(b -> b.name().equals(r.document().name())).findFirst()
                    .ifPresent(b -> all.put("bindingOfThatName", b.uid()));
        }
        List<AccessQuestion> allowed = answers(r).entrySet().stream().filter(a -> a.getValue() == Answer.ALLOWED).map(Map.Entry::getKey).sorted().toList();
        if (r.review() != null) {
            all.put("reviewAskedAt", r.review().askedAt().toString()).put("reviewFinishedAt", r.review().finishedAt().toString())
                    .put("allowed", count(r, Answer.ALLOWED)).put("denied", count(r, Answer.DENIED)).put("unanswered", count(r, Answer.UNKNOWN));
        }
        if (!allowed.isEmpty() || permissions.gaps().contains(Gap.NAMED_ACCESS_LEFT)) {
            TreeSet<String> givenBy = new TreeSet<>(after == null ? List.of() : byName(r, after));
            givenBy.addAll(residual.bindings(r.document(), allowed));
            all.put("stillGivenBy", givenBy.stream().limit(ResidualAccess.MAX_BINDINGS).toList());
        }
        return all.build();
    }

    /** The bindings that still give a part of the role on objects by name, which no question without a name finds. */
    private static List<String> byName(Remediation r, After after) {
        return after.others().orElse(List.of()).stream().filter(g -> r.permissions().partlyGivenByName(g.rules()))
                .map(ClusterObservation.Given::binding).toList();
    }

    private static long count(Remediation r, Answer answer) {
        return r.review().answers().stream().filter(a -> a.answer() == answer).count();
    }

    // --- The verifier -----------------------------------------------------------------------------------------

    /** The remediations whose questions can be asked now. */
    List<Remediation> toReview() {
        Instant now = clock.instant();
        return store.open().stream().filter(r -> r.state() == State.VERIFYING && r.review() == null && asked(r)
                && !now.isBefore(countsFrom(r))).toList();
    }

    /**
     * Takes the cluster's answers. The first ones stay: sending the same again is not an error.
     *
     * @return false if this remediation has no question to answer now
     */
    boolean reviewed(UUID operation, List<Answered> answers, Instant askedAt, Instant finishedAt, String verifier) {
        Remediation r = store.find(operation).orElse(null);
        if (r == null || r.permissions().questions().size() != answers.size() || finishedAt.isBefore(askedAt)) {
            return false;
        }
        if (r.review() != null) {
            return r.review().answers().equals(answers);
        }
        if (toReview().stream().noneMatch(open -> open.id().equals(operation))) {
            return false;
        }
        Instant now = clock.instant().truncatedTo(ChronoUnit.MICROS);
        AccessReview review = new AccessReview(answers, askedAt.truncatedTo(ChronoUnit.MICROS), finishedAt.truncatedTo(ChronoUnit.MICROS),
                now, verifier);
        Function<Answer, Long> count = a -> answers.stream().filter(x -> x.answer() == a).count();
        return store.review(operation, review, LedgerEventDraft.evidence("remediation.access_reviewed").occurredAt(now)
                .actor(new Actor(io.identivyr.evidence.ActorType.NON_HUMAN, verifier)).correlationId(operation.toString())
                .provenance(PROVENANCE).target(new Target(TARGET, operation.toString())).outcome(Outcome.SUCCESS)
                .payload(Payload.builder().put("askedAt", askedAt.toString()).put("finishedAt", finishedAt.toString())
                        .put("allowed", count.apply(Answer.ALLOWED)).put("denied", count.apply(Answer.DENIED))
                        .put("unanswered", count.apply(Answer.UNKNOWN)).build())
                .build());
    }

    // --- Steps ------------------------------------------------------------------------------------------------

    private Step step(Remediation r, State state, Conclusion conclusion, Reported reported, String detail, Payload evidence, Outcome outcome) {
        Event last = r.last();
        Instant now = clock.instant().truncatedTo(ChronoUnit.MICROS);
        Payload.Builder payload = Payload.builder().put("digest", r.digest()).put("state", state.name()).put("previous", last.state().name());
        put(payload, "conclusion", conclusion);
        put(payload, "authorityState", reported.authorityState());
        put(payload, "attemptOutcome", reported.outcome());
        put(payload, "reportedAt", reported.reportedAt());
        put(payload, "detail", detail);
        if (reported.attempt() != null) {
            payload.put("attempt", reported.attempt());
        }
        if (evidence != null) {
            payload.put("verification", evidence);
        }
        return new Step(state, conclusion, reported, detail, evidence == null ? null : evidence.canonicalJson(),
                LedgerEventDraft.evidence(state == State.CLOSED ? "remediation.concluded" : "remediation.advanced").occurredAt(now)
                        .actor(CORE).correlationId(r.id().toString()).provenance(PROVENANCE)
                        .target(new Target(TARGET, r.id().toString())).outcome(outcome).payload(payload.build())
                        .relatedEventIds(List.of(last.ledgerEventId())).build());
    }

    private static void put(Payload.Builder payload, String key, Object value) {
        if (value != null) {
            payload.put(key, Objects.toString(value));
        }
    }
}
