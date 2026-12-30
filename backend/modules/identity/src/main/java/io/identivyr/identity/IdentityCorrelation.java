package io.identivyr.identity;

import io.identivyr.identity.CorrelationRules.Derived;
import io.identivyr.identity.CorrelationRules.Inputs;
import io.identivyr.identity.CorrelationRules.SourceInfo;
import io.identivyr.identity.IdentityConfiguration.CorrelationRule;
import io.identivyr.identity.IdentityConfiguration.EvaluationBounds;
import io.identivyr.identity.Results.AuthoritativeSource;
import io.identivyr.identity.Results.BindingOccurrence;
import io.identivyr.identity.Results.Context;
import io.identivyr.identity.Results.CorrelationResult;
import io.identivyr.identity.Results.IdentityResult;
import io.identivyr.identity.Results.PrincipalResult;
import io.identivyr.identity.Results.Scan;
import io.identivyr.identity.Results.ServiceAccountLink;
import io.identivyr.identity.Results.SourceResult;
import io.identivyr.observation.projection.CurrentStateProjection.ObjectKey;
import io.identivyr.observation.projection.CurrentStateProjection.ProjectionSession;
import io.identivyr.observation.projection.CurrentStateProjection.RelationshipKey;
import io.identivyr.observation.projection.Projection.EvaluationContext;
import io.identivyr.observation.projection.Projection.ObjectState;
import io.identivyr.observation.projection.Projection.RelationshipState;
import io.identivyr.observation.projection.Projection.SourceState;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.function.LongSupplier;

/**
 * One identity evaluation over one {@code CurrentStateProjection} session (ADR-043 §8): reads, within its
 * bounds, the authoritative source's anchors and the principals and references of every configured
 * principal source, and no item of another type, then applies {@link CorrelationRules}. Read-only; nothing is written or cached. An
 * evaluation that would exceed a bound, or whose configuration does not match the sources the projection
 * knows, is refused as a whole ({@link EvaluationRefusedException}).
 *
 * <p>The time bound is checked between projection pages, throughout correlation, and while the digests
 * are computed. It does not interrupt a projection query that is already running: that query's duration is
 * bounded by the page size and by the database session's own limits, not by this evaluator.
 */
public final class IdentityCorrelation {

    public static final String EVALUATOR_VERSION = "identity-correlation/3";

    static final String HAS_SUBJECT = "k8s.has-subject";
    static final String SUBJECT_SERVICE_ACCOUNT = "k8s.subject-service-account";

    private IdentityCorrelation() {
    }

    /** Evaluates with the system's monotonic clock for the time bound. */
    public static CorrelationResult evaluate(ProjectionSession session, IdentityConfiguration config) {
        return evaluate(session, config, System::nanoTime);
    }

    public static CorrelationResult evaluate(ProjectionSession session, IdentityConfiguration config, LongSupplier nanoTime) {
        Budget budget = new Budget(config.bounds(), nanoTime);
        EvaluationContext ctx = session.context();
        List<SourceState> all = session.sources();

        // Which sources are evaluated, and why the others are not.
        Optional<String> authKey = config.authoritativeSource();
        Optional<SourceState> auth = authKey.flatMap(k -> all.stream().filter(s -> s.source().equals(k)).findFirst());
        if (authKey.isPresent() && (auth.isEmpty() || !auth.get().configured()
                || !IdentityConfiguration.AUTHORITATIVE_CONNECTOR_TYPE.equals(auth.get().connectorType()))) {
            throw new EvaluationRefusedException("configuration:authoritative-source",
                    "the authoritative source " + authKey.get() + " is not a configured "
                            + IdentityConfiguration.AUTHORITATIVE_CONNECTOR_TYPE + " source");
        }
        for (CorrelationRule r : config.enabledRules()) {
            String expected = IdentityConfiguration.RULE_CONNECTOR_TYPES.get(r.principalType());
            boolean ok = all.stream().anyMatch(s -> s.source().equals(r.source()) && s.configured()
                    && expected.equals(s.connectorType()));
            if (!ok) {
                throw new EvaluationRefusedException("configuration:rule-source",
                        "the source of identity rule " + r.id() + " is not a configured " + expected + " source");
            }
        }
        List<SourceResult> sourceResults = new ArrayList<>();
        List<SourceState> evaluated = new ArrayList<>();
        for (SourceState s : all) {
            boolean authoritative = authKey.isPresent() && s.source().equals(authKey.get());
            if (!s.configured()) {
                sourceResults.add(new SourceResult(s.source(), s.connectorType(), false, "source-not-configured", 0, 0, 0, 0));
            } else if (!authoritative && !CorrelationRules.PRINCIPAL_TYPES.containsKey(s.connectorType())) {
                sourceResults.add(new SourceResult(s.source(), s.connectorType(), false, "no-principal-types", 0, 0, 0, 0));
            } else {
                evaluated.add(s);
            }
        }
        if (evaluated.size() > config.bounds().maxSources()) {
            throw new EvaluationRefusedException("bound:max-sources",
                    evaluated.size() + " sources to evaluate, more than " + config.bounds().maxSources());
        }

        // Read the evidence, page by page, within the bounds.
        List<ObjectState> anchors = new ArrayList<>();
        List<ObjectState> principals = new ArrayList<>();
        Map<PrincipalRef, List<BindingOccurrence>> subjectBindings = new TreeMap<>();
        Map<PrincipalRef, List<ServiceAccountLink>> subjectAccounts = new TreeMap<>();
        Map<String, SourceInfo> infos = new TreeMap<>();
        Map<String, long[]> counts = new TreeMap<>();
        for (SourceState s : evaluated) {
            boolean authoritative = authKey.isPresent() && s.source().equals(authKey.get());
            Set<String> types = authoritative ? Set.of(IdentityConfiguration.ANCHOR_TYPE)
                    : CorrelationRules.PRINCIPAL_TYPES.get(s.connectorType());
            long[] c = new long[4]; // objects scanned, principals, references, anchors
            counts.put(s.source(), c);
            if (!authoritative) {
                infos.put(s.source(), new SourceInfo(s.source(), s.connectorType(), s.health(), s.identityConfidence()));
            }
            for (String type : new TreeSet<>(types)) {
                // The order is by type and then by identifier, and no identifier comes before the empty one.
                Optional<ObjectKey> after = Optional.of(new ObjectKey(type, ""));
                boolean more = true;
                while (more) {
                    budget.time();
                    List<ObjectState> page = session.objects(s.source(), after, config.bounds().pageSize());
                    List<ObjectState> read = page.stream().takeWhile(o -> o.type().equals(type)).toList();
                    budget.objects(read.size());
                    c[0] += read.size();
                    if (authoritative) {
                        anchors.addAll(read);
                        c[3] += read.size();
                        budget.anchors(anchors.size());
                    } else {
                        principals.addAll(read);
                        c[type.equals("k8s.binding-subject") ? 2 : 1] += read.size();
                        budget.principals(principals.size());
                    }
                    // A page can be shorter than asked, because the session has a limit of its own: only an empty one is the end.
                    more = !page.isEmpty() && read.size() == page.size();
                    if (more) {
                        after = Optional.of(new ObjectKey(type, read.getLast().nativeId()));
                    }
                }
            }
            if ("kubernetes".equals(s.connectorType())) {
                readSubjectProvenance(session, s.source(), config.bounds(), budget, subjectBindings, subjectAccounts);
            }
        }
        for (SourceState s : evaluated) {
            long[] c = counts.get(s.source());
            sourceResults.add(new SourceResult(s.source(), s.connectorType(), true, null, c[0], (int) c[1], (int) c[2],
                    (int) c[3]));
        }
        sourceResults.sort((x, y) -> x.source().compareTo(y.source()));

        budget.time();
        Optional<SourceInfo> authInfo = auth.map(s -> new SourceInfo(s.source(), s.connectorType(), s.health(),
                s.identityConfidence()));
        Derived derived = CorrelationRules.correlate(new Inputs(authInfo, infos, anchors, principals, subjectBindings,
                subjectAccounts), config, budget::time);
        budget.time();
        int entries = Results.CorrelationResult.entries(derived.identities(), derived.principals(), derived.references(),
                derived.claimantGroups());
        if (entries > config.bounds().maxResultEntries()) {
            throw new EvaluationRefusedException("bound:max-result-entries",
                    entries + " result entries, more than " + config.bounds().maxResultEntries());
        }

        AuthoritativeSource authoritativeSource = auth.map(s -> new AuthoritativeSource(true, s.source(), s.health(),
                s.identityConfidence(), s.health() != io.identivyr.observation.projection.Projection.DiscoveryHealth.SUCCEEDING
                        || EvidenceCurrency.conflict(s.identityConfidence())))
                .orElse(new AuthoritativeSource(false, null, null, null, true));
        String configDigest = config.digest();
        String contextDigest = new Canonical("idv-identity-evaluation-context/1").value(EVALUATOR_VERSION)
                .value(ctx.evaluatedAt()).value(ctx.configurationDigest()).value(new TreeMap<>(ctx.epochs()))
                .value(configDigest).hex();
        Context context = new Context(EVALUATOR_VERSION, ctx.evaluatedAt(), ctx.configurationDigest(), ctx.epochs(),
                configDigest, authKey.orElse(null), config.laboratory(), config.ruleBindings(), contextDigest);
        Scan scan = new Scan(budget.objects, budget.relationships, anchors.size(), principals.size(), derived.claims());
        // Every component but the context, element by element, with the time bound checked throughout.
        Runnable deadline = budget::time;
        String content = new Canonical("idv-identity-result-content/2").value(authoritativeSource).value(sourceResults)
                .sequence(derived.identities(), deadline).sequence(derived.principals(), deadline)
                .sequence(derived.references(), deadline).sequence(derived.claimantGroups(), deadline).value(scan).hex();
        String semantic = semanticDigest(derived.identities(), derived.principals(), derived.references(), deadline);
        budget.time();
        return new CorrelationResult(context, authoritativeSource, sourceResults, derived.identities(), derived.principals(),
                derived.references(), derived.claimantGroups(), scan, content, semantic);
    }

    /** One semantic tuple per principal or reference (R05): what the evidence means, not where it came from. */
    record SemanticPrincipal(PrincipalRef ref, String entityKind, String nativeKind, String operator, String outcome,
            String currency, String identityId, List<String> candidateIdentities) {
    }

    record SemanticIdentity(String identityId, String anchorApplicability) {
    }

    static String semanticDigest(List<IdentityResult> identities, List<PrincipalResult> principals,
            List<PrincipalResult> references, Runnable deadline) {
        Canonical c = new Canonical("idv-identity-semantic/2");
        List<SemanticIdentity> is = identities.stream()
                .map(i -> new SemanticIdentity(i.identityId(), i.anchorEvidence().applicability().name())).toList();
        List<SemanticPrincipal> ps = new ArrayList<>();
        for (List<PrincipalResult> list : List.of(principals, references)) {
            for (PrincipalResult p : list) {
                ps.add(new SemanticPrincipal(p.ref(), p.entityKind().name(), p.classification().nativeKind().name(),
                        p.classification().operator().name(), p.association().outcome().name(),
                        p.association().currency().name(), p.association().identityId(),
                        p.association().candidates().stream().map(Results.Candidate::identityId).toList()));
            }
        }
        return c.sequence(is, deadline).sequence(ps, deadline).hex();
    }

    /**
     * Reads every {@code k8s.has-subject} and {@code k8s.subject-service-account} link of the source's
     * references. Every link is kept with its own provenance: a reference linked to two ServiceAccounts
     * (one deleted and recreated under the same name, with a new UID) keeps both, whatever the reading order.
     */
    private static void readSubjectProvenance(ProjectionSession session, String source, EvaluationBounds bounds,
            Budget budget, Map<PrincipalRef, List<BindingOccurrence>> bindings,
            Map<PrincipalRef, List<ServiceAccountLink>> accounts) {
        for (String type : List.of(HAS_SUBJECT, SUBJECT_SERVICE_ACCOUNT)) {
            Optional<RelationshipKey> after = Optional.of(new RelationshipKey(type, "", "", "", ""));
            boolean more = true;
            while (more) {
                budget.time();
                List<RelationshipState> page = session.relationships(source, after, bounds.pageSize());
                List<RelationshipState> read = page.stream().takeWhile(r -> r.type().equals(type)).toList();
                budget.relationships(read.size());
                for (RelationshipState r : read) {
                    if (type.equals(HAS_SUBJECT)) {
                        PrincipalRef subject = new PrincipalRef(source, r.to().type(), r.to().nativeId());
                        List<BindingOccurrence> list = bindings.computeIfAbsent(subject, k -> new ArrayList<>());
                        budget.nested(list.size() + 1, "binding occurrences of one reference");
                        list.add(new BindingOccurrence(new PrincipalRef(source, r.from().type(), r.from().nativeId()),
                                r.applicability()));
                    } else {
                        PrincipalRef subject = new PrincipalRef(source, r.from().type(), r.from().nativeId());
                        List<ServiceAccountLink> list = accounts.computeIfAbsent(subject, k -> new ArrayList<>());
                        budget.nested(list.size() + 1, "ServiceAccount links of one reference");
                        list.add(new ServiceAccountLink(new PrincipalRef(source, r.to().type(), r.to().nativeId()),
                                r.applicability(), r.to().resolved(), r.to().resolved() ? r.to().applicability() : null,
                                Results.LinkState.of(r.applicability(), r.to().resolved(), r.to().applicability())));
                    }
                }
                more = !page.isEmpty() && read.size() == page.size();
                if (more) {
                    RelationshipState last = read.getLast();
                    after = Optional.of(new RelationshipKey(type, last.from().type(), last.from().nativeId(),
                            last.to().type(), last.to().nativeId()));
                }
            }
        }
    }

    /** The running counts against the bounds; exceeding any refuses the whole evaluation. */
    private static final class Budget {
        private final EvaluationBounds bounds;
        private final LongSupplier nanoTime;
        private final long start;
        long objects;
        long relationships;

        Budget(EvaluationBounds bounds, LongSupplier nanoTime) {
            this.bounds = bounds;
            this.nanoTime = nanoTime;
            this.start = nanoTime.getAsLong();
        }

        void time() {
            if (nanoTime.getAsLong() - start > bounds.maxEvaluationTime().toNanos()) {
                throw new EvaluationRefusedException("bound:max-evaluation-time",
                        "the evaluation took longer than " + bounds.maxEvaluationTime());
            }
        }

        void objects(int n) {
            objects += n;
            if (objects > bounds.maxObjectsScanned()) {
                throw new EvaluationRefusedException("bound:max-objects-scanned",
                        "more than " + bounds.maxObjectsScanned() + " projected objects to scan");
            }
        }

        void relationships(int n) {
            relationships += n;
            if (relationships > bounds.maxRelationshipsScanned()) {
                throw new EvaluationRefusedException("bound:max-relationships-scanned",
                        "more than " + bounds.maxRelationshipsScanned() + " projected relationships to scan");
            }
        }

        void anchors(int n) {
            if (n > bounds.maxAnchors()) {
                throw new EvaluationRefusedException("bound:max-anchors", "more than " + bounds.maxAnchors() + " anchors");
            }
        }

        void nested(int n, String what) {
            if (n > bounds.maxNestedEntries()) {
                throw new EvaluationRefusedException("bound:max-nested-entries",
                        "more than " + bounds.maxNestedEntries() + " " + what);
            }
        }

        void principals(int n) {
            if (n > bounds.maxPrincipals()) {
                throw new EvaluationRefusedException("bound:max-principals",
                        "more than " + bounds.maxPrincipals() + " principals and references");
            }
        }
    }
}
