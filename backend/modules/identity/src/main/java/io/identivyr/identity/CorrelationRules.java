package io.identivyr.identity;

import io.identivyr.identity.IdentityConfiguration.CorrelationRule;
import io.identivyr.identity.Results.Association;
import io.identivyr.identity.Results.BindingOccurrence;
import io.identivyr.identity.Results.Candidate;
import io.identivyr.identity.Results.ClaimantGroup;
import io.identivyr.identity.Results.Classification;
import io.identivyr.identity.Results.Evidence;
import io.identivyr.identity.Results.IdentityAssociation;
import io.identivyr.identity.Results.IdentityResult;
import io.identivyr.identity.Results.PrincipalResult;
import io.identivyr.identity.Results.ReferenceDetail;
import io.identivyr.identity.Results.ServiceAccountLink;
import io.identivyr.identity.Vocabulary.ClassificationBasis;
import io.identivyr.identity.Vocabulary.CorrelationOutcome;
import io.identivyr.identity.Vocabulary.EntityKind;
import io.identivyr.identity.Vocabulary.NativeKind;
import io.identivyr.identity.Vocabulary.OperatorIndication;
import io.identivyr.identity.Vocabulary.Ownership;
import io.identivyr.identity.Vocabulary.TechnicalClass;
import io.identivyr.observation.projection.Projection.Applicability;
import io.identivyr.observation.projection.Projection.DiscoveryHealth;
import io.identivyr.observation.projection.Projection.Finding;
import io.identivyr.observation.projection.Projection.IdentityConfidence;
import io.identivyr.observation.projection.Projection.ObjectState;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.EnumSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;

/**
 * The correlation and classification rules (ADR-043 §3–§7), as pure functions of
 * projected states and the configuration. No rule depends on input order: decisions are made over complete
 * per-value claimant sets, and every output is sorted canonically (§6.9).
 *
 * <p>Resources: every stage is linear in the claims (each claimant set is counted once, and its members are
 * listed once, in a shared {@link ClaimantGroup}); every nested list is checked against
 * {@code max-nested-entries} before it is built; the time bound is checked throughout.
 */
public final class CorrelationRules {

    /** Principal object types per connector type. */
    static final Map<String, Set<String>> PRINCIPAL_TYPES = Map.of(
            "active-directory", Set.of("ad.user", "ad.computer", "ad.group"),
            "postgresql", Set.of("pg.role"),
            "kubernetes", Set.of("k8s.service-account", "k8s.binding-subject"));

    static final Set<String> EMPLOYMENT_FACTS = Set.of("employment_status", "hire_date", "termination_date");

    private CorrelationRules() {
    }

    // --- Inputs ------------------------------------------------------------------------------------

    /** What correlation needs to know about a source from the projection. */
    public record SourceInfo(String source, String connectorType, DiscoveryHealth health, IdentityConfidence identityConfidence) {
    }

    /**
     * The inputs of one correlation.
     *
     * @param authoritative the authoritative source, if configured
     * @param sources every evaluated principal source, by key
     * @param anchors the authoritative source's {@code hr.employee} objects, any applicability
     * @param principals the principal and reference objects of the evaluated sources
     * @param subjectBindings observed {@code k8s.has-subject} links, per reference
     * @param subjectAccounts every observed {@code k8s.subject-service-account} link, per reference
     */
    public record Inputs(Optional<SourceInfo> authoritative, Map<String, SourceInfo> sources, List<ObjectState> anchors,
            List<ObjectState> principals, Map<PrincipalRef, List<BindingOccurrence>> subjectBindings,
            Map<PrincipalRef, List<ServiceAccountLink>> subjectAccounts) {
    }

    /** The derived identities, principals, references and shared claimant groups, canonically ordered. */
    public record Derived(List<IdentityResult> identities, List<PrincipalResult> principals, List<PrincipalResult> references,
            List<ClaimantGroup> claimantGroups, int claims) {
    }

    /** Runs the deadline check every {@code 1 << 10} steps of a loop. */
    static final class Ticker {
        private final Runnable checkpoint;
        private int n;

        Ticker(Runnable checkpoint) {
            this.checkpoint = checkpoint;
        }

        void tick() {
            if ((n++ & 1023) == 0) {
                checkpoint.run();
            }
        }
    }

    // --- Decision primitives (pure; exercised directly by the mutation tests) -------------------------

    /**
     * Whether a claimant blocks other claimants of the same identifier (§6.5): everything but a principal
     * that a complete, absence-eligible run did not observe. Uncertain and unknown principals are not absent;
     * a narrowed scope ({@code HISTORICAL_ONLY}) must not conceal a claimant.
     */
    public static boolean blocking(Applicability a) {
        return a != Applicability.NOT_OBSERVED_IN_COMPLETE_RUN;
    }

    /** The outcome of a single-valued claim and its reasons (§6.5). */
    public record ClaimDecision(CorrelationOutcome outcome, Set<IdentityReason> reasons) {
    }

    /**
     * Decides one single-valued claim from the complete claimant set of its (source, value).
     *
     * @param selfBlocking whether the claimant itself blocks
     * @param trusted whether the claim's basis is a trusted binding
     * @param blocking the number of blocking claimants, the claimant included if it blocks
     * @param retired the number of retired claimants, the claimant included if retired
     */
    public static ClaimDecision decideClaim(boolean selfBlocking, boolean trusted, int blocking, int retired) {
        EnumSet<IdentityReason> r = EnumSet.noneOf(IdentityReason.class);
        boolean ambiguous = selfBlocking ? blocking >= 2 : retired >= 2 || blocking >= 2;
        if (ambiguous) {
            r.add(IdentityReason.SHARED_IDENTIFIER);
            return new ClaimDecision(CorrelationOutcome.AMBIGUOUS, r);
        }
        r.add(trusted ? IdentityReason.TRUSTED_BINDING : IdentityReason.CANDIDATE_RULE);
        if (selfBlocking && retired > 0) {
            r.add(IdentityReason.RETIRED_CLAIMANT_PRESENT);
        }
        if (!selfBlocking && blocking == 1) {
            r.add(IdentityReason.CURRENT_CLAIMANT_PRESENT);
        }
        return new ClaimDecision(trusted ? CorrelationOutcome.CONFIRMED : CorrelationOutcome.CANDIDATE, r);
    }

    /** The native kind of a projected object, or empty when it is not a principal or reference. */
    public static Optional<NativeKind> nativeKind(ObjectState o) {
        Map<String, String> f = facts(o);
        return Optional.ofNullable(switch (o.type()) {
            case "ad.user" -> NativeKind.AD_USER;
            case "ad.computer" -> "true".equals(f.get("managed_service_account"))
                    ? NativeKind.AD_MANAGED_SERVICE_ACCOUNT : NativeKind.AD_COMPUTER;
            case "ad.group" -> NativeKind.AD_GROUP;
            case "pg.role" -> "true".equals(f.get("can_login")) ? NativeKind.PG_LOGIN_ROLE
                    : "true".equals(f.get("predefined")) ? NativeKind.PG_PREDEFINED_ROLE : NativeKind.PG_NOLOGIN_ROLE;
            case "k8s.service-account" -> NativeKind.K8S_SERVICE_ACCOUNT;
            case "k8s.binding-subject" -> switch (f.getOrDefault("kind", "")) {
                case "User" -> NativeKind.K8S_USER_REFERENCE;
                case "Group" -> NativeKind.K8S_GROUP_REFERENCE;
                case "ServiceAccount" -> NativeKind.K8S_SERVICE_ACCOUNT_REFERENCE;
                default -> NativeKind.K8S_OTHER_REFERENCE;
            };
            default -> null;
        });
    }

    // --- Correlation ---------------------------------------------------------------------------------

    /** Everything the first stage learned about one principal. */
    private static final class Pre {
        final ObjectState state;
        final PrincipalRef ref;
        final NativeKind kind;
        final List<CorrelationRule> rules;
        final TreeSet<String> values = new TreeSet<>();
        final Map<String, TreeSet<String>> perRule = new TreeMap<>();
        Association association;

        Pre(ObjectState state, NativeKind kind, List<CorrelationRule> rules) {
            this.state = state;
            this.ref = ref(state);
            this.kind = kind;
            this.rules = rules;
        }
    }

    public static Derived correlate(Inputs in, IdentityConfiguration config) {
        return correlate(in, config, () -> { });
    }

    /**
     * Correlates; {@code checkpoint} is run throughout (the evaluation's time bound: it throws to refuse).
     */
    public static Derived correlate(Inputs in, IdentityConfiguration config, Runnable checkpoint) {
        Ticker ticker = new Ticker(checkpoint);
        Map<String, ObjectState> anchors = new TreeMap<>();
        for (ObjectState a : in.anchors()) {
            ticker.tick();
            anchors.put(a.nativeId(), a);
        }
        Optional<SourceInfo> auth = in.authoritative();
        boolean authConflict = auth.map(s -> EvidenceCurrency.conflict(s.identityConfidence())).orElse(false);
        boolean authIncomplete = auth.map(s -> s.health() != DiscoveryHealth.SUCCEEDING || authConflict).orElse(true);
        boolean authVerified = auth.map(s -> s.identityConfidence() == IdentityConfidence.CONFIRMED).orElse(false);

        Map<String, List<CorrelationRule>> rulesByType = new TreeMap<>();
        for (CorrelationRule r : config.enabledRules()) {
            rulesByType.computeIfAbsent(r.source() + "\u0000" + r.principalType(), k -> new ArrayList<>()).add(r);
        }

        TreeMap<PrincipalRef, Pre> pres = new TreeMap<>();
        for (ObjectState o : in.principals()) {
            ticker.tick();
            Optional<NativeKind> kind = nativeKind(o);
            if (kind.isEmpty()) {
                continue;
            }
            Pre p = new Pre(o, kind.get(), rulesByType.getOrDefault(o.source() + "\u0000" + o.type(), List.of()));
            for (CorrelationRule r : p.rules) {
                TreeSet<String> vs = new TreeSet<>();
                Map<String, String> f = facts(o);
                for (String attribute : r.attributes()) {
                    String v = f.get(attribute);
                    if (v != null && !v.isEmpty()) {
                        vs.add(v);
                    }
                }
                p.perRule.put(r.id(), vs);
                p.values.addAll(vs);
            }
            pres.put(p.ref, p);
        }

        // Claimants per (source, value) that references an anchor: single- and multi-valued principals alike.
        Map<String, List<Pre>> claimants = new TreeMap<>();
        int claims = 0;
        for (Pre p : pres.values()) {
            ticker.tick();
            for (String v : p.values) {
                if (anchors.containsKey(v)) {
                    claimants.computeIfAbsent(p.ref.source() + "\u0000" + v, k -> new ArrayList<>()).add(p);
                    claims++;
                    if (claims > config.bounds().maxClaims()) {
                        throw new EvaluationRefusedException("bound:max-claims",
                                "more than " + config.bounds().maxClaims() + " identifier claims");
                    }
                }
            }
        }

        // Nested bounds, before anything is built from the claimant sets: the claimants of one value in one
        // source, and the associations of one identity (one per claim of its value, in every source).
        int maxNested = config.bounds().maxNestedEntries();
        Map<String, Integer> perIdentity = new TreeMap<>();
        Map<String, Claimants> sets = new TreeMap<>();
        for (Map.Entry<String, List<Pre>> e : claimants.entrySet()) {
            ticker.tick();
            List<Pre> members = e.getValue();
            if (members.size() > maxNested) {
                throw new EvaluationRefusedException("bound:max-nested-entries",
                        "an identifier value is claimed by " + members.size() + " principals of one source, more than "
                                + maxNested);
            }
            String value = e.getKey().substring(e.getKey().indexOf('\u0000') + 1);
            if (perIdentity.merge(value, members.size(), Integer::sum) > maxNested) {
                throw new EvaluationRefusedException("bound:max-nested-entries",
                        "an identity would have more than " + maxNested + " associations");
            }
            sets.put(e.getKey(), Claimants.of(e.getKey(), value, members, anchors.get(value)));
        }

        for (Pre p : pres.values()) {
            ticker.tick();
            SourceInfo source = in.sources().get(p.ref.source());
            boolean principalConflict = source != null && EvidenceCurrency.conflict(source.identityConfidence());
            p.association = associate(p, anchors, sets, auth, authConflict, authIncomplete, authVerified,
                    principalConflict, config);
        }

        // The shared claimant groups: every value claimed by more than one principal of a source, listed once.
        List<ClaimantGroup> groups = new ArrayList<>();
        for (Claimants c : sets.values()) {
            ticker.tick();
            if (c.group != null) {
                groups.add(c.group);
            }
        }
        groups.sort(Comparator.comparing(ClaimantGroup::key));

        // Identities: one per anchor, any applicability.
        Map<String, List<IdentityAssociation>> byIdentity = new TreeMap<>();
        Map<String, EnumSet<IdentityReason>> identityFindings = new TreeMap<>();
        Map<String, Set<String>> confirmedSources = new TreeMap<>();
        for (Pre p : pres.values()) {
            ticker.tick();
            Association a = p.association;
            if (a.identityId() != null) {
                byIdentity.computeIfAbsent(a.identityId(), k -> new ArrayList<>())
                        .add(new IdentityAssociation(p.ref, a.outcome(), a.currency()));
                if (a.outcome() == CorrelationOutcome.CONFIRMED) {
                    confirmedSources.computeIfAbsent(a.identityId(), k -> new TreeSet<>()).add(p.ref.source());
                }
            }
            if (a.outcome() == CorrelationOutcome.AMBIGUOUS) {
                for (Candidate c : a.candidates()) {
                    byIdentity.computeIfAbsent(c.identityId(), k -> new ArrayList<>())
                            .add(new IdentityAssociation(p.ref, a.outcome(), a.currency()));
                    if (a.reasons().contains(IdentityReason.SHARED_IDENTIFIER)) {
                        identityFindings.computeIfAbsent(c.identityId(), k -> EnumSet.noneOf(IdentityReason.class))
                                .add(IdentityReason.SHARED_IDENTIFIER_CONFLICT);
                    }
                }
            }
        }
        List<IdentityResult> identities = new ArrayList<>();
        for (ObjectState anchor : anchors.values()) {
            ticker.tick();
            PrincipalRef ref = ref(anchor);
            String id = IdentityId.of(ref);
            EnumSet<IdentityReason> findings = identityFindings.getOrDefault(id, EnumSet.noneOf(IdentityReason.class));
            if (anchor.applicability() == Applicability.NOT_OBSERVED_IN_COMPLETE_RUN
                    || anchor.applicability() == Applicability.HISTORICAL_ONLY) {
                findings.add(IdentityReason.ANCHOR_HISTORICAL);
            }
            if (confirmedSources.getOrDefault(id, Set.of()).size() > 1) {
                findings.add(IdentityReason.PRINCIPALS_IN_MULTIPLE_SOURCES);
            }
            Map<String, String> employment = new TreeMap<>();
            facts(anchor).forEach((k, v) -> {
                if (EMPLOYMENT_FACTS.contains(k)) {
                    employment.put(k, v);
                }
            });
            List<IdentityAssociation> associations = new ArrayList<>(byIdentity.getOrDefault(id, List.of()));
            associations.sort((x, y) -> x.principal().compareTo(y.principal()));
            identities.add(new IdentityResult(id, ref, evidence(anchor), employment, associations, findings));
        }
        identities.sort((x, y) -> x.identityId().compareTo(y.identityId()));

        List<PrincipalResult> principals = new ArrayList<>();
        List<PrincipalResult> references = new ArrayList<>();
        for (Pre p : pres.values()) {
            ticker.tick();
            SourceInfo source = in.sources().get(p.ref.source());
            boolean principalConflict = source != null && EvidenceCurrency.conflict(source.identityConfidence());
            EvidenceCurrency own = EvidenceCurrency.of(p.state.applicability());
            if (principalConflict) {
                own = own.cappedAtUnknown();
            }
            Classification c = classify(p.kind, p.state, p.association, own);
            ReferenceDetail reference = p.kind.entityKind() == EntityKind.PRINCIPAL_REFERENCE
                    ? reference(p, in.subjectBindings(), in.subjectAccounts()) : null;
            PrincipalResult r = new PrincipalResult(p.ref, p.kind.entityKind(), c, p.association, Ownership.UNDETERMINED,
                    EnumSet.of(IdentityReason.NO_OWNERSHIP_EVIDENCE_SOURCE), evidence(p.state), reference);
            (reference == null ? principals : references).add(r);
        }
        return new Derived(identities, principals, references, groups, claims);
    }

    /**
     * The complete claimant set of one (source, value) whose value references an anchor, counted once: how
     * many claimants block and how many are retired, and the shared group when there is more than one.
     */
    private record Claimants(int blocking, int retired, ClaimantGroup group) {

        static Claimants of(String key, String value, List<Pre> members, ObjectState anchor) {
            int blocking = 0;
            for (Pre c : members) {
                if (CorrelationRules.blocking(c.state.applicability())) {
                    blocking++;
                }
            }
            ClaimantGroup group = null;
            if (members.size() > 1) {
                String source = key.substring(0, key.indexOf('\u0000'));
                String identityId = IdentityId.of(ref(anchor));
                List<PrincipalRef> refs = new ArrayList<>(members.size());
                for (Pre c : members) {
                    refs.add(c.ref);
                }
                refs.sort(null);
                group = new ClaimantGroup(ClaimantGroup.key(source, identityId), source, identityId, value, refs);
            }
            return new Claimants(blocking, members.size() - blocking, group);
        }
    }

    private static Association associate(Pre p, Map<String, ObjectState> anchors, Map<String, Claimants> claimants,
            Optional<SourceInfo> auth, boolean authConflict, boolean authIncomplete, boolean authVerified,
            boolean principalConflict, IdentityConfiguration config) {
        EnumSet<IdentityReason> reasons = EnumSet.noneOf(IdentityReason.class);
        EvidenceCurrency own = EvidenceCurrency.of(p.state.applicability());
        if (principalConflict) {
            own = own.cappedAtUnknown();
            reasons.add(IdentityReason.PRINCIPAL_SOURCE_IDENTITY_CONFLICT);
        }
        List<String> ruleIds = p.rules.stream().map(CorrelationRule::id).toList();
        List<String> values = List.copyOf(p.values);

        // No rule covers this principal (§6.4, first rows).
        if (p.rules.isEmpty()) {
            CorrelationOutcome outcome;
            if (p.kind.groupLike()) {
                outcome = CorrelationOutcome.NOT_APPLICABLE;
                reasons.add(IdentityReason.NOT_ASSOCIATED_WITH_A_PERSON);
            } else {
                outcome = CorrelationOutcome.UNSUPPORTED;
                if (auth.isEmpty()) {
                    reasons.add(IdentityReason.NO_AUTHORITATIVE_IDENTITY_SOURCE);
                } else if (IdentityConfiguration.ALLOWED_ATTRIBUTES.containsKey(p.ref.type())) {
                    reasons.add(IdentityReason.NO_RULE_ENABLED);
                } else {
                    reasons.add(IdentityReason.NO_IDENTIFIER_EVIDENCE);
                }
            }
            return new Association(outcome, own, null, null, List.of(), List.of(), List.of(), List.of(), List.of(),
                    reasons, Set.of(), null);
        }
        if (p.values.isEmpty()) {
            reasons.add(IdentityReason.NO_IDENTIFIER);
            return new Association(CorrelationOutcome.UNRESOLVED, own, null, null, ruleIds, values, List.of(), List.of(),
                    List.of(), reasons, Set.of(), null);
        }
        if (p.values.size() > 1) {
            reasons.add(IdentityReason.IDENTIFIERS_DISAGREE);
            Set<TreeSet<String>> distinct = new java.util.HashSet<>();
            p.perRule.values().stream().filter(s -> !s.isEmpty()).forEach(distinct::add);
            if (distinct.size() > 1) {
                reasons.add(IdentityReason.RULES_DISAGREE);
            }
            List<Candidate> candidates = new ArrayList<>();
            List<String> unresolved = new ArrayList<>();
            List<String> groups = new ArrayList<>();
            for (String v : p.values) {
                ObjectState a = anchors.get(v);
                if (a == null) {
                    unresolved.add(v);
                } else {
                    candidates.add(new Candidate(IdentityId.of(ref(a)), ref(a), v));
                    Claimants c = claimants.get(p.ref.source() + "\u0000" + v);
                    if (c.group() != null) {
                        groups.add(c.group().key());
                    }
                }
            }
            if (!groups.isEmpty()) {
                reasons.add(IdentityReason.SHARED_IDENTIFIER);
            }
            // The source identity guard (ADR-043 §6): every association naming an anchor, candidates too.
            if (authConflict && !candidates.isEmpty()) {
                own = own.cappedAtUnknown();
                reasons.add(IdentityReason.AUTHORITATIVE_SOURCE_IDENTITY_CONFLICT);
            }
            groups.sort(null);
            return new Association(CorrelationOutcome.AMBIGUOUS, own, null, null, ruleIds, values, candidates, unresolved,
                    groups, reasons, Set.of(), null);
        }
        String v = p.values.first();
        ObjectState anchor = anchors.get(v);
        if (anchor == null) {
            reasons.add(IdentityReason.REFERENCES_UNKNOWN_IDENTITY);
            if (authIncomplete) {
                reasons.add(IdentityReason.AUTHORITATIVE_SOURCE_INCOMPLETE);
            }
            return new Association(CorrelationOutcome.UNRESOLVED, own, null, null, ruleIds, values, List.of(), List.of(v),
                    List.of(), reasons, Set.of(), null);
        }

        // A claim: its basis (§6.4), then the shared-identifier stage (§6.5).
        List<String> trustedBasis = new ArrayList<>();
        List<String> candidateBasis = new ArrayList<>();
        boolean trustedWithoutValue = false;
        for (CorrelationRule r : p.rules) {
            Set<String> vr = p.perRule.get(r.id());
            if (r.trusted() && vr.equals(Set.of(v))) {
                trustedBasis.add(r.id());
            } else if (r.trusted()) {
                trustedWithoutValue = true;
            } else if (vr.equals(Set.of(v))) {
                candidateBasis.add(r.id());
            }
        }
        boolean trusted = !trustedBasis.isEmpty();
        Claimants all = claimants.get(p.ref.source() + "\u0000" + v);
        List<String> groups = all.group() == null ? List.of() : List.of(all.group().key());
        ClaimDecision decision = decideClaim(blocking(p.state.applicability()), trusted, all.blocking(), all.retired());
        reasons.addAll(decision.reasons());
        if (!trusted && trustedWithoutValue && decision.outcome() != CorrelationOutcome.AMBIGUOUS) {
            reasons.add(IdentityReason.TRUSTED_BINDING_WITHOUT_IDENTIFIER);
        }
        EvidenceCurrency currency = EvidenceCurrency.combine(p.state.applicability(), anchor.applicability());
        if (authConflict) {
            currency = currency.cappedAtUnknown();
            reasons.add(IdentityReason.AUTHORITATIVE_SOURCE_IDENTITY_CONFLICT);
        }
        if (principalConflict) {
            currency = currency.cappedAtUnknown();
        }
        PrincipalRef anchorRef = ref(anchor);
        String identityId = IdentityId.of(anchorRef);
        List<String> basis = new ArrayList<>(trusted ? trustedBasis : candidateBasis);
        if (decision.outcome() == CorrelationOutcome.AMBIGUOUS) {
            return new Association(CorrelationOutcome.AMBIGUOUS, currency, null, null, basis, values,
                    List.of(new Candidate(identityId, anchorRef, v)), List.of(), groups, reasons, Set.of(),
                    evidence(anchor));
        }
        EnumSet<IdentityReason> qualifications = EnumSet.of(IdentityReason.CROSS_SOURCE_EVIDENCE_NOT_SIMULTANEOUS);
        if (!authVerified) {
            qualifications.add(IdentityReason.AUTHORITATIVE_SOURCE_IDENTITY_NOT_VERIFIED);
        }
        return new Association(decision.outcome(), currency, identityId, anchorRef, basis, values, List.of(), List.of(),
                groups, reasons, qualifications, evidence(anchor));
    }

    // --- Classification ------------------------------------------------------------------------------

    static Classification classify(NativeKind kind, ObjectState o, Association a, EvidenceCurrency own) {
        EnumSet<IdentityReason> reasons = EnumSet.of(IdentityReason.USAGE_NOT_OBSERVED);
        Map<String, String> f = facts(o);
        if (kind == NativeKind.PG_LOGIN_ROLE) {
            reasons.add(IdentityReason.ROLE_MAY_ALSO_ACT_AS_GROUP);
            if ("true".equals(f.get("predefined"))) {
                reasons.add(IdentityReason.PREDEFINED_ROLE);
            }
        }
        if (kind.entityKind() == EntityKind.PRINCIPAL_REFERENCE) {
            reasons.add(IdentityReason.REFERENCE_OCCURRENCE_ONLY);
        }
        if (kind.groupLike()) {
            return new Classification(kind, kind.technicalClass(), OperatorIndication.NOT_APPLICABLE,
                    ClassificationBasis.NONE, own, reasons);
        }
        if (kind.technicalClass() == TechnicalClass.WORKLOAD_TYPE) {
            return new Classification(kind, kind.technicalClass(), OperatorIndication.NON_HUMAN_BY_NATIVE_TYPE,
                    ClassificationBasis.NATIVE_TYPE, own, reasons);
        }
        boolean spn = kind == NativeKind.AD_USER && "true".equals(f.get("has_service_principal_name"));
        if (a.outcome() == CorrelationOutcome.CONFIRMED) {
            if (spn) {
                reasons.add(IdentityReason.SERVICE_INDICATOR_PRESENT);
            }
            // The classification keeps the association's currency: never an unqualified human association (R04).
            return new Classification(kind, kind.technicalClass(), OperatorIndication.HUMAN_ASSOCIATED,
                    ClassificationBasis.ASSOCIATION, a.currency(), reasons);
        }
        if (spn) {
            return new Classification(kind, kind.technicalClass(), OperatorIndication.SERVICE_INDICATED,
                    ClassificationBasis.ATTRIBUTE_INDICATOR, own, reasons);
        }
        return new Classification(kind, kind.technicalClass(), OperatorIndication.UNDETERMINED, ClassificationBasis.NONE,
                own, reasons);
    }

    /** Canonical order of a reference's links: by ServiceAccount, then link and endpoint evidence. */
    static final Comparator<ServiceAccountLink> LINK_ORDER = Comparator.comparing(ServiceAccountLink::serviceAccount)
            .thenComparing(ServiceAccountLink::applicability).thenComparing(ServiceAccountLink::endpointResolved)
            .thenComparing(l -> l.endpointApplicability() == null ? -1 : l.endpointApplicability().ordinal());

    private static ReferenceDetail reference(Pre p, Map<PrincipalRef, List<BindingOccurrence>> bindings,
            Map<PrincipalRef, List<ServiceAccountLink>> accounts) {
        Map<String, String> f = facts(p.state);
        List<BindingOccurrence> occurrences = new ArrayList<>(bindings.getOrDefault(p.ref, List.of()));
        occurrences.sort(Comparator.comparing(BindingOccurrence::binding).thenComparing(BindingOccurrence::applicability));
        List<ServiceAccountLink> links = new ArrayList<>(accounts.getOrDefault(p.ref, List.of()));
        links.sort(LINK_ORDER);
        return new ReferenceDetail(f.get("kind"), f.get("name"), f.get("namespace"), f.get("api_group"), occurrences, links);
    }

    // --- Helpers -------------------------------------------------------------------------------------

    static PrincipalRef ref(ObjectState o) {
        return new PrincipalRef(o.source(), o.type(), o.nativeId());
    }

    static Map<String, String> facts(ObjectState o) {
        return o.applicableVersion() == null ? Map.of() : o.applicableVersion().facts();
    }

    static Evidence evidence(ObjectState o) {
        List<String> codes = new ArrayList<>();
        for (Finding f : o.findings()) {
            codes.add(f.code());
        }
        return new Evidence(o.applicability(), codes, o.latestObservation() == null ? null : o.latestObservation().runId());
    }
}
