package io.identivyr.identity;

import io.identivyr.identity.Vocabulary.ClassificationBasis;
import io.identivyr.identity.Vocabulary.CorrelationOutcome;
import io.identivyr.identity.Vocabulary.EntityKind;
import io.identivyr.identity.Vocabulary.NativeKind;
import io.identivyr.identity.Vocabulary.OperatorIndication;
import io.identivyr.identity.Vocabulary.Ownership;
import io.identivyr.identity.Vocabulary.TechnicalClass;
import io.identivyr.observation.projection.Projection.Applicability;
import io.identivyr.observation.projection.Projection.DiscoveryHealth;
import io.identivyr.observation.projection.Projection.IdentityConfidence;
import java.time.Instant;
import java.util.Collections;
import java.util.EnumSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.UUID;

/** The result types of one identity evaluation (ADR-043 §6, §10). Immutable, canonically ordered. */
public final class Results {

    private Results() {
    }

    static Set<IdentityReason> reasons(Set<IdentityReason> r) {
        return Collections.unmodifiableSet(r.isEmpty() ? EnumSet.noneOf(IdentityReason.class) : EnumSet.copyOf(r));
    }

    /**
     * The projection's evidence about one end, as given (R04): applicability, finding codes and the run that
     * last observed it.
     */
    public record Evidence(Applicability applicability, List<String> findings, UUID latestRun) {

        public Evidence {
            findings = List.copyOf(findings);
        }
    }

    /** An identity a value references, among the candidates of an ambiguous association. */
    public record Candidate(String identityId, PrincipalRef anchor, String value) {
    }

    /**
     * The association of a principal with an identity (ADR-043 §4–§6).
     *
     * @param identityId the associated identity, for {@code CONFIRMED} and {@code CANDIDATE} only
     * @param basis the ids of the rules that support the claim (for {@code CONFIRMED}: the trusted bindings,
     *     whose authority assumption the association depends on)
     * @param identifierValues every identifier value the rules found, verbatim
     * @param candidates for {@code AMBIGUOUS}: every identity a value references
     * @param unresolvedValues values that reference no known identity
     * @param claimantGroups the keys of the shared claimant groups ({@link ClaimantGroup}) of the principal's
     *     values: one per value claimed by more than one principal of the principal's source; the claimants
     *     themselves are listed once, in the group, never per principal
     * @param qualifications conditions that travel with every conclusion drawn from the association
     * @param anchorEvidence the anchor's projected evidence: for {@code CONFIRMED} and {@code CANDIDATE}, the
     *     evidence of the associated identity's anchor; for an {@code AMBIGUOUS} claim with exactly one
     *     candidate (a shared identifier conflict), the evidence of that candidate's anchor, which does not
     *     associate the principal with it; otherwise {@code null}
     */
    public record Association(CorrelationOutcome outcome, EvidenceCurrency currency, String identityId, PrincipalRef anchor,
            List<String> basis, List<String> identifierValues, List<Candidate> candidates, List<String> unresolvedValues,
            List<String> claimantGroups, Set<IdentityReason> reasons, Set<IdentityReason> qualifications,
            Evidence anchorEvidence) {

        public Association {
            basis = List.copyOf(basis);
            identifierValues = List.copyOf(identifierValues);
            candidates = List.copyOf(candidates);
            unresolvedValues = List.copyOf(unresolvedValues);
            claimantGroups = List.copyOf(claimantGroups);
            reasons = Results.reasons(reasons);
            qualifications = Results.reasons(qualifications);
        }

        /**
         * The consumer predicate (ADR-043 §6): only {@code CONFIRMED} with {@code CONTEMPORARY} evidence is a
         * definitive current association, and it holds only under its basis and qualifications.
         */
        public boolean definitiveCurrent() {
            return outcome == CorrelationOutcome.CONFIRMED && currency == EvidenceCurrency.CONTEMPORARY;
        }

        /** The nested entries this association serializes. */
        int nestedEntries() {
            return basis.size() + identifierValues.size() + candidates.size() + unresolvedValues.size()
                    + claimantGroups.size();
        }
    }

    /**
     * The complete claimant set of one identifier value in one source, when more than one principal claims
     * it (ADR-043 §6.5): the shared, normalized ambiguity evidence. Every claimant, blocking or retired, is
     * listed once, in canonical order; each claimant's association names the group by its key.
     *
     * @param key {@code <source>/<identityId>}: the identity the value references, within the source
     * @param claimants every principal of {@code source} whose identifier values include {@code value}
     */
    public record ClaimantGroup(String key, String source, String identityId, String value, List<PrincipalRef> claimants) {

        public ClaimantGroup {
            claimants = List.copyOf(claimants);
        }

        public static String key(String source, String identityId) {
            return source + "/" + identityId;
        }
    }

    /** The classification of a principal or reference, with its basis and currency (R03, R04). */
    public record Classification(NativeKind nativeKind, TechnicalClass technicalClass, OperatorIndication operator,
            ClassificationBasis basis, EvidenceCurrency currency, Set<IdentityReason> reasons) {

        public Classification {
            reasons = Results.reasons(reasons);
        }
    }

    /** A binding in which a reference occurs, with the applicability of the observed link. */
    public record BindingOccurrence(PrincipalRef binding, Applicability applicability) {
    }

    /** The state of one observed link from a reference to a ServiceAccount, from its own evidence. */
    public enum LinkState {
        /** The link and the linked ServiceAccount are contemporary evidence. */
        CURRENT,
        /** The link or the linked ServiceAccount is observed by the latest evidence, but qualified or unknown. */
        UNCERTAIN,
        /** The link or the linked ServiceAccount was not observed by an eligible complete run, or is out of scope. */
        HISTORICAL,
        /** The linked ServiceAccount is not a projected object: the link names it, nothing more is known. */
        UNRESOLVED;

        public static LinkState of(Applicability link, boolean endpointResolved, Applicability endpoint) {
            if (!endpointResolved) {
                return UNRESOLVED;
            }
            if (historical(link) || historical(endpoint)) {
                return HISTORICAL;
            }
            return link == Applicability.CONTEMPORARY && endpoint == Applicability.CONTEMPORARY ? CURRENT : UNCERTAIN;
        }

        private static boolean historical(Applicability a) {
            return a == Applicability.NOT_OBSERVED_IN_COMPLETE_RUN || a == Applicability.HISTORICAL_ONLY;
        }
    }

    /**
     * One observed {@code k8s.subject-service-account} link of a reference, with its own provenance. A
     * reference may have several (a ServiceAccount deleted and recreated under the same namespace and name
     * has a new UID): all are kept, none is selected, and none establishes a principal.
     *
     * @param serviceAccount the linked ServiceAccount object (namespace and name resolved to a UID by the
     *     connector at observation time)
     * @param applicability the link relationship's applicability
     * @param endpointResolved whether the ServiceAccount is a projected object
     * @param endpointApplicability the ServiceAccount's applicability, when resolved
     */
    public record ServiceAccountLink(PrincipalRef serviceAccount, Applicability applicability, boolean endpointResolved,
            Applicability endpointApplicability, LinkState state) {
    }

    /**
     * The native reference of a principal reference (a Kubernetes binding subject) and its provenance, for
     * M2's interpretation. Never a claim that the referenced principal exists. {@code kind}, {@code name},
     * {@code namespace} and {@code apiGroup} are the subject as the binding states it: the reference itself,
     * needed to say what the binding grants to. No other attribute of a principal is carried.
     *
     * @param serviceAccounts every observed link to a ServiceAccount, canonically ordered (by ServiceAccount,
     *     then link applicability); empty when there is none
     */
    public record ReferenceDetail(String kind, String name, String namespace, String apiGroup,
            List<BindingOccurrence> bindings, List<ServiceAccountLink> serviceAccounts) {

        public ReferenceDetail {
            bindings = List.copyOf(bindings);
            serviceAccounts = List.copyOf(serviceAccounts);
        }
    }

    /** One principal or principal reference. */
    public record PrincipalResult(PrincipalRef ref, EntityKind entityKind, Classification classification,
            Association association, Ownership ownership, Set<IdentityReason> ownershipReasons, Evidence evidence,
            ReferenceDetail reference) {

        public PrincipalResult {
            ownershipReasons = Results.reasons(ownershipReasons);
        }

        /** The entries this result serializes: itself and its nested lists. */
        public int entries() {
            return 1 + association.nestedEntries()
                    + (reference == null ? 0 : reference.bindings().size() + reference.serviceAccounts().size());
        }
    }

    /** A principal's association with an identity, as listed under the identity. */
    public record IdentityAssociation(PrincipalRef principal, CorrelationOutcome outcome, EvidenceCurrency currency) {
    }

    /**
     * One organizational identity.
     *
     * @param employment the HR facts {@code employment_status}, {@code hire_date}, {@code termination_date}, verbatim
     */
    public record IdentityResult(String identityId, PrincipalRef anchor, Evidence anchorEvidence,
            Map<String, String> employment, List<IdentityAssociation> associations, Set<IdentityReason> findings) {

        public IdentityResult {
            employment = Collections.unmodifiableMap(new TreeMap<>(employment));
            associations = List.copyOf(associations);
            findings = Results.reasons(findings);
        }

        /** The entries this result serializes: itself and its associations. */
        public int entries() {
            return 1 + associations.size();
        }
    }

    /** The authoritative identity source as the evaluation found it; never manufactured. */
    public record AuthoritativeSource(boolean configured, String source, DiscoveryHealth health,
            IdentityConfidence identityConfidence, boolean incomplete) {
    }

    /** A source, evaluated or not (and why). */
    public record SourceResult(String source, String connectorType, boolean evaluated, String reason, long objectsScanned,
            int principals, int references, int anchors) {
    }

    /**
     * An enabled rule as the evaluation applied it, with its approval reference (ADR-043 §4): with the
     * authoritative source and the laboratory flag, the complete input of
     * {@link IdentityConfiguration#digest()}, which anyone can recompute from the context
     * ({@link IdentityConfiguration#digest(String, boolean, List)}).
     */
    public record RuleBinding(String id, boolean trusted, String source, String principalType, List<String> attributes,
            String authoritativeSource, String approval, String approvalScope) {

        public RuleBinding {
            attributes = List.copyOf(attributes);
        }
    }

    /**
     * The evaluation context and its digest (R05): the same context digest means the same evaluator, time,
     * projection configuration, epochs and identity configuration (whose digest covers every enabled rule
     * with its approval reference). The evaluation bounds are not part of it: a bound never changes a
     * result, it only refuses one.
     *
     * @param authoritativeSource the configured authoritative source, or null
     * @param laboratory the configuration's laboratory flag
     * @param rules every enabled rule, ordered by id, as {@link IdentityConfiguration#digest()} covers it
     */
    public record Context(String evaluatorVersion, Instant evaluatedAt, String projectionConfigurationDigest,
            Map<String, String> epochs, String identityConfigurationDigest, String authoritativeSource, boolean laboratory,
            List<RuleBinding> rules, String evaluationContextDigest) {

        public Context {
            epochs = Collections.unmodifiableMap(new TreeMap<>(epochs));
            rules = List.copyOf(rules);
        }

        /** The ids of the enabled rules, ordered. */
        public List<String> enabledRules() {
            return rules.stream().map(RuleBinding::id).toList();
        }
    }

    /** What one evaluation scanned, against its bounds. */
    public record Scan(long objectsScanned, long relationshipsScanned, int anchors, int principals, int claims) {
    }

    /**
     * One complete evaluation.
     *
     * @param claimantGroups the shared claimant groups, ordered by key
     * @param contentDigest SHA-256 of the canonical encoding of every component but the context (scan
     *     counts, claimant groups, run ids and findings included): equal for an identical context with
     *     identical evidence
     * @param semanticDigest SHA-256 of the semantic outcomes only: equal across repeated unchanged discovery
     *     while the evidence keeps its meaning and freshness
     */
    public record CorrelationResult(Context context, AuthoritativeSource authoritativeSource, List<SourceResult> sources,
            List<IdentityResult> identities, List<PrincipalResult> principals, List<PrincipalResult> references,
            List<ClaimantGroup> claimantGroups, Scan scan, String contentDigest, String semanticDigest) {

        public CorrelationResult {
            sources = List.copyOf(sources);
            identities = List.copyOf(identities);
            principals = List.copyOf(principals);
            references = List.copyOf(references);
            claimantGroups = List.copyOf(claimantGroups);
        }

        /**
         * Every entry the complete result serializes: identities with their associations, principals and
         * references with their nested lists, claimant groups with their claimants. The bound
         * {@code max-result-entries} and the API's listing limit apply to this count.
         */
        public int entries() {
            return entries(identities, principals, references, claimantGroups);
        }

        static int entries(List<IdentityResult> identities, List<PrincipalResult> principals,
                List<PrincipalResult> references, List<ClaimantGroup> groups) {
            long n = 0;
            for (IdentityResult i : identities) {
                n += i.entries();
            }
            for (List<PrincipalResult> list : List.of(principals, references)) {
                for (PrincipalResult p : list) {
                    n += p.entries();
                }
            }
            for (ClaimantGroup g : groups) {
                n += 1 + g.claimants().size();
            }
            return (int) Math.min(n, Integer.MAX_VALUE);
        }
    }
}
