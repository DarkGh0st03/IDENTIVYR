package io.identivyr.identity;

import java.time.Duration;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * The identity configuration (ADR-043 §4, §8), validated on construction. An
 * invalid configuration is refused with a message naming the rule and the condition, never degraded.
 *
 * @param authoritativeSource the authoritative identity source (an {@code hr-csv} source), or empty for
 *     classification-only evaluation
 * @param laboratory whether this is the controlled synthetic laboratory: required for any trusted binding
 * @param rules declared correlation rules, enabled or not
 * @param bounds the evaluation bounds
 */
public record IdentityConfiguration(Optional<String> authoritativeSource, boolean laboratory, List<CorrelationRule> rules,
        EvaluationBounds bounds) {

    public static final String AUTHORITATIVE_CONNECTOR_TYPE = "hr-csv";
    public static final String ANCHOR_TYPE = "hr.employee";
    public static final String APPROVAL_SCOPE = "synthetic-laboratory";

    /** The identifier attributes a rule may name, per principal type (fixed in code: R02). */
    public static final Map<String, Set<String>> ALLOWED_ATTRIBUTES = Map.of(
            "ad.user", Set.of("employee_id", "employee_number"));

    /** The connector type a rule's source must have, per principal type. */
    public static final Map<String, String> RULE_CONNECTOR_TYPES = Map.of("ad.user", "active-directory");

    /** Names and contact attributes: refused with an explicit message (they are outside the allow-list anyway). */
    static final Set<String> NAME_ATTRIBUTES = Set.of("name", "display_name", "sam_account_name", "user_principal_name",
            "mail", "email", "distinguished_name", "title", "given_name", "surname", "cn");

    private static final Pattern ID = Pattern.compile("[a-z][a-z0-9-]{0,62}");
    private static final Pattern SOURCE = Pattern.compile("[a-z][a-z0-9-]{0,62}");
    private static final Pattern APPROVAL = Pattern.compile("[\\x20-\\x7e]{1,200}");

    public IdentityConfiguration {
        authoritativeSource = authoritativeSource == null ? Optional.empty() : authoritativeSource;
        rules = rules == null ? List.of() : List.copyOf(rules);
        bounds = bounds == null ? EvaluationBounds.laboratory() : bounds;
        authoritativeSource.ifPresent(s -> require(SOURCE.matcher(s).matches(),
                "identivyr.identity.authoritative-source is not a valid source key"));
        Set<String> ids = new HashSet<>();
        for (CorrelationRule r : rules) {
            validate(r, authoritativeSource, laboratory);
            require(ids.add(r.id()), "identity rule " + r.id() + ": duplicate id");
        }
    }

    /** No authoritative source, no rules: every evaluation is classification-only. */
    public static IdentityConfiguration classificationOnly() {
        return new IdentityConfiguration(Optional.empty(), false, List.of(), EvaluationBounds.laboratory());
    }

    /** The enabled rules, ordered by id. */
    public List<CorrelationRule> enabledRules() {
        return rules.stream().filter(CorrelationRule::enabled).sorted(Comparator.comparing(CorrelationRule::id)).toList();
    }

    /** The enabled rules as the evaluation context reports them, ordered by id. */
    public List<Results.RuleBinding> ruleBindings() {
        return enabledRules().stream().map(r -> new Results.RuleBinding(r.id(), r.trusted(), r.source(), r.principalType(),
                r.attributes(), r.authoritativeSource(), r.approval(), r.approvalScope())).toList();
    }

    /**
     * The digest of everything that can change a result: the authoritative source, the laboratory flag and
     * every enabled rule with its approval reference. The bounds are not part of it: a bound only refuses,
     * it never changes a result.
     */
    public String digest() {
        return digest(authoritativeSource.orElse(null), laboratory, ruleBindings());
    }

    /**
     * The configuration digest from the values an evaluation context reports ({@code authoritativeSource},
     * {@code laboratory}, {@code rules}): the reproducible identification of the approved bindings an
     * evaluation applied. Encoding: the canonical encoding (tagged, length-prefixed) of the domain
     * {@code idv-identity-configuration/1}, the authoritative source (or null), the laboratory flag, the
     * number of rules, then per rule in id order: id, trusted, source, principal type, the attributes
     * joined with {@code ","} (sorted), authoritative source, approval reference, approval scope.
     */
    public static String digest(String authoritativeSource, boolean laboratory, List<Results.RuleBinding> rules) {
        Canonical c = new Canonical("idv-identity-configuration/1");
        c.value(authoritativeSource).value(laboratory);
        c.value(rules.size());
        for (Results.RuleBinding r : rules) {
            c.value(r.id()).value(r.trusted()).value(r.source()).value(r.principalType())
                    .value(String.join(",", r.attributes())).value(r.authoritativeSource())
                    .value(r.approval()).value(r.approvalScope());
        }
        return c.hex();
    }

    private static void validate(CorrelationRule r, Optional<String> authoritative, boolean laboratory) {
        String name = "identity rule " + (r.id() == null ? "(no id)" : r.id());
        require(r.id() != null && ID.matcher(r.id()).matches(), name + ": id must match [a-z][a-z0-9-]{0,62}");
        require(r.source() != null && SOURCE.matcher(r.source()).matches(), name + ": source is missing or invalid");
        Set<String> allowed = ALLOWED_ATTRIBUTES.get(r.principalType());
        require(allowed != null, name + ": principal type " + r.principalType() + " has no supported identifier attributes");
        require(!r.attributes().isEmpty(), name + ": no attributes");
        for (String a : r.attributes()) {
            require(!NAME_ATTRIBUTES.contains(a), name + ": attribute " + a
                    + " is a name or contact attribute; names, account names and e-mail addresses never establish an association");
            require(allowed.contains(a), name + ": attribute " + a + " is not an identifier attribute of " + r.principalType());
        }
        require(authoritative.isPresent(), name + ": no authoritative identity source is configured");
        require(authoritative.get().equals(r.authoritativeSource()),
                name + ": authoritative-source must name the configured authoritative source " + authoritative.get());
        require(!r.source().equals(authoritative.get()), name + ": the rule's source is the authoritative source");
        if (r.trusted()) {
            require(r.approval() != null && APPROVAL.matcher(r.approval()).matches(),
                    name + ": a trusted binding needs a printable, non-secret approval reference (at most 200 characters)");
            require(APPROVAL_SCOPE.equals(r.approvalScope()),
                    name + ": a trusted binding is authorized only with approval-scope " + APPROVAL_SCOPE);
            require(!r.enabled() || laboratory,
                    name + ": a trusted binding may be enabled only in the controlled synthetic laboratory (laboratory: true)");
        }
    }

    private static void require(boolean condition, String message) {
        if (!condition) {
            throw new IllegalArgumentException(message);
        }
    }

    /**
     * A correlation rule (ADR-043 §4): in {@code source}, the {@code attributes} of principals of
     * {@code principalType} reference native ids of the authoritative source's anchor type.
     *
     * @param enabled false by default: a declared rule does nothing until enabled
     * @param trusted a trusted binding; otherwise a candidate rule, which can only produce candidates
     * @param approval a non-secret reference to the approval decision (a decision record, not proof)
     * @param approvalScope must be {@code synthetic-laboratory} for a trusted binding
     */
    public record CorrelationRule(String id, boolean enabled, boolean trusted, String source, String principalType,
            List<String> attributes, String authoritativeSource, String approval, String approvalScope) {

        public CorrelationRule {
            attributes = attributes == null ? List.of() : List.copyOf(new ArrayList<>(new java.util.TreeSet<>(attributes)));
        }
    }

    /**
     * Evaluation bounds (ADR-043 §8, review R06). An evaluation that would exceed any of them is
     * refused as a whole, never truncated. The laboratory values are documented configuration limits, not
     * performance acceptance thresholds.
     *
     * @param maxResultEntries the most entries of the complete result, nested lists included
     *     ({@link Results.CorrelationResult#entries()})
     * @param maxNestedEntries the most entries of any one nested list: the claimants of one identifier value
     *     in one source, the associations of one identity, the binding occurrences or ServiceAccount links of
     *     one reference. Checked before the list is built. (A principal's candidates are at most its
     *     rules' identifier attributes: bounded by the configuration.)
     * @param maxEvaluationTime checked between projection pages and throughout correlation and digest
     *     construction; a projection query already running is not interrupted by it
     */
    public record EvaluationBounds(int maxSources, long maxObjectsScanned, long maxRelationshipsScanned, int maxAnchors,
            int maxPrincipals, int maxClaims, int maxResultEntries, int maxNestedEntries, Duration maxEvaluationTime,
            int pageSize) {

        public EvaluationBounds {
            positive(maxSources, "max-sources");
            positive(maxObjectsScanned, "max-objects-scanned");
            positive(maxRelationshipsScanned, "max-relationships-scanned");
            positive(maxAnchors, "max-anchors");
            positive(maxPrincipals, "max-principals");
            positive(maxClaims, "max-claims");
            positive(maxResultEntries, "max-result-entries");
            positive(maxNestedEntries, "max-nested-entries");
            positive(pageSize, "page-size");
            require(maxEvaluationTime != null && !maxEvaluationTime.isNegative() && !maxEvaluationTime.isZero(),
                    "identivyr.identity.bounds.max-evaluation-time must be positive");
        }

        /** The laboratory configuration limits (batch). */
        public static EvaluationBounds laboratory() {
            return new EvaluationBounds(16, 200_000, 200_000, 20_000, 100_000, 100_000, 250_000, 10_000,
                    Duration.ofSeconds(120), 500);
        }

        public EvaluationBounds withMaxEvaluationTime(Duration d) {
            return new EvaluationBounds(maxSources, maxObjectsScanned, maxRelationshipsScanned, maxAnchors, maxPrincipals,
                    maxClaims, maxResultEntries, maxNestedEntries, d, pageSize);
        }

        public EvaluationBounds withMaxNestedEntries(int n) {
            return new EvaluationBounds(maxSources, maxObjectsScanned, maxRelationshipsScanned, maxAnchors, maxPrincipals,
                    maxClaims, maxResultEntries, n, maxEvaluationTime, pageSize);
        }

        private static void positive(long v, String name) {
            require(v > 0, "identivyr.identity.bounds." + name + " must be positive");
        }
    }
}
