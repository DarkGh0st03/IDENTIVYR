package io.identivyr.identity;

/**
 * Stable reason codes of the identity derivation (ADR-043 §4–§7). Correlation reasons,
 * qualifications, classification reasons, identity findings and ownership reasons share one vocabulary.
 */
public enum IdentityReason {
    // Correlation basis
    TRUSTED_BINDING("trusted-binding"),
    CANDIDATE_RULE("candidate-rule"),
    TRUSTED_BINDING_WITHOUT_IDENTIFIER("trusted-binding-without-identifier"),
    // Correlation outcome
    NO_IDENTIFIER("no-identifier"),
    IDENTIFIERS_DISAGREE("identifiers-disagree"),
    RULES_DISAGREE("rules-disagree"),
    REFERENCES_UNKNOWN_IDENTITY("references-unknown-identity"),
    AUTHORITATIVE_SOURCE_INCOMPLETE("authoritative-source-incomplete"),
    SHARED_IDENTIFIER("shared-identifier"),
    RETIRED_CLAIMANT_PRESENT("retired-claimant-present"),
    CURRENT_CLAIMANT_PRESENT("current-claimant-present"),
    NO_RULE_ENABLED("no-rule-enabled"),
    NO_IDENTIFIER_EVIDENCE("no-identifier-evidence"),
    NO_AUTHORITATIVE_IDENTITY_SOURCE("no-authoritative-identity-source"),
    NOT_ASSOCIATED_WITH_A_PERSON("not-associated-with-a-person"),
    // Currency guards
    AUTHORITATIVE_SOURCE_IDENTITY_CONFLICT("authoritative-source-identity-conflict"),
    PRINCIPAL_SOURCE_IDENTITY_CONFLICT("principal-source-identity-conflict"),
    // Qualifications (travel with every CONFIRMED and CANDIDATE association)
    AUTHORITATIVE_SOURCE_IDENTITY_NOT_VERIFIED("authoritative-source-identity-not-verified"),
    CROSS_SOURCE_EVIDENCE_NOT_SIMULTANEOUS("cross-source-evidence-not-simultaneous"),
    // Classification
    USAGE_NOT_OBSERVED("usage-not-observed"),
    ROLE_MAY_ALSO_ACT_AS_GROUP("role-may-also-act-as-group"),
    PREDEFINED_ROLE("predefined-role"),
    SERVICE_INDICATOR_PRESENT("service-indicator-present"),
    REFERENCE_OCCURRENCE_ONLY("reference-occurrence-only"),
    // Identity findings
    ANCHOR_HISTORICAL("anchor-historical"),
    SHARED_IDENTIFIER_CONFLICT("shared-identifier-conflict"),
    PRINCIPALS_IN_MULTIPLE_SOURCES("principals-in-multiple-sources"),
    // Ownership
    NO_OWNERSHIP_EVIDENCE_SOURCE("no-ownership-evidence-source");

    private final String code;

    IdentityReason(String code) {
        this.code = code;
    }

    public String code() {
        return code;
    }
}
