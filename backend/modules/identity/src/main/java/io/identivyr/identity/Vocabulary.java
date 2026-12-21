package io.identivyr.identity;

/** The small closed vocabularies of the identity model (ADR-043 §1, §6, §7). */
public final class Vocabulary {

    private Vocabulary() {
    }

    /** Inventory principal, or an observed reference occurrence (R03). */
    public enum EntityKind { PRINCIPAL, PRINCIPAL_REFERENCE }

    /** The native technical class, authoritative from the target. Says nothing about observed usage. */
    public enum TechnicalClass { ACCOUNT, WORKLOAD_TYPE, GROUP, REFERENCE }

    /** What the evidence indicates about who operates a principal; never verified usage. */
    public enum OperatorIndication { HUMAN_ASSOCIATED, NON_HUMAN_BY_NATIVE_TYPE, SERVICE_INDICATED, UNDETERMINED, NOT_APPLICABLE }

    /** The basis of an operator indication. */
    public enum ClassificationBasis { ASSOCIATION, NATIVE_TYPE, ATTRIBUTE_INDICATOR, NONE }

    /** What the evidence links (§7.1). */
    public enum CorrelationOutcome { CONFIRMED, CANDIDATE, AMBIGUOUS, UNRESOLVED, UNSUPPORTED, NOT_APPLICABLE }

    /** Accountable ownership: never derived in M1.4c (ADR-043 §7). */
    public enum Ownership { UNDETERMINED }

    /**
     * The native kind of a principal or reference, with its entity kind and technical class (§6.8).
     */
    public enum NativeKind {
        AD_USER(EntityKind.PRINCIPAL, TechnicalClass.ACCOUNT),
        AD_COMPUTER(EntityKind.PRINCIPAL, TechnicalClass.WORKLOAD_TYPE),
        AD_MANAGED_SERVICE_ACCOUNT(EntityKind.PRINCIPAL, TechnicalClass.WORKLOAD_TYPE),
        AD_GROUP(EntityKind.PRINCIPAL, TechnicalClass.GROUP),
        PG_LOGIN_ROLE(EntityKind.PRINCIPAL, TechnicalClass.ACCOUNT),
        PG_NOLOGIN_ROLE(EntityKind.PRINCIPAL, TechnicalClass.GROUP),
        PG_PREDEFINED_ROLE(EntityKind.PRINCIPAL, TechnicalClass.GROUP),
        K8S_SERVICE_ACCOUNT(EntityKind.PRINCIPAL, TechnicalClass.WORKLOAD_TYPE),
        K8S_USER_REFERENCE(EntityKind.PRINCIPAL_REFERENCE, TechnicalClass.REFERENCE),
        K8S_GROUP_REFERENCE(EntityKind.PRINCIPAL_REFERENCE, TechnicalClass.REFERENCE),
        K8S_SERVICE_ACCOUNT_REFERENCE(EntityKind.PRINCIPAL_REFERENCE, TechnicalClass.REFERENCE),
        K8S_OTHER_REFERENCE(EntityKind.PRINCIPAL_REFERENCE, TechnicalClass.REFERENCE);

        private final EntityKind entityKind;
        private final TechnicalClass technicalClass;

        NativeKind(EntityKind entityKind, TechnicalClass technicalClass) {
            this.entityKind = entityKind;
            this.technicalClass = technicalClass;
        }

        public EntityKind entityKind() {
            return entityKind;
        }

        public TechnicalClass technicalClass() {
            return technicalClass;
        }

        /** Groups and group references: never associated with a person. */
        public boolean groupLike() {
            return technicalClass == TechnicalClass.GROUP || this == K8S_GROUP_REFERENCE;
        }
    }
}
