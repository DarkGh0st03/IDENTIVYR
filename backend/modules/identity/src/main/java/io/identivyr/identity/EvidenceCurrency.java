package io.identivyr.identity;

import io.identivyr.observation.projection.Projection.Applicability;
import io.identivyr.observation.projection.Projection.IdentityConfidence;

/**
 * How current the evidence supporting a conclusion is (ADR-043 §6, review R04). Computed from the
 * projection's applicability only: health, partial runs and coverage are never reinterpreted here.
 */
public enum EvidenceCurrency {
    CONTEMPORARY,
    UNCERTAIN,
    UNKNOWN,
    HISTORICAL;

    /** The currency of one end, from its projected applicability. */
    public static EvidenceCurrency of(Applicability a) {
        return switch (a) {
            case CONTEMPORARY -> CONTEMPORARY;
            case UNCERTAIN -> UNCERTAIN;
            case UNKNOWN -> UNKNOWN;
            case NOT_OBSERVED_IN_COMPLETE_RUN, HISTORICAL_ONLY -> HISTORICAL;
        };
    }

    /** Precedence HISTORICAL &gt; UNKNOWN &gt; UNCERTAIN &gt; CONTEMPORARY over every end. */
    public static EvidenceCurrency combine(Applicability... ends) {
        EvidenceCurrency worst = CONTEMPORARY;
        for (Applicability a : ends) {
            EvidenceCurrency c = of(a);
            if (c.ordinal() > worst.ordinal()) {
                worst = c;
            }
        }
        return worst;
    }

    /** A source-identity conflict caps the currency at UNKNOWN (§7.2 guard). */
    public EvidenceCurrency cappedAtUnknown() {
        return this == HISTORICAL ? HISTORICAL : UNKNOWN;
    }

    /** Whether a source's identity confidence is a conflict (the three conflict states of ADR-042). */
    public static boolean conflict(IdentityConfidence c) {
        return c == IdentityConfidence.CONFLICTS_WITH_CONFIGURATION || c == IdentityConfidence.CONFLICTS_WITH_BINDING
                || c == IdentityConfidence.CONFIGURATION_CONFLICTS_WITH_BINDING;
    }
}
