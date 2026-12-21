package io.identivyr.identity;

import static org.assertj.core.api.Assertions.assertThat;

import io.identivyr.identity.Results.Association;
import io.identivyr.identity.Vocabulary.CorrelationOutcome;
import io.identivyr.observation.projection.Projection.Applicability;
import java.util.List;
import java.util.Set;
import org.junit.jupiter.api.Test;

/** C-58: the complete outcome × currency matrix and the consumer predicate (R04); and the currency precedence. */
class ConsumerPredicateTest {

    @Test
    void onlyConfirmedAndContemporaryIsDefinitiveCurrent() {
        int cells = 0;
        for (CorrelationOutcome o : CorrelationOutcome.values()) {
            for (EvidenceCurrency c : EvidenceCurrency.values()) {
                Association a = new Association(o, c, null, null, List.of(), List.of(), List.of(), List.of(), List.of(),
                        Set.of(), Set.of(), null);
                assertThat(a.definitiveCurrent()).as(o + " x " + c)
                        .isEqualTo(o == CorrelationOutcome.CONFIRMED && c == EvidenceCurrency.CONTEMPORARY);
                cells++;
            }
        }
        assertThat(cells).isEqualTo(24);
    }

    @Test
    void currencyPrecedenceIsHistoricalThenUnknownThenUncertain() {
        Applicability c = Applicability.CONTEMPORARY;
        assertThat(EvidenceCurrency.combine(c, c)).isEqualTo(EvidenceCurrency.CONTEMPORARY);
        assertThat(EvidenceCurrency.combine(c, Applicability.UNCERTAIN)).isEqualTo(EvidenceCurrency.UNCERTAIN);
        assertThat(EvidenceCurrency.combine(Applicability.UNCERTAIN, Applicability.UNKNOWN)).isEqualTo(EvidenceCurrency.UNKNOWN);
        assertThat(EvidenceCurrency.combine(Applicability.UNKNOWN, Applicability.HISTORICAL_ONLY))
                .isEqualTo(EvidenceCurrency.HISTORICAL);
        assertThat(EvidenceCurrency.combine(c, Applicability.NOT_OBSERVED_IN_COMPLETE_RUN)).isEqualTo(EvidenceCurrency.HISTORICAL);
        assertThat(EvidenceCurrency.CONTEMPORARY.cappedAtUnknown()).isEqualTo(EvidenceCurrency.UNKNOWN);
        assertThat(EvidenceCurrency.UNCERTAIN.cappedAtUnknown()).isEqualTo(EvidenceCurrency.UNKNOWN);
        assertThat(EvidenceCurrency.HISTORICAL.cappedAtUnknown()).isEqualTo(EvidenceCurrency.HISTORICAL);
    }
}
