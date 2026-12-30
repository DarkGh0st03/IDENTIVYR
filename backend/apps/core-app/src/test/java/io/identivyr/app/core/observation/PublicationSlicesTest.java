package io.identivyr.app.core.observation;

import static org.assertj.core.api.Assertions.assertThat;

import io.identivyr.observation.ObservationBatch;
import org.junit.jupiter.api.Test;

/** The size of a publication's slices (R-1). What they contain is tested on PostgreSQL, by PublicationSlicingIT. */
class PublicationSlicesTest {

    @Test
    void aSliceHoldsAsMuchAsADeliveredBatch() {
        assertThat(JdbcObservationStore.PUBLICATION_SLICE).isEqualTo(ObservationBatch.MAX_ITEMS);
    }
}
