package io.identivyr.app.core.observation;

import static org.assertj.core.api.Assertions.assertThat;

import io.identivyr.app.core.observation.JdbcObservationStore.Slice;
import java.util.ArrayList;
import java.util.List;
import java.util.Random;
import org.junit.jupiter.api.Test;

/** How a publication is split into statements (R-1): whole delivered batches, in order, bounded. */
class PublicationSlicesTest {

    private static List<Slice> slices(int max, int... counts) {
        return JdbcObservationStore.slices(counts, max);
    }

    @Test
    void nothingToPublishNeedsNoStatement() {
        assertThat(slices(10)).isEmpty();
        assertThat(slices(10, 0)).isEmpty();
        assertThat(slices(10, 0, 0, 0)).isEmpty();
    }

    @Test
    void theLimitIsInclusiveAndOneMoreStartsAnotherSlice() {
        assertThat(slices(10, 9)).containsExactly(new Slice(0, 0));
        assertThat(slices(10, 4, 6)).containsExactly(new Slice(0, 1));
        assertThat(slices(10, 4, 7)).containsExactly(new Slice(0, 0), new Slice(1, 1));
        assertThat(slices(10, 10, 10, 1)).containsExactly(new Slice(0, 0), new Slice(1, 1), new Slice(2, 2));
    }

    @Test
    void batchesOfTheOtherKindAreSkippedAtTheEdges() {
        assertThat(slices(10, 0, 0, 5, 0, 5, 0, 1, 0)).containsExactly(new Slice(2, 4), new Slice(6, 6));
    }

    @Test
    void aBatchIsNeverDividedAndTheTotalDoesNotOverflow() {
        assertThat(slices(3, 2, 5, 1)).containsExactly(new Slice(0, 0), new Slice(1, 1), new Slice(2, 2));
        assertThat(slices(Integer.MAX_VALUE, Integer.MAX_VALUE, 1)).containsExactly(new Slice(0, 0), new Slice(1, 1));
    }

    @Test
    void everyBatchIsPublishedExactlyOnceInOrderAndWithinTheLimit() {
        Random random = new Random(20261222);
        for (int n = 0; n < 2000; n++) {
            int max = 1 + random.nextInt(20);
            int[] counts = random.ints(random.nextInt(30), 0, max + 1).toArray();
            List<Integer> published = new ArrayList<>();
            int before = -1;
            for (Slice s : JdbcObservationStore.slices(counts, max)) {
                assertThat(s.first()).isGreaterThan(before).isLessThanOrEqualTo(s.last());
                int held = 0;
                for (int i = s.first(); i <= s.last(); i++) {
                    held += counts[i];
                    if (counts[i] > 0) {
                        published.add(i);
                    }
                }
                assertThat(held).isPositive().isLessThanOrEqualTo(max);
                before = s.last();
            }
            List<Integer> expected = new ArrayList<>();
            for (int i = 0; i < counts.length; i++) {
                if (counts[i] > 0) {
                    expected.add(i);
                }
            }
            assertThat(published).isEqualTo(expected);
        }
    }

    @Test
    void theDefaultSliceHoldsAnyDeliveredBatch() {
        assertThat(JdbcObservationStore.PUBLICATION_SLICE).isEqualTo(io.identivyr.observation.ObservationBatch.MAX_ITEMS);
    }
}
