package io.identivyr.platform.security.requests;

import static org.assertj.core.api.Assertions.assertThatCode;
import static org.assertj.core.api.Assertions.assertThatIllegalArgumentException;

import io.identivyr.platform.security.requests.RequestLimitProperties.Rate;
import org.junit.jupiter.api.Test;

/** No number turns a limit off, or takes the threads that are for the others. */
class RequestLimitPropertiesTest {

    private static final Rate RATE = new Rate(60, 10);

    private static void of(int strangers, int person, int returns, int connections) {
        new RequestLimitProperties(RATE, RATE, RATE, RATE, strangers, person, returns, connections);
    }

    @Test
    void theNumbersHaveAnEnd() {
        assertThatCode(() -> of(100, 100, 50, 4096)).doesNotThrowAnyException();
        assertThatCode(() -> of(1, 1, 1, 1)).doesNotThrowAnyException();
        refused("strangers-at-once must be from 1 to 100", () -> of(101, 1, 1, 1), () -> of(0, 1, 1, 1));
        refused("person-at-once must be from 1 to 100", () -> of(1, 101, 1, 1), () -> of(1, 0, 1, 1));
        refused("returns-at-once must be from 1 to 50", () -> of(1, 1, 51, 1), () -> of(1, 1, 0, 1));
        refused("connections must be from 1 to 4096", () -> of(1, 1, 1, 4097), () -> of(1, 1, 1, 0));
    }

    @Test
    void theRatesHaveOneToo() {
        assertThatCode(() -> new Rate(60_000, 10_000)).doesNotThrowAnyException();
        refused("per-minute must be more than 0", () -> new Rate(0, 1), () -> new Rate(-1, 1), () -> new Rate(Double.NaN, 1), () -> new Rate(60_001, 1),
                () -> new Rate(1, 0), () -> new Rate(1, 10_001));
        refused("a rate is missing", () -> new RequestLimitProperties(null, RATE, RATE, RATE, 1, 1, 1, 1),
                () -> new RequestLimitProperties(RATE, null, RATE, RATE, 1, 1, 1, 1), () -> new RequestLimitProperties(RATE, RATE, null, RATE, 1, 1, 1, 1),
                () -> new RequestLimitProperties(RATE, RATE, RATE, null, 1, 1, 1, 1));
    }

    private static void refused(String message, Runnable... all) {
        for (Runnable each : all) {
            assertThatIllegalArgumentException().isThrownBy(each::run).withMessageContaining(message);
        }
    }
}
