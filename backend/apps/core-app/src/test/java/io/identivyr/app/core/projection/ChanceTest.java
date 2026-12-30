package io.identivyr.app.core.projection;

import static org.assertj.core.api.Assertions.assertThat;

import java.util.List;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

class ChanceTest {

    private static final String DIGEST = "a75b64e7001319ea3" + "0".repeat(47);

    @Test
    @DisplayName("A short value that stands by chance in a digest, an instant or the number of the process is not found")
    void byChance() {
        String text = "{\"contentDigest\":\"" + DIGEST + "\",\"evaluatedAt\":\"2026-12-24T23:24:06.200123001Z\",\"at\":\"2026-12-24T23:24:06Z\"} "
                + "{\"process\":{\"pid\":20012,\"thread\":{\"name\":\"main\"}},\"message\":\"Starting X using Java 25 with PID 20012 (started by a)\"}";
        assertThat(text).contains("e7001", "20012");
        assertThat(Chance.without(text)).isEqualTo("{\"contentDigest\":\"#\",\"evaluatedAt\":\"#\",\"at\":\"#\"} "
                + "{\"process\":{\"pid\":#,\"thread\":{\"name\":\"main\"}},\"message\":\"Starting X using Java 25 with PID # (started by a)\"}");
    }

    @Test
    @DisplayName("Observed content stays, wherever it stands: also beside those values and in what only resembles them")
    void observed() {
        for (String text : List.of("{\"id\":\"e7001\"}", "urn:hr:e7001", "xe7001y", DIGEST + " e7001", DIGEST + ":e7001", DIGEST + "e7001", "e7001" + DIGEST,
                DIGEST.substring(1), DIGEST + "0", DIGEST.toUpperCase() + "e7001", "2026-12-24T23:24:06.1Ze7001", "2026-12-24e7001",
                "{\"pid\":\"e7001\"}", "{\"pid\":1,\"uid\":\"e7001\"}", "with PID e7001")) {
            assertThat(Chance.without(text)).as(text).contains("e7001");
        }
        assertThat(Chance.without("{\"role\":20012,\"pid\":7} 5.20012 2026-12-24 20012")).isEqualTo("{\"role\":20012,\"pid\":#} 5.20012 2026-12-24 20012");
    }
}
