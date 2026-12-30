package io.identivyr.app.core.command;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;

class ReportNamesTest {

    private static final ReportNames NAMES = new ReportNames(Map.of("last_seen", "lastSeen"));

    @Test
    void theNamesOfTheTableAreWrittenAtEveryDepthAndNoValueIs() {
        assertThat(NAMES.named(Map.of("last_seen", "last_seen", "rows", List.of(Map.of("last_seen", 1), "last_seen"))))
                .isEqualTo(Map.of("lastSeen", "last_seen", "rows", List.of(Map.of("lastSeen", 1), "last_seen")));
    }

    @Test
    void aFieldThatTheTableDoesNotHaveIsADefectAndNotAnotherSpelling() {
        assertThatThrownBy(() -> NAMES.named(Map.of("rows", List.of(Map.of("first_seen", 1))))).isInstanceOf(IllegalStateException.class).hasMessageContaining("first_seen");
    }
}
