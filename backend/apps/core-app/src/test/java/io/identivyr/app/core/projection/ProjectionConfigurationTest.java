package io.identivyr.app.core.projection;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.identivyr.app.core.projection.ProjectionCursor.InvalidCursorException;
import io.identivyr.app.core.projection.ProjectionCursor.Position;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/** Freshness configuration and page cursors of the projection (M1.4b). */
class ProjectionConfigurationTest {

    @Test
    @DisplayName("Thresholds resolve per source, then per connector type, then the default; lab defaults apply otherwise")
    void thresholdResolution() {
        ProjectionProperties p = new ProjectionProperties(new ProjectionProperties.Freshness(Duration.ofHours(12),
                Map.of("kubernetes", Duration.ofMinutes(30)), Map.of("k8s-prod", Duration.ofMinutes(5))), null, null);
        assertThat(p.threshold("k8s-prod", "kubernetes")).isEqualTo(Duration.ofMinutes(5));
        assertThat(p.threshold("k8s-lab", "kubernetes")).isEqualTo(Duration.ofMinutes(30));
        assertThat(p.threshold("pg-lab", "postgresql")).isEqualTo(Duration.ofHours(6));
        assertThat(p.threshold("x", "generic-ci")).isEqualTo(Duration.ofHours(12));
        ProjectionProperties defaults = new ProjectionProperties(null, null, null);
        assertThat(defaults.threshold("hr", "hr-csv")).isEqualTo(Duration.ofDays(1));
        assertThat(defaults.threshold("ad", "active-directory")).isEqualTo(Duration.ofHours(6));
        assertThat(defaults.threshold("x", "unknown-type")).isEqualTo(Duration.ofDays(1));
    }

    @Test
    @DisplayName("Thresholds outside [1 minute, 30 days], page sizes and listed runs outside [1, 1000] are refused at startup")
    void bounds() {
        assertThatThrownBy(() -> new ProjectionProperties.Freshness(Duration.ofSeconds(59), null, null))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> new ProjectionProperties.Freshness(null, Map.of("kubernetes", Duration.ofDays(31)), null))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> new ProjectionProperties(null, 0, null)).isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> new ProjectionProperties(null, 1001, null)).isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> new ProjectionProperties(null, null, 0)).isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> new ProjectionProperties(null, null, 1001)).isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    @DisplayName("A cursor is accepted only unmodified, for its own listing, by the process that issued it, within ten minutes")
    void cursors() {
        ProjectionCursor cursors = new ProjectionCursor();
        Instant at = Instant.parse("2026-11-02T08:00:00Z");
        String token = cursors.encode(new Position(at, "hr-lab", "objects", "abc", List.of("hr.employee", "e1")));
        Position p = cursors.decode(token, "hr-lab", "objects", at.plus(Duration.ofMinutes(10)));
        assertThat(p.after()).containsExactly("hr.employee", "e1");
        assertThat(p.epoch()).isEqualTo("abc");
        assertThat(p.evaluatedAt()).isEqualTo(at);

        assertThatThrownBy(() -> cursors.decode(token, "hr-lab", "objects", at.plus(Duration.ofMinutes(10)).plusMillis(1)))
                .isInstanceOf(InvalidCursorException.class);
        assertThatThrownBy(() -> cursors.decode(token, "hr-lab", "objects", at.minusSeconds(1)))
                .isInstanceOf(InvalidCursorException.class);
        assertThatThrownBy(() -> cursors.decode(token, "other", "objects", at)).isInstanceOf(InvalidCursorException.class);
        assertThatThrownBy(() -> cursors.decode(token, "hr-lab", "relationships", at))
                .isInstanceOf(InvalidCursorException.class);
        assertThatThrownBy(() -> new ProjectionCursor().decode(token, "hr-lab", "objects", at))
                .as("another process's key").isInstanceOf(InvalidCursorException.class);
        String flipped = (token.charAt(0) == 'A' ? 'B' : 'A') + token.substring(1);
        assertThatThrownBy(() -> cursors.decode(flipped, "hr-lab", "objects", at)).isInstanceOf(InvalidCursorException.class);
        assertThatThrownBy(() -> cursors.decode("x".repeat(5000), "hr-lab", "objects", at))
                .isInstanceOf(InvalidCursorException.class);
    }
}
