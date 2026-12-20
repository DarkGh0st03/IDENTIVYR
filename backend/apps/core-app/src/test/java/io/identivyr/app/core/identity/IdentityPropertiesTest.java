package io.identivyr.app.core.identity;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.identivyr.app.core.identity.IdentityProperties.Api;
import io.identivyr.app.core.identity.IdentityProperties.Rule;
import java.time.Duration;
import java.util.List;
import org.junit.jupiter.api.Test;

/**
 * C-38, C-39 at the configuration layer: {@code identivyr.identity} is validated when the core starts
 * ({@link IdentityService} builds the configuration in its constructor), so an invalid rule stops the core.
 */
class IdentityPropertiesTest {

    static Rule rule(String attribute, String authoritative, Boolean trusted, String approval) {
        return new Rule("r", true, trusted, "ad", "ad.user", List.of(attribute), authoritative, approval,
                "synthetic-laboratory");
    }

    @Test
    void nothingConfiguredIsClassificationOnly() {
        IdentityProperties none = new IdentityProperties(null, null, null, null, null);
        assertThat(none.configuration().authoritativeSource()).isEmpty();
        assertThat(none.configuration().enabledRules()).isEmpty();
        assertThat(none.api().maxEvaluationTime()).isEqualTo(Duration.ofSeconds(30));
        assertThat(none.apiConfiguration().bounds().maxEvaluationTime()).isEqualTo(Duration.ofSeconds(30));
        assertThat(none.configuration().bounds().maxEvaluationTime()).isEqualTo(Duration.ofSeconds(120));
    }

    @Test
    void c38NameAttributeStopsTheCore() {
        IdentityProperties p = new IdentityProperties("hr", true, List.of(rule("sam_account_name", "hr", true, "ok")), null, null);
        assertThatThrownBy(p::apiConfiguration).isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("never establish an association");
    }

    @Test
    void c39AuthorityMismatchAndUnapprovedOrNonLaboratoryTrustedBindingsStopTheCore() {
        assertThatThrownBy(new IdentityProperties("hr", true, List.of(rule("employee_id", "other", true, "ok")), null,
                null)::apiConfiguration).hasMessageContaining("must name the configured authoritative source");
        assertThatThrownBy(new IdentityProperties("hr", true, List.of(rule("employee_id", "hr", true, null)), null,
                null)::apiConfiguration).hasMessageContaining("approval reference");
        assertThatThrownBy(new IdentityProperties("hr", false, List.of(rule("employee_id", "hr", true, "ok")), null,
                null)::apiConfiguration).hasMessageContaining("only in the controlled synthetic laboratory");
    }

    @Test
    void apiBoundsAreChecked() {
        assertThatThrownBy(() -> new Api(null, 0, null)).hasMessageContaining("max-concurrent-evaluations");
        assertThatThrownBy(() -> new Api(null, null, 0)).hasMessageContaining("max-listing-entries");
    }
}
