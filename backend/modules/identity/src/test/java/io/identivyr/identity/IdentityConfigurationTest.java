package io.identivyr.identity;

import static io.identivyr.identity.TestStates.AD;
import static io.identivyr.identity.TestStates.HR;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.identivyr.identity.IdentityConfiguration.CorrelationRule;
import io.identivyr.identity.IdentityConfiguration.EvaluationBounds;
import java.util.List;
import java.util.Optional;
import org.junit.jupiter.api.Test;

/** C-38, C-39: rule validation (R02). Invalid configuration is refused, never degraded. */
class IdentityConfigurationTest {

    static CorrelationRule rule(String id, boolean enabled, boolean trusted, String source, List<String> attributes,
            String authoritative, String approval, String scope) {
        return new CorrelationRule(id, enabled, trusted, source, "ad.user", attributes, authoritative, approval, scope);
    }

    static IdentityConfiguration config(boolean laboratory, CorrelationRule... rules) {
        return new IdentityConfiguration(Optional.of(HR), laboratory, List.of(rules), EvaluationBounds.laboratory());
    }

    @Test
    void nameAndContactAttributesAreRefused() {
        for (String a : List.of("sam_account_name", "user_principal_name", "display_name", "mail", "name")) {
            assertThatThrownBy(() -> config(true, rule("r", true, true, AD, List.of(a), HR, "ok", "synthetic-laboratory")))
                    .as(a).isInstanceOf(IllegalArgumentException.class).hasMessageContaining("never establish an association");
        }
        assertThatThrownBy(() -> config(true, rule("r", true, true, AD, List.of("object_sid"), HR, "ok", "synthetic-laboratory")))
                .hasMessageContaining("is not an identifier attribute");
    }

    @Test
    void authorityMismatchesAreRefused() {
        assertThatThrownBy(() -> config(true, rule("r", true, true, AD, List.of("employee_id"), "other-hr", "ok",
                "synthetic-laboratory"))).hasMessageContaining("must name the configured authoritative source");
        assertThatThrownBy(() -> config(true, rule("r", true, true, HR, List.of("employee_id"), HR, "ok",
                "synthetic-laboratory"))).hasMessageContaining("is the authoritative source");
        assertThatThrownBy(() -> new IdentityConfiguration(Optional.empty(), true, List.of(rule("r", true, true, AD,
                List.of("employee_id"), HR, "ok", "synthetic-laboratory")), null))
                .hasMessageContaining("no authoritative identity source");
        assertThatThrownBy(() -> config(true, rule("r", true, true, AD, List.of("employee_id"), HR, "ok", "synthetic-laboratory"),
                rule("r", false, false, AD, List.of("employee_id"), HR, null, null))).hasMessageContaining("duplicate id");
    }

    @Test
    void trustedBindingsAreLaboratoryOnlyAndNeedAnApprovalReference() {
        assertThatThrownBy(() -> config(false, rule("r", true, true, AD, List.of("employee_id"), HR, "ok",
                "synthetic-laboratory"))).hasMessageContaining("only in the controlled synthetic laboratory");
        assertThatThrownBy(() -> config(true, rule("r", true, true, AD, List.of("employee_id"), HR, null,
                "synthetic-laboratory"))).hasMessageContaining("approval reference");
        assertThatThrownBy(() -> config(true, rule("r", true, true, AD, List.of("employee_id"), HR, "ok", "production")))
                .hasMessageContaining("approval-scope synthetic-laboratory");
        // Declared but disabled: accepted outside the laboratory, and inert.
        IdentityConfiguration disabled = config(false, rule("r", false, true, AD, List.of("employee_id"), HR, "ok",
                "synthetic-laboratory"));
        assertThat(disabled.enabledRules()).isEmpty();
        // A candidate rule needs no approval and is allowed outside the laboratory.
        assertThat(config(false, rule("c", true, false, AD, List.of("employee_id"), HR, null, null)).enabledRules()).hasSize(1);
    }

    @Test
    void theDigestCoversEnabledRulesAndTheirApprovalReference() {
        IdentityConfiguration a = config(true, rule("r", true, true, AD, List.of("employee_id"), HR, "decision A",
                "synthetic-laboratory"));
        IdentityConfiguration b = config(true, rule("r", true, true, AD, List.of("employee_id"), HR, "decision B",
                "synthetic-laboratory"));
        IdentityConfiguration off = config(true, rule("r", false, true, AD, List.of("employee_id"), HR, "decision A",
                "synthetic-laboratory"));
        assertThat(a.digest()).isNotEqualTo(b.digest()).isNotEqualTo(off.digest());
        assertThat(a.digest()).isEqualTo(config(true, rule("r", true, true, AD, List.of("employee_id"), HR, "decision A",
                "synthetic-laboratory")).digest());
    }
}
