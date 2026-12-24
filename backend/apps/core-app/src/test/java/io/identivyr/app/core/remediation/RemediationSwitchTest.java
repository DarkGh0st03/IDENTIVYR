package io.identivyr.app.core.remediation;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.identivyr.app.core.CoreApplication;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.boot.SpringApplication;
import org.springframework.boot.context.properties.bind.Binder;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;
import org.springframework.boot.test.system.CapturedOutput;
import org.springframework.boot.test.system.OutputCaptureExtension;
import org.springframework.context.annotation.Conditional;
import org.springframework.context.annotation.Configuration;

/** The one switch of the remediations: what is not clearly on or off stops the start. */
@ExtendWith(OutputCaptureExtension.class)
class RemediationSwitchTest {

    @Configuration
    @Conditional(RemediationSwitch.On.class)
    static class WithRemediations {
    }

    @Configuration
    @Conditional(RemediationSwitch.Off.class)
    static class WithoutRemediations {
    }

    private final ApplicationContextRunner core = new ApplicationContextRunner().withUserConfiguration(WithRemediations.class, WithoutRemediations.class);

    @ParameterizedTest
    @ValueSource(strings = {"true", "TRUE", "True", "false", "FALSE", "False"})
    @DisplayName("true and false are read alike by the conditions and by the binding of the properties")
    void clear(String value) {
        core.withPropertyValues(RemediationSwitch.SETTING + "=" + value).run(context -> {
            boolean on = value.equalsIgnoreCase("true");
            assertThat(context.getBeansOfType(WithRemediations.class)).hasSize(on ? 1 : 0);
            assertThat(context.getBeansOfType(WithoutRemediations.class)).hasSize(on ? 0 : 1);
            assertThat(Binder.get(context.getEnvironment()).bind(RemediationSwitch.SETTING, Boolean.class).get()).isEqualTo(on);
        });
    }

    @Test
    @DisplayName("Without the setting they are off")
    void absent() {
        core.run(context -> assertThat(context).hasSingleBean(WithoutRemediations.class).doesNotHaveBean(WithRemediations.class));
    }

    @ParameterizedTest
    @ValueSource(strings = {"off", "no", "0", "on", "yes", "1", "", " ", "false ", "disabled"})
    @DisplayName("The core does not start with any other value, and says which setting is wrong")
    void unclear(String value, CapturedOutput output) {
        assertThatThrownBy(() -> new SpringApplication(CoreApplication.class).run("--" + RemediationSwitch.SETTING + "=" + value).close())
                .hasRootCauseInstanceOf(RemediationSwitch.Unclear.class);
        assertThat(output).contains("APPLICATION FAILED TO START", "identivyr.remediation.enabled (IDENTIVYR_REMEDIATION_ENABLED) must be true or false");
    }
}
