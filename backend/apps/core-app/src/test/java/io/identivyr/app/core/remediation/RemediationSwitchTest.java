package io.identivyr.app.core.remediation;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.identivyr.app.core.CoreApplication;
import java.lang.reflect.AnnotatedElement;
import java.util.ArrayList;
import java.util.List;
import java.util.stream.Stream;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.condition.ConditionalOnBooleanProperty;
import org.springframework.boot.autoconfigure.condition.ConditionalOnExpression;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.boot.context.properties.bind.Binder;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;
import org.springframework.boot.test.system.CapturedOutput;
import org.springframework.boot.test.system.OutputCaptureExtension;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Conditional;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.annotation.MergedAnnotations;
import org.springframework.core.annotation.MergedAnnotations.SearchStrategy;
import org.springframework.core.io.Resource;
import org.springframework.core.io.support.PathMatchingResourcePatternResolver;
import org.springframework.core.type.classreading.CachingMetadataReaderFactory;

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

    /** Every way to ask for the setting that reads it by other rules: these take "off", "no" and "0" for on. */
    static class Forbidden {

        @ConditionalOnProperty(RemediationSwitch.SETTING)
        static class Whole {
        }

        @ConditionalOnProperty(prefix = "identivyr.remediation", name = {"authority-page", "enabled"}, havingValue = "true")
        static class Parts {
        }

        @ConditionalOnProperty("identivyr.console.directory")
        @ConditionalOnProperty(prefix = "identivyr.remediation.", name = "enabled")
        static class Repeated {
        }

        @ConditionalOnBooleanProperty(prefix = "identivyr.remediation", name = "enabled")
        static class Truth {
        }

        @ConditionalOnExpression("${identivyr.remediation.enabled:false}")
        static class Expression {
        }

        static class Method {
            @Bean
            @ConditionalOnProperty(RemediationSwitch.SETTING)
            String bean() {
                return "";
            }
        }

        @ConditionalOnProperty("identivyr.remediation.verifier")
        static class AnotherSetting {
        }
    }

    @Test
    @DisplayName("Nothing in the core asks for the setting by itself: only the switch reads it")
    void onlyTheSwitch() throws Exception {
        List<String> found = new ArrayList<>();
        List<String> examples = new ArrayList<>();
        int classes = 0;
        var resolver = new PathMatchingResourcePatternResolver();
        var metadata = new CachingMetadataReaderFactory(resolver);
        for (Resource r : resolver.getResources("classpath*:io/identivyr/**/*.class")) {
            String name = metadata.getMetadataReader(r).getClassMetadata().getClassName();
            Class<?> type = Class.forName(name, false, getClass().getClassLoader());
            classes++;
            if (asksForTheSetting(type) || Stream.of(type.getDeclaredMethods()).anyMatch(RemediationSwitchTest::asksForTheSetting)) {
                (name.startsWith(Forbidden.class.getName()) ? examples : found).add(name);
            }
        }
        assertThat(classes).as("the classes were read").isGreaterThan(200);
        assertThat(examples).as("each way is recognised").containsExactlyInAnyOrder(Stream.of(Forbidden.Whole.class, Forbidden.Parts.class,
                Forbidden.Repeated.class, Forbidden.Truth.class, Forbidden.Expression.class, Forbidden.Method.class).map(Class::getName).toArray(String[]::new));
        assertThat(found).as("use RemediationSwitch.On or RemediationSwitch.Off instead").isEmpty();
    }

    private static boolean asksForTheSetting(AnnotatedElement element) {
        MergedAnnotations all = MergedAnnotations.from(element, SearchStrategy.TYPE_HIERARCHY);
        return Stream.of(ConditionalOnProperty.class, ConditionalOnBooleanProperty.class).flatMap(all::stream).anyMatch(a -> {
            String prefix = a.getString("prefix").strip();
            String start = prefix.isEmpty() || prefix.endsWith(".") ? prefix : prefix + ".";
            return Stream.of("name", "value").flatMap(n -> Stream.of(a.getStringArray(n))).anyMatch(n -> (start + n).equals(RemediationSwitch.SETTING));
        }) || all.stream(ConditionalOnExpression.class).anyMatch(a -> a.getString("value").contains(RemediationSwitch.SETTING));
    }
}
