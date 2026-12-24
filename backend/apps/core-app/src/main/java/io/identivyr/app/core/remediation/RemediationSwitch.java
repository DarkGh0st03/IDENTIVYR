package io.identivyr.app.core.remediation;

import org.springframework.boot.diagnostics.AbstractFailureAnalyzer;
import org.springframework.boot.diagnostics.FailureAnalysis;
import org.springframework.context.annotation.Condition;
import org.springframework.context.annotation.ConditionContext;
import org.springframework.core.env.Environment;
import org.springframework.core.type.AnnotatedTypeMetadata;

/**
 * {@code identivyr.remediation.enabled}, read in one place by everything that exists only with remediations or only without
 * them. Spring's own condition takes every value but {@code false} for enabled, while the binding of a property reads
 * {@code off}, {@code no} and {@code 0} as {@code false}: remediations written off would run, with a configuration that nobody
 * checked. Any other value than {@code true} and {@code false} therefore stops the start. Without the setting they are off.
 */
public final class RemediationSwitch {

    static final String SETTING = "identivyr.remediation.enabled";

    private RemediationSwitch() {
    }

    /** @throws Unclear naming the setting, never its value */
    private static boolean enabled(Environment environment) {
        String value = environment.getProperty(SETTING);
        if (value == null || value.equalsIgnoreCase("false")) {
            return false;
        }
        if (value.equalsIgnoreCase("true")) {
            return true;
        }
        throw new Unclear();
    }

    static final class Unclear extends IllegalStateException {
        private Unclear() {
            super(SETTING + " (IDENTIVYR_REMEDIATION_ENABLED) must be true or false");
        }
    }

    /** Says it as the reason why the core did not start: otherwise it is the last cause of an error about a class. */
    static final class Failure extends AbstractFailureAnalyzer<Unclear> {
        @Override
        protected FailureAnalysis analyze(Throwable root, Unclear cause) {
            return new FailureAnalysis(cause.getMessage(), "Write true to enable the remediations, or false. Without the setting they are off.", cause);
        }
    }

    /** Remediations are on. */
    public static final class On implements Condition {
        @Override
        public boolean matches(ConditionContext context, AnnotatedTypeMetadata metadata) {
            return enabled(context.getEnvironment());
        }
    }

    /** Remediations are off. */
    public static final class Off implements Condition {
        @Override
        public boolean matches(ConditionContext context, AnnotatedTypeMetadata metadata) {
            return !enabled(context.getEnvironment());
        }
    }
}
