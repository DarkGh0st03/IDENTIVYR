package io.identivyr.testsupport.api;

import static org.assertj.core.api.Assertions.assertThat;

import java.lang.reflect.Method;
import java.util.Set;
import java.util.TreeSet;
import java.util.concurrent.ConcurrentHashMap;
import org.junit.jupiter.api.Disabled;
import org.junit.jupiter.api.extension.AfterAllCallback;
import org.junit.jupiter.api.extension.BeforeEachCallback;
import org.junit.jupiter.api.extension.ExtensionContext;
import org.junit.platform.commons.annotation.Testable;
import org.junit.platform.commons.support.AnnotationSupport;
import org.junit.platform.commons.support.HierarchyTraversalMode;

/**
 * Fails a test class in which an answer was not as the description says, see {@link ApiWitness}, or that did not show what its
 * {@link ShowsApi} says. JUnit finds it by itself in every class of the tests that have it in {@code META-INF/services}.
 */
public final class ApiWitnessExtension implements BeforeEachCallback, AfterAllCallback {

    private static final Set<Method> RAN = ConcurrentHashMap.newKeySet();

    @Override
    public void beforeEach(ExtensionContext context) {
        RAN.add(context.getRequiredTestMethod());
    }

    @Override
    public void afterAll(ExtensionContext context) throws Exception {
        if (context.getParent().flatMap(ExtensionContext::getTestClass).isPresent()) {
            return; // a nested class: the outer one ends later
        }
        ApiWitness.waitForTheLast();
        Set<String> problems = new TreeSet<>(ApiWitness.PROBLEMS);
        Set<String> seen = new TreeSet<>(ApiWitness.SEEN);
        ApiWitness.PROBLEMS.clear();
        ApiWitness.SEEN.clear();
        assertThat(problems).as("answers that are not as the description of the API says (docs/reference/openapi)").isEmpty();
        Class<?> type = context.getRequiredTestClass();
        ShowsApi shows = type.getAnnotation(ShowsApi.class);
        if (shows != null && whole(type)) {
            assertThat(Shown.missing(ApiWitness.described, shows, seen)).as("what the description of the API has and no answer here had").isEmpty();
            assertThat(Shown.superfluous(ApiWitness.described, shows, seen)).as("exceptions of @ShowsApi that are not needed").isEmpty();
        }
    }

    /** Whoever runs a single test of the class is not asked for what the others show. */
    private static boolean whole(Class<?> type) {
        return AnnotationSupport.findAnnotatedMethods(type, Testable.class, HierarchyTraversalMode.TOP_DOWN).stream()
                .filter(m -> !m.isAnnotationPresent(Disabled.class)).allMatch(RAN::contains);
    }
}
