package io.identivyr.app.approvalauthority;

import static org.assertj.core.api.Assertions.assertThat;

import io.identivyr.app.approvalauthority.support.AuthorityRuntime;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;
import java.util.regex.Pattern;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.context.ApplicationContext;
import org.springframework.core.io.Resource;
import org.springframework.core.type.classreading.CachingMetadataReaderFactory;
import org.springframework.stereotype.Controller;
import org.springframework.web.servlet.function.RouterFunction;
import org.springframework.web.servlet.mvc.method.RequestMappingInfoHandlerMapping;

/** NFR-018: the routes that the authority registers are those of {@code docs/approval-authority-addresses.md}, in both directions. */
class ApprovalRoutesIT extends AuthorityRuntime {

    /** Routes that are not in the table of the page, and why. */
    private static final Map<String, String> NOT_LISTED = Map.of(
            "ANY /error", "Spring's own: no client calls it",
            "GET /actuator", "the list of the probes: refused, like every path that the page does not name",
            "GET /actuator/health", "a probe, as in every program",
            "GET /actuator/health/**", "the probes liveness and readiness, as in every program");
    private static final Pattern ROW = Pattern.compile("(?m)^\\| `([A-Z]+ /\\S*)` \\|");

    @Autowired
    private ApplicationContext context;

    @Test
    @DisplayName("Every route of the authority is in the page, and the page has no other")
    void theRoutesAreThoseOfThePage() throws Exception {
        Set<String> registered = new TreeSet<>();
        Set<String> compared = new TreeSet<>();
        context.getBeansOfType(RequestMappingInfoHandlerMapping.class).values().forEach(mapping -> mapping.getHandlerMethods().forEach((info, method) -> {
            compared.add(method.getBeanType().getName());
            Set<String> methods = new TreeSet<>();
            info.getMethodsCondition().getMethods().forEach(m -> methods.add(m.name()));
            info.getPatternValues().forEach(path -> (methods.isEmpty() ? Set.of("ANY") : methods).forEach(m -> registered.add(m + " " + path)));
        }));
        Set<String> expected = new TreeSet<>();
        ROW.matcher(Files.readString(Path.of("../../../docs/approval-authority-addresses.md"))).results().forEach(m -> expected.add(m.group(1)));
        assertThat(expected).doesNotContainAnyElementsOf(NOT_LISTED.keySet());
        expected.addAll(NOT_LISTED.keySet());
        assertThat(registered).containsExactlyInAnyOrderElementsOf(expected);

        // No controller is switched off here, and nothing answers in another way.
        Set<String> controllers = new TreeSet<>();
        var classes = new CachingMetadataReaderFactory(context);
        for (Resource r : context.getResources("classpath*:io/identivyr/**/*.class")) {
            var metadata = classes.getMetadataReader(r).getAnnotationMetadata();
            if (metadata.isAnnotated(Controller.class.getName())) {
                controllers.add(metadata.getClassName());
            }
        }
        assertThat(controllers).isNotEmpty();
        assertThat(compared).containsAll(controllers);
        assertThat(context.getBeanNamesForType(RouterFunction.class)).isEmpty();
    }
}
