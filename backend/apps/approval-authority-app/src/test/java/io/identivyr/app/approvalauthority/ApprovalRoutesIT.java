package io.identivyr.app.approvalauthority;

import static org.assertj.core.api.Assertions.assertThat;

import io.identivyr.app.approvalauthority.operation.OperationView;
import io.identivyr.app.approvalauthority.support.AuthorityRuntime;
import io.identivyr.approval.AttemptOutcome;
import io.identivyr.testsupport.api.ApiDescription;
import io.identivyr.testsupport.api.Shown;
import io.identivyr.testsupport.api.ShowsApi;
import java.lang.reflect.Parameter;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.regex.Pattern;
import java.util.stream.Collectors;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.context.ApplicationContext;
import org.springframework.core.io.Resource;
import org.springframework.core.type.classreading.CachingMetadataReaderFactory;
import org.springframework.stereotype.Controller;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.method.HandlerMethod;
import org.springframework.web.servlet.function.RouterFunction;
import org.springframework.web.servlet.mvc.method.RequestMappingInfoHandlerMapping;

/**
 * NFR-018: the routes that the authority registers are those of {@code docs/approval-authority-addresses.md}, in both directions, and
 * so are those of the OpenAPI description. {@link AuthorityApiWitness} compares the answers in every test.
 */
class ApprovalRoutesIT extends AuthorityRuntime {

    /** Routes that are not in the table of the page, and why. */
    private static final Map<String, String> NOT_LISTED = Map.of(
            "ANY /error", "Spring's own: no client calls it",
            "GET /actuator", "the list of the probes: refused, like every path that the page does not name",
            "GET /actuator/health", "a probe, as in every program",
            "GET /actuator/health/**", "the probes liveness and readiness, as in every program");
    private static final Pattern ROW = Pattern.compile("(?m)^\\| `([A-Z]+ /\\S*)` \\|");

    /** Answered by what protects the pages, not by a controller: they are only in the description. */
    private static final Set<String> SIGN_IN = Set.of("GET /approval/sign-in/authority", "GET /approval/callback");
    private static final ApiDescription API = ApiDescription.read(AuthorityApiWitness.FILE);

    @Autowired
    private ApplicationContext context;

    @Test
    @DisplayName("Every route of the authority is in the page, and the page has no other")
    void theRoutesAreThoseOfThePage() throws Exception {
        Set<String> expected = new TreeSet<>();
        ROW.matcher(Files.readString(Path.of("../../../docs/approval-authority-addresses.md"))).results().forEach(m -> expected.add(m.group(1)));
        assertThat(expected).doesNotContainAnyElementsOf(NOT_LISTED.keySet());
        expected.addAll(NOT_LISTED.keySet());
        assertThat(registered().keySet()).containsExactlyInAnyOrderElementsOf(expected);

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
        assertThat(registered().values()).extracting(m -> m.getBeanType().getName()).containsAll(controllers);
        assertThat(context.getBeanNamesForType(RouterFunction.class)).isEmpty();
    }

    // --- The description

    @Test
    @DisplayName("The description is one of OpenAPI 3.1, and has the routes of the authority and no other")
    void theDescriptionHasTheRoutes() {
        assertThat(API.errors()).isEmpty();
        Set<String> expected = new TreeSet<>(registered().keySet());
        expected.removeAll(NOT_LISTED.keySet());
        assertThat(expected).doesNotContainAnyElementsOf(SIGN_IN);
        expected.addAll(SIGN_IN);
        assertThat(API.routes()).containsExactlyInAnyOrderElementsOf(expected);
        // Every reference in it leads somewhere, and the tests know every keyword.
        API.routes().forEach(route -> assertThat(API.parts(route)).as(route).isSubsetOf(API.all()));
        API.routes().forEach(API::requestParts);
        assertThat(API.open()).as("where a field more would not be noticed").isEmpty();
    }

    @Test
    @DisplayName("Each route has the parameters that its method declares; a form has them in its body")
    void theDescriptionHasTheParameters() {
        registered().forEach((route, method) -> {
            if (NOT_LISTED.containsKey(route)) {
                return;
            }
            Set<String> path = new TreeSet<>();
            Set<String> sent = new TreeSet<>();
            for (Parameter p : method.getMethod().getParameters()) {
                if (p.isAnnotationPresent(PathVariable.class)) {
                    path.add(p.getName());
                } else if (p.isAnnotationPresent(RequestParam.class)) {
                    sent.add(p.getName());
                }
            }
            assertThat(API.parameters(route, "path")).as(route).isEqualTo(path);
            if (route.startsWith("POST ")) { // the forms: Spring Security reads _csrf
                sent.add("_csrf");
                assertThat(API.requestFields(route)).as(route).isEqualTo(sent);
                assertThat(API.parameters(route, "query")).as(route).isEmpty();
            } else {
                assertThat(API.parameters(route, "query")).as(route).isEqualTo(sent);
            }
        });
    }

    @Test
    @DisplayName("The names in the description are those of the code")
    void theNamesAreThoseOfTheCode() {
        assertThat(API.enumerations()).isEqualTo(Map.of("OperationState", names(OperationView.State.values()),
                "AttemptOutcome", names(AttemptOutcome.values())));
    }

    @Test
    @DisplayName("Every part of the description is shown by the tests of a class")
    void everyPartIsShown() throws Exception {
        List<ShowsApi> all = new ArrayList<>();
        var classes = new CachingMetadataReaderFactory(context);
        for (Resource r : context.getResources("classpath*:io/identivyr/app/approvalauthority/**/*IT.class")) {
            var metadata = classes.getMetadataReader(r).getAnnotationMetadata();
            if (metadata.isAnnotated(ShowsApi.class.getName())) {
                all.add(Class.forName(metadata.getClassName(), false, getClass().getClassLoader()).getAnnotation(ShowsApi.class));
            }
        }
        assertThat(Shown.byNobody(API, all)).isEmpty();
    }

    private static Set<String> names(Enum<?>[] values) {
        return Arrays.stream(values).map(Enum::name).collect(Collectors.toSet());
    }

    private Map<String, HandlerMethod> registered() {
        Map<String, HandlerMethod> out = new TreeMap<>();
        context.getBeansOfType(RequestMappingInfoHandlerMapping.class).values().forEach(mapping -> mapping.getHandlerMethods().forEach((info, method) -> {
            Set<String> methods = new TreeSet<>();
            info.getMethodsCondition().getMethods().forEach(m -> methods.add(m.name()));
            for (String path : info.getPatternValues()) {
                (methods.isEmpty() ? Set.of("ANY") : methods).forEach(m -> out.putIfAbsent(m + " " + path, method));
            }
        }));
        return out;
    }
}
