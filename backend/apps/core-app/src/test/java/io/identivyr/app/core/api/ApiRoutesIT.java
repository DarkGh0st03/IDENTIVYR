package io.identivyr.app.core.api;

import static org.assertj.core.api.Assertions.assertThat;

import io.identivyr.app.core.persistence.PlatformTestDatabase;
import io.identivyr.app.core.security.LocalIssuer;
import io.identivyr.testsupport.TestServicePki;
import io.identivyr.testsupport.TestServicePki.Store;
import io.identivyr.testsupport.TestServicePki.Usage;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.regex.Pattern;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.context.ApplicationContext;
import org.springframework.core.io.Resource;
import org.springframework.core.annotation.AnnotatedElementUtils;
import org.springframework.core.type.classreading.CachingMetadataReaderFactory;
import org.springframework.stereotype.Controller;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.method.HandlerMethod;
import org.springframework.web.servlet.function.RouterFunction;
import org.springframework.web.servlet.mvc.method.RequestMappingInfoHandlerMapping;

/**
 * NFR-018: the routes that the core registers are those of {@code docs/api-reference.md}, method and path, in both
 * directions. Everything that can be switched on is on. The parameters are compared only where the method declares them.
 */
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
class ApiRoutesIT {

    /** Routes that are not in a table of the page, and why. */
    private static final Map<String, String> NOT_LISTED = Map.of(
            "ANY /error", "Spring's own: no client calls it",
            "GET /actuator", "the list of the probes: refused, like every path that the page does not name",
            "GET /actuator/health", "a probe: the page names it in the text",
            "GET /actuator/health/**", "the probes liveness and readiness: the page names them in the text");
    /** They read their parameters from the request, so that one they do not know is refused. No annotation says their names. */
    private static final Set<String> PARAMETERS_NOT_DECLARED =
            Set.of("GET /api/v1/admin/governance/findings", "GET /api/v1/admin/governance/changes");

    private static final Path PAGE = Path.of("../../../docs/api-reference.md");
    private static final Pattern ROW = Pattern.compile("(?m)^\\| `([A-Z]+ /\\S*)` \\|([^|]*)\\|");
    private static final Pattern NAME = Pattern.compile("`([a-zA-Z]+)`");
    private static final LocalIssuer ISSUER = new LocalIssuer();
    private static final PlatformTestDatabase DB = PlatformTestDatabase.dedicated();

    @Autowired
    private ApplicationContext context;

    @DynamicPropertySource
    static void configure(DynamicPropertyRegistry registry) throws Exception {
        TestServicePki pki = TestServicePki.create(Files.createTempDirectory("identivyr-routes-pki"));
        Store store = pki.issue("spiffe://identivyr.lab/core", Usage.SERVER);
        DB.register(registry);
        registry.add("identivyr.security.admin-oidc.issuer-uri", ISSUER::issuer);
        registry.add("identivyr.security.admin-oidc.jwk-set-uri", ISSUER::jwkSetUri);
        String ingest = "identivyr.observation-ingest.";
        String remediation = "identivyr.remediation.";
        new TreeMap<>(Map.of(ingest + "enabled", "true", ingest + "port", "0", ingest + "clients[0].identity", "spiffe://identivyr.lab/read-plane",
                remediation + "enabled", "true", remediation + "authority.identity", "spiffe://identivyr.lab/approval-authority",
                remediation + "authority.endpoint", "https://127.0.0.1:1/", remediation + "authority-page", "http://localhost:1/",
                remediation + "verifier", "spiffe://identivyr.lab/verifier", remediation + "sources[0].source", "cluster",
                remediation + "sources[0].executor", "spiffe://identivyr.lab/executor")).forEach((k, v) -> registry.add(k, () -> v));
        String instance = ingest + "clients[0].connector-instances[0].";
        Map.of("id", "cluster", "source", "cluster", "connector-type", "kubernetes", "source-identity", "uid", "modes[0]", "FULL", "capabilities[0]",
                "FULL_DISCOVERY", "grants[0].partitions[0]", "cluster", "grants[0].object-types[0]", "k8s.cluster-role")
                .forEach((k, v) -> registry.add(instance + k, () -> v));
        for (String prefix : new String[] {ingest, remediation + "authority."}) {
            registry.add(prefix + "keystore", () -> store.path().toString());
            registry.add(prefix + "keystore-password", store::passwordText);
            registry.add(prefix + "truststore", () -> pki.truststore().path().toString());
            registry.add(prefix + "truststore-password", () -> pki.truststore().passwordText());
        }
    }

    @AfterAll
    static void stop() {
        ISSUER.close();
        DB.close();
    }

    @Test
    @DisplayName("Every route of the core is in the page, and the page has no other")
    void theRoutesAreThoseOfThePage() throws Exception {
        Set<String> expected = new TreeSet<>(documented().keySet());
        assertThat(expected).doesNotContainAnyElementsOf(NOT_LISTED.keySet());
        expected.addAll(NOT_LISTED.keySet());
        assertThat(registered().keySet()).containsExactlyInAnyOrderElementsOf(expected);
    }

    @Test
    @DisplayName("Nothing answers outside what is compared: only the controller that stands in for the remediations is switched off here, "
            + "and the only other routes are the console's files")
    void everyControllerIsCompared() throws Exception {
        Set<String> controllers = new TreeSet<>();
        var classes = new CachingMetadataReaderFactory(context);
        for (Resource r : context.getResources("classpath*:io/identivyr/**/*.class")) {
            var metadata = classes.getMetadataReader(r).getAnnotationMetadata();
            if (metadata.isAnnotated(Controller.class.getName())) {
                controllers.add(metadata.getClassName());
            }
        }
        Set<String> compared = new TreeSet<>();
        registered().values().forEach(m -> compared.add(m.getBeanType().getName()));
        // It answers 404 on the routes of the remediations while they are off (RemediationsNotOfferedIT). They are on here: it must not exist.
        assertThat(controllers.remove(RemediationsNotOffered.class.getName())).isTrue();
        assertThat(context.getBeanNamesForType(RemediationsNotOffered.class)).isEmpty();
        assertThat(controllers).isNotEmpty();
        assertThat(compared).containsAll(controllers);
        assertThat(context.getBeanNamesForType(RouterFunction.class)).isSubsetOf("consoleRoutes");
    }

    @Test
    @DisplayName("The parameters that a method declares are those of its row")
    void theDeclaredParametersAreThoseOfThePage() throws Exception {
        Map<String, HandlerMethod> registered = registered();
        documented().forEach((route, cell) -> {
            HandlerMethod method = registered.get(route);
            if (!route.contains(" /api/v1/admin/") || method == null || PARAMETERS_NOT_DECLARED.contains(route)) {
                return;
            }
            Set<String> names = new TreeSet<>();
            NAME.matcher(cell).results().forEach(m -> names.add(m.group(1)));
            Set<String> declared = new TreeSet<>();
            Arrays.stream(method.getMethod().getParameters()).filter(p -> p.isAnnotationPresent(RequestParam.class)).forEach(p -> {
                String name = AnnotatedElementUtils.findMergedAnnotation(p, RequestParam.class).value();
                declared.add(name.isEmpty() ? p.getName() : name);
            });
            assertThat(names).as(route).isEqualTo(declared);
        });
        assertThat(registered.keySet()).containsAll(PARAMETERS_NOT_DECLARED);
    }

    /** Method and path to the parameters, as the tables write them. */
    private static Map<String, String> documented() throws Exception {
        Map<String, String> out = new TreeMap<>();
        ROW.matcher(Files.readString(PAGE)).results().forEach(m -> assertThat(out.put(m.group(1), m.group(2))).as("twice: " + m.group(1)).isNull());
        return out;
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
