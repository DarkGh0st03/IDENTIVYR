package io.identivyr.app.approvalauthority;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatCode;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.identivyr.app.approvalauthority.operation.AuthorityProperties;
import io.identivyr.app.approvalauthority.support.Authority;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Map;
import java.util.Set;
import java.util.stream.Collectors;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.boot.context.properties.bind.Binder;
import org.springframework.boot.env.YamlPropertySourceLoader;
import org.springframework.boot.support.SpringApplicationJsonEnvironmentPostProcessor;
import org.springframework.core.env.MapPropertySource;
import org.springframework.core.env.PropertySource;
import org.springframework.core.env.StandardEnvironment;
import org.springframework.core.env.SystemEnvironmentPropertySource;
import org.springframework.core.io.ByteArrayResource;
import org.springframework.core.io.ClassPathResource;

class ApprovalAuthorityConfigurationTest {

    @ParameterizedTest
    @ValueSource(strings = {"identivyr.authority.same-person", "identivyr.authority.same-person[0][0]", "identivyr.authority.samePerson[0]"})
    void theRemovedDeclarationStopsTheStart(String name) {
        var environment = new StandardEnvironment();
        environment.getPropertySources().addFirst(new MapPropertySource("file", Map.of(name, "a")));
        refused(environment);
    }

    @Test
    void alsoFromAnEnvironmentVariable() {
        var environment = new StandardEnvironment();
        environment.getPropertySources().addFirst(new SystemEnvironmentPropertySource(
                StandardEnvironment.SYSTEM_ENVIRONMENT_PROPERTY_SOURCE_NAME, Map.of("IDENTIVYR_AUTHORITY_SAMEPERSON_0_0", "a")));
        refused(environment);
    }

    @Test
    void theDeclaredPeopleDoNot() {
        var environment = new StandardEnvironment();
        environment.getPropertySources().addFirst(new MapPropertySource("file", Map.of("identivyr.authority.people[0][0]", "a")));
        assertThatCode(() -> new ApprovalAuthorityConfiguration(environment)).doesNotThrowAnyException();
    }

    @ParameterizedTest
    @ValueSource(strings = {"identivyr.authority.protected-namespace", "identivyr.authority.protected-namespace[0]", "identivyr.authority.protect-namespaces[0]",
        "identivyr.authority.persons[0][0]", "identivyr.authority.target[0].source", "identivyr.authority.targets[0].protected-namespaces[0]",
        "identivyr.authority.targets.protected-namespaces", "identivyr.authority.web.protected-namespaces[0]", "identivyr.authority.web.required-acl",
        "identivyr.authority.channel.cores", "identivyr.authority.web", "identivyr.authority.channel", "identivyr.authority.identity.protected-namespaces", "identivyr.protected-namespaces[0]",
        "identivyr.identity-provider.ca", "identivyr.identity-provider.plain-http.loopback",
        "identivyr.authority[0].protected-namespaces", "identivyr.authority.protected-namespaces[0][0]",
        "identivyr.autority.protected-namespaces[0]", "identivyr.approval.protected-namespaces[0]"})
    void anUnknownNameStopsTheStart(String name) {
        assertThatThrownBy(() -> new ApprovalAuthorityConfiguration(with(new MapPropertySource("file", Map.of(name, "platform")))))
                .isInstanceOf(IllegalStateException.class).hasMessageStartingWith("unknown setting " + name + ". ").hasMessageNotContaining("platform");
    }

    @ParameterizedTest
    @ValueSource(strings = {"web:", "channel:", "web: {}", "channel: {}", "web:\n      # required-acr: mfa"})
    void aGroupLeftEmptyDoesNot(String group) throws Exception {
        String yaml = "identivyr:\n  authority:\n    " + group + "\n    protected-namespaces: [platform]\n";
        var environment = new StandardEnvironment();
        new YamlPropertySourceLoader().load("file", new ByteArrayResource(yaml.getBytes(StandardCharsets.UTF_8)))
                .forEach(environment.getPropertySources()::addFirst);
        protects(environment);
    }

    @Test
    void norInJson() {
        var environment = with(new MapPropertySource("arguments", Map.of("SPRING_APPLICATION_JSON",
                "{\"identivyr\": {\"authority\": {\"web\": {}, \"channel\": {}, \"protected-namespaces\": [\"platform\"]}}}")));
        new SpringApplicationJsonEnvironmentPostProcessor().postProcessEnvironment(environment, null);
        assertThat(environment.getPropertySources().stream().map(PropertySource::getName)).contains("spring.application.json");
        protects(environment);
    }

    /** What is accepted is also read: no name passes the check and is then ignored. */
    @ParameterizedTest
    @ValueSource(strings = {"identivyr.authority.protected-namespaces", "identivyr.authority.protected-namespaces[0]", "identivyr.authority.protectedNamespaces",
        "identivyr.authority.protected_namespaces", "identivyr.authority.PROTECTED-NAMESPACES[0]", "identivyr.authority.protected/namespaces"})
    void everyAcceptedSpellingProtects(String name) {
        protects(with(new MapPropertySource("file", Map.of(name, "platform"))));
    }

    @ParameterizedTest
    @ValueSource(strings = {"IDENTIVYR_AUTHORITY_PROTECTEDNAMESPACES", "IDENTIVYR_AUTHORITY_PROTECTEDNAMESPACES_0", "IDENTIVYR_AUTHORITY_PROTECTED_NAMESPACES",
        "IDENTIVYR_AUTHORITY_PROTECTED_NAMESPACES_0", "identivyr_authority_protectednamespaces"})
    void everyAcceptedVariableProtects(String name) {
        protects(with(variables(Map.of(name, "platform"))));
    }

    @ParameterizedTest
    @ValueSource(strings = {"IDENTIVYR_AUTHORITY_PROTECTEDNAMESPACE", "IDENTIVYR_AUTHORITY_PROTECTED_NAMESPACE_0", "IDENTIVYR_AUTHORITY_TARGETS_0_CLUSTER",
        "IDENTIVYR_AUTHORITY_WEB_PROTECTEDNAMESPACES", "IDENTIVYR_AUTHORITY_PROTECTED_NAMES_PACES", "IDENTIVYR_AUTHORITY_PROTECTED_0_NAMESPACES",
        "IDENTIVYR_AUTHORITY__PROTECTED_NAMESPACES", "identivyr_authority_protected_namespaces", "identivyr_authority_PROTECTED_NAMESPACES",
        "IDENTIVYR_APPROVAL_PROTECTED_NAMESPACES",
        "IDENTIVYR_PROTECTED_NAMESPACES", "IDENTIVYR_EXECUTOR_PROTECTED_NAMESPACES"})
    void anUnknownVariableStopsTheStart(String name) {
        assertThatThrownBy(() -> new ApprovalAuthorityConfiguration(with(variables(Map.of(name, "platform")))))
                .isInstanceOf(IllegalStateException.class).hasMessageStartingWith("unknown setting " + name + ". ");
    }

    /** Spring would read some of them, or none, and say nothing. */
    @ParameterizedTest
    @ValueSource(strings = {"PROTECTED_NAMESPACES_1", "PROTECTED_NAMESPACES_1 PROTECTED_NAMESPACES_2", "PROTECTED_NAMESPACES_0 PROTECTED_NAMESPACES_2",
        "PROTECTED_NAMESPACES PROTECTED_NAMESPACES_1", "PROTECTED_NAMESPACES PROTECTED_NAMESPACES_0", "PROTECTEDNAMESPACES PROTECTED_NAMESPACES",
        "PROTECTEDNAMESPACES_0 PROTECTED_NAMESPACES_1", "PROTECTED_NAMESPACES_00"})
    void aListNumberedWithAGapStopsTheStart(String names) {
        assertThatThrownBy(() -> new ApprovalAuthorityConfiguration(with(variables(list(names)))))
                .isInstanceOf(IllegalStateException.class).hasMessageContaining("numbered from 0 without a gap").hasMessageNotContaining("platform");
    }

    @ParameterizedTest
    @ValueSource(strings = {"PROTECTED_NAMESPACES_0 PROTECTED_NAMESPACES_1 PROTECTED_NAMESPACES_2", "PROTECTEDNAMESPACES_1 PROTECTEDNAMESPACES_0"})
    void aListNumberedFromZeroProtects(String names) {
        Map<String, Object> list = list(names);
        assertThat(protectedBy(with(variables(list)))).containsAll(list.values().stream().map(Object::toString).toList());
    }

    private static Map<String, Object> list(String names) {
        return Arrays.stream(names.split(" ")).collect(Collectors.toMap(n -> "IDENTIVYR_AUTHORITY_" + n, n -> "platform" + n.length() + "x" + n.charAt(n.length() - 1) % 10));
    }

    @Test
    void theOtherVariablesOfTheProductDoNot() {
        assertThatCode(() -> new ApprovalAuthorityConfiguration(with(variables(Map.of("IDENTIVYR_APPROVAL_DB_PORT", "1", "IDENTIVYR_BIND_ADDRESS", "127.0.0.1",
                "IDENTIVYR_AUTHORITY_ENDPOINT", "https://a", "IDENTIVYR_AUTHORITY_IDENTITY", "spiffe://a/b", "IDENTIVYR_AUTHORITY_CLIENT_KEYSTORE", "/k",
                "IDENTIVYR_AUTHORITY_CLIENT_TRUSTSTORE", "/t", "IDENTIVYR_AUTHORITY_PAGE", "http://a", "IDENTIVYR_AUTHORITY_MAX_ATTEMPTS", "3")))))
                .doesNotThrowAnyException();
    }

    /** The product's own file, and every setting that the guide names. */
    @Test
    void theDocumentedSettingsDoNot() throws Exception {
        StandardEnvironment environment = with(new MapPropertySource("guide", Map.of("identivyr.authority.targets[0].source", "a",
                "identivyr.authority.targets[0].cluster-uid", "a", "identivyr.authority.targets[0].executor", "a", "identivyr.authority.people[0][1]", "a",
                "identivyr.authority.protected-namespaces[1]", "a", "identivyr.authority.max-open-operations", "1", "identivyr.metrics.port", "1",
                "identivyr.identity-provider.ca-file", "a", "identivyr.identity-provider.plain-http", "loopback")));
        new YamlPropertySourceLoader().load("product", new ClassPathResource("application.yml")).forEach(environment.getPropertySources()::addLast);
        assertThatCode(() -> new ApprovalAuthorityConfiguration(environment)).doesNotThrowAnyException();
    }

    private static void protects(StandardEnvironment environment) {
        assertThat(protectedBy(environment)).contains("platform");
    }

    private static Set<String> protectedBy(StandardEnvironment environment) {
        assertThatCode(() -> new ApprovalAuthorityConfiguration(environment)).doesNotThrowAnyException();
        environment.getPropertySources().addLast(new MapPropertySource("rest", Map.of("identivyr.authority.identity", Authority.IDENTITY,
                "identivyr.authority.signing-key-id", "k", "identivyr.authority.signing-key-file", "/k")));
        return Binder.get(environment).bind("identivyr.authority", AuthorityProperties.class).get().protectedNamespaces();
    }

    private static StandardEnvironment with(PropertySource<?> source) {
        var environment = new StandardEnvironment();
        environment.getPropertySources().addFirst(source);
        return environment;
    }

    private static SystemEnvironmentPropertySource variables(Map<String, Object> values) {
        return new SystemEnvironmentPropertySource(StandardEnvironment.SYSTEM_ENVIRONMENT_PROPERTY_SOURCE_NAME, values);
    }

    private static void refused(StandardEnvironment environment) {
        assertThatThrownBy(() -> new ApprovalAuthorityConfiguration(environment))
                .isInstanceOf(IllegalStateException.class).hasMessageContaining("identivyr.authority.people");
    }
}
