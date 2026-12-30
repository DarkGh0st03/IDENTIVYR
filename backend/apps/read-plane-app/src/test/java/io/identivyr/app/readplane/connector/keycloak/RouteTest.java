package io.identivyr.app.readplane.connector.keycloak;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.lang.reflect.Method;
import java.lang.reflect.Modifier;
import java.util.Arrays;
import java.util.List;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

/** The closed list of addresses. */
class RouteTest {

    /** Every address the connector can make, with a value that tries to leave its place wherever one is taken. */
    private static List<Route> all() {
        return Arrays.stream(Route.class.getDeclaredMethods()).filter(m -> Modifier.isStatic(m.getModifiers()) && m.getReturnType() == Route.class)
                .map(RouteTest::call).toList();
    }

    private static Route call(Method m) {
        Object[] values = Arrays.stream(m.getParameterTypes()).map(t -> t == int.class ? (Object) 5 : t == long.class ? (Object) 7L : "../a b?c&d=e#f%2F").toArray();
        try {
            m.setAccessible(true);
            return (Route) m.invoke(null, values);
        } catch (ReflectiveOperationException e) {
            throw new AssertionError(e);
        }
    }

    @Test
    @DisplayName("No address of credentials, secrets, sessions, keys, events, exports or of the realm itself; every kind has one")
    void nothingElse() {
        List<Route> routes = all();
        assertThat(routes).extracting(Route::kind).contains(Route.Kind.values());
        for (Route r : routes) {
            assertThat(r.path()).as(r.path()).startsWith(r.kind() == Route.Kind.OWN_REGISTRATION ? "/realms/" : "/admin/realms/")
                    .doesNotContain("client-secret", "credential", "session", "/keys", "certificate", "event", "partial-export", "consents", "federated-identity",
                            "offline", "service-account-user", "/localization", "impersonation", "evaluate-scopes", "authz");
            assertThat(r.path()).as("not the realm itself").doesNotMatch("/admin/realms/[^/?]+(\\?.*)?");
        }
    }

    @Test
    @DisplayName("A name cannot leave its place in an address")
    void encoded() {
        for (Route r : all()) {
            assertThat(r.path()).as(r.path()).doesNotContain("../", " ", "#", "c&d", "/a%20b?");
            assertThat(r.path().chars().filter(c -> c == '?').count()).isLessThanOrEqualTo(1);
        }
        assertThat(Route.realmRoleUsers("corp", "with/slash and space", 0, 2).path())
                .isEqualTo("/admin/realms/corp/roles/with%2Fslash%20and%20space/users?briefRepresentation=true&first=0&max=2");
    }

    @ParameterizedTest
    @ValueSource(strings = {"", ".", ".."})
    @DisplayName("A name that would change the path is refused")
    void noStepUp(String name) {
        assertThatThrownBy(() -> Route.groupRoles("corp", name)).isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> Route.realmRoleUsers("corp", name, 0, 2)).isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    @DisplayName("Every list of accounts names the condition that keeps Keycloak from copying the directories, and asks for the brief form")
    void accounts() {
        assertThat(all()).filteredOn(r -> r.kind() == Route.Kind.USERS).isNotEmpty()
                .allMatch(r -> r.path().contains("briefRepresentation=true") && r.path().matches(".*createdAfter=[0-9]+.*"));
        assertThat(all()).filteredOn(r -> r.path().contains("/members") || r.path().matches(".*/roles/.*/users.*"))
                .allMatch(r -> r.path().contains("briefRepresentation=true"));
    }
}
