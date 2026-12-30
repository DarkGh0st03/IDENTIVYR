package io.identivyr.app.core.idp;

import static org.assertj.core.api.Assertions.assertThat;

import io.identivyr.app.core.persistence.PlatformTestDatabase;
import io.identivyr.app.core.security.KeycloakBrowserLogin;
import io.identivyr.app.core.security.Totp;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Duration;
import java.util.ArrayDeque;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.testcontainers.containers.Container;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;
import tools.jackson.databind.node.ObjectNode;

/** The steps of the guide on a realm of v1.0, which the import of the new realm file does not touch (ADR-062). */
class SeparateRolesIT {

    private static final String WEB = "identivyr-admin-web";
    private static final AdminKeycloak BEFORE = new AdminKeycloak(PlatformTestDatabase.REPOSITORY
            .resolve("backend/apps/core-app/src/test/resources/admin-realm/v1.0.json"));

    @AfterAll
    static void stop() {
        BEFORE.close();
    }

    @Test
    @DisplayName("SR-005: a realm of v1.0 gets the roles of a new one; nobody loses access on the way, and nobody gains any")
    void existingRealm() throws Exception {
        String password = KeycloakBrowserLogin.randomToken(24);
        var first = new KeycloakBrowserLogin(BEFORE.issuer()).firstLogin(WEB, "idv-admin", BEFORE.administratorPassword,
                new ArrayDeque<>(List.of(password)));
        assertThat(roles(first.result())).containsExactly("platform-admin");
        Map<String, JsonNode> accounts = accounts();

        Container.ExecResult prepared = done(BEFORE.roles("prepare"));
        assertThat(prepared.getStdout()).contains("platform-admin: idv-admin\n").contains("platform-operator: \n");
        Map<String, JsonNode> after = accounts();
        after.remove("service-account-identivyr-event-reader");
        assertThat(after).as("no account changed").isEqualTo(accounts);
        Map<String, Object> realm = realm(BEFORE);
        try (AdminKeycloak today = new AdminKeycloak()) {
            assertThat(realm).as("as in a new realm").isEqualTo(realm(today));
        }
        assertThat(BEFORE.send("GET", "/admin-events", null, BEFORE.readerToken()).statusCode()).isEqualTo(200);
        assertThat(BEFORE.send("GET", "/users", null, BEFORE.readerToken()).statusCode()).isEqualTo(403);

        assertThat(done(BEFORE.roles("prepare")).getStdout()).isEqualTo(prepared.getStdout());
        assertThat(realm(BEFORE)).as("again, nothing changes").isEqualTo(realm);

        assertThat(done(BEFORE.roles("give", "idv-admin", "platform-operator", "take", "idv-admin", "platform-admin")).getStdout())
                .contains("platform-operator: idv-admin\n").contains("platform-admin: \n").doesNotContain("WARN");
        // The code of the next half minute: Keycloak takes each one once.
        assertThat(roles(new KeycloakBrowserLogin(BEFORE.issuer()).login(WEB, "idv-admin", password,
                () -> Totp.code(first.totpSecret(), Clock.offset(Clock.systemUTC(), Duration.ofSeconds(30)))))).containsExactly("platform-operator");

        done(BEFORE.roles("auditor"));
        var auditor = new KeycloakBrowserLogin(BEFORE.issuer()).firstLogin(WEB, "idv-auditor", BEFORE.auditorPassword,
                new ArrayDeque<>(List.of(KeycloakBrowserLogin.randomToken(24))));
        assertThat(auditor.pages()).containsExactly("CONFIGURE_TOTP", "UPDATE_PASSWORD");
        assertThat(roles(auditor.result())).containsExactly("platform-auditor");
        assertThat(done(BEFORE.roles("auditor")).getStdout()).contains("left as it is");
        assertThat(done(BEFORE.roles("give", "idv-approver", "platform-auditor")).getStdout())
                .contains("WARN idv-approver is an auditor and also has: remediation-approver.").doesNotContain("WARN idv-auditor");
    }

    @Test
    @DisplayName("SR-006: a role that comes through a group, or inside another role, is listed with a warning, and is not said to be taken away")
    void rolesNotGivenDirectly() throws Exception {
        try (AdminKeycloak today = new AdminKeycloak()) {
            today.admin("POST", "/users", "{\"username\": \"anna\", \"enabled\": true}");
            String anna = today.admin("GET", "/users?exact=true&username=anna", null).get(0).get("id").asString();
            String core = "/clients/" + client(today, "identivyr-core-api").get("id").asString() + "/roles/";
            String admin = "[" + today.admin("GET", core + "platform-admin", null) + "]";
            today.admin("POST", "/groups", "{\"name\": \"team\"}");
            String group = today.admin("GET", "/groups?search=team", null).get(0).get("id").asString();
            today.admin("POST", "/groups/" + group + "/role-mappings/clients/" + core.split("/")[2], admin);
            today.admin("PUT", "/users/" + anna + "/groups/" + group, "{}");

            assertThat(today.roles().getStdout()).contains("platform-admin: anna (not directly)\n")
                    .contains("WARN anna has platform-admin through a group or another role").doesNotContain("WARN idv");
            Container.ExecResult both = today.roles("give", "anna", "platform-viewer", "give", "anna", "platform-admin", "take", "anna", "platform-admin");
            assertThat(both.getExitCode()).isEqualTo(1);
            assertThat(both.getStderr()).contains("'anna' still has platform-admin, through a group");
            assertThat(today.roles("take", "anna", "platform-admin").getStderr()).contains("has platform-admin through a group or another role: take it away there");
            today.admin("DELETE", "/users/" + anna + "/groups/" + group, null);
            assertThat(today.roles().getStdout()).contains("platform-admin: \n").doesNotContain("WARN");

            today.admin("POST", core.replace("/roles/", "/roles/platform-auditor/composites"), admin);
            assertThat(today.roles().getStdout()).contains("platform-admin: idv-auditor (not directly)\n")
                    .contains("WARN idv-auditor is an auditor and also has: platform-admin.");
            today.admin("DELETE", core.replace("/roles/", "/roles/platform-auditor/composites"), admin);

            String reader = client(today, "identivyr-event-reader").get("id").asString();
            String account = today.admin("GET", "/clients/" + reader + "/service-account-user", null).get("id").asString();
            today.admin("PUT", "/users/" + account + "/groups/" + group, "{}");
            assertThat(today.roles().getStdout()).contains("platform-admin: service-account-identivyr-event-reader (not directly)\n");
        }
    }

    @Test
    @DisplayName("A step that cannot be done says why, ends the command and leaves no administrator behind")
    void refused() throws Exception {
        BEFORE.admin("POST", "/users", "{\"username\": \"somebody\", \"enabled\": true}"); // whom the other test does not touch
        Map<String, JsonNode> before = accounts();
        refused("the only role of 'somebody'", "give", "somebody", "platform-admin", "take", "somebody", "platform-admin");
        refused("does not have platform-viewer", "take", "somebody", "platform-viewer");
        refused("not one of", "give", "somebody", "remediation-requester");
        refused("no account 'idv-app'", "give", "idv-app", "platform-admin");
        refused("USER ROLE", "give", "somebody");
        refused("unknown step", "grant");
        assertThat(accounts().keySet()).isEqualTo(before.keySet());
        BEFORE.admin("DELETE", "/users/" + BEFORE.admin("GET", "/users?exact=true&username=somebody", null).get(0).get("id").asString(), null);
    }

    private static void refused(String why, String... steps) throws Exception {
        Container.ExecResult result = BEFORE.roles(steps);
        assertThat(result.getExitCode()).as(why).isEqualTo(1);
        assertThat(result.getStderr()).contains(why);
        assertThat(BEFORE.temporaryAdministrators()).isZero();
    }

    private static Container.ExecResult done(Container.ExecResult result) throws Exception {
        assertThat(result.getExitCode()).as(result.getStderr()).isZero();
        assertThat(BEFORE.temporaryAdministrators()).as("the temporary administrator is gone").isZero();
        assertThat(result.getStdout() + result.getStderr()).doesNotContain(BEFORE.readerSecret, BEFORE.auditorPassword);
        return result;
    }

    /** The roles in the access token, as the core reads them. */
    private static List<String> roles(KeycloakBrowserLogin.Result result) {
        assertThat(result.tokens()).as("signed in").isPresent();
        JsonNode claims = JsonMapper.shared().readTree(new String(
                Base64.getUrlDecoder().decode(result.accessToken().split("\\.")[1]), StandardCharsets.UTF_8));
        return claims.get("resource_access").get("identivyr-core-api").get("roles").valueStream().map(JsonNode::asString).sorted().toList();
    }

    /** Who there is, with every role of theirs. */
    private static Map<String, JsonNode> accounts() throws Exception {
        Map<String, JsonNode> accounts = new TreeMap<>();
        for (JsonNode user : BEFORE.admin("GET", "/users?max=1000", null)) {
            accounts.put(user.get("username").asString(), BEFORE.admin("GET", "/users/" + user.get("id").asString() + "/role-mappings", null));
        }
        return accounts;
    }

    /** What the steps have to make the same in the two realms, without the identifiers. */
    private static Map<String, Object> realm(AdminKeycloak keycloak) throws Exception {
        Map<String, Object> realm = new LinkedHashMap<>();
        String core = client(keycloak, "identivyr-core-api").get("id").asString();
        ObjectNode reader = (ObjectNode) client(keycloak, "identivyr-event-reader");
        realm.put("roles", names(keycloak, "/clients/" + core + "/roles"));
        realm.put("console", names(keycloak, "/clients/" + client(keycloak, WEB).get("id").asString() + "/scope-mappings/clients/" + core));
        realm.put("reader's roles", keycloak.admin("GET", "/clients/" + reader.get("id").asString() + "/scope-mappings", null)
                .get("clientMappings").propertyNames().toString());
        JsonNode account = keycloak.admin("GET", "/clients/" + reader.get("id").asString() + "/service-account-user", null);
        realm.put("reader's rights", keycloak.admin("GET", "/users/" + account.get("id").asString() + "/role-mappings", null).get("clientMappings")
                .valueStream().map(c -> c.get("client").asString() + names(c.get("mappings"))).toList());
        assertThat(keycloak.admin("GET", "/clients/" + reader.get("id").asString() + "/client-secret", null).get("value").asString())
                .isEqualTo(keycloak.readerSecret);
        // What Keycloak itself adds, and differently, to a client that is imported and to one that is created: about signing out,
        // which this client never does, and a scope that only names the client in its own tokens.
        ((ObjectNode) reader.get("attributes")).remove(List.of("client.secret.creation.time", "realm_client", "post.logout.redirect.uris",
                "backchannel.logout.revoke.offline.tokens", "backchannel.logout.session.required"));
        List<String> scopes = reader.remove("defaultClientScopes").valueStream().map(JsonNode::asString)
                .filter(scope -> !scope.equals("service_account")).sorted().toList();
        realm.put("reader's scopes", scopes);
        reader.remove(List.of("id", "secret"));
        realm.put("reader", reader);
        realm.put("events", keycloak.admin("GET", "/events/config", null));
        realm.put("lifetime", keycloak.admin("GET", "", null).get("attributes").get("adminEventsExpiration"));
        return realm;
    }

    private static JsonNode client(AdminKeycloak keycloak, String id) throws Exception {
        return keycloak.admin("GET", "/clients?clientId=" + id, null).get(0);
    }

    private static List<String> names(AdminKeycloak keycloak, String path) throws Exception {
        return names(keycloak.admin("GET", path, null));
    }

    private static List<String> names(JsonNode roles) {
        return roles.valueStream().map(r -> r.get("name").asString() + ": " + (r.get("name").asString().equals("platform-admin") ? ""
                : r.path("description").asString(""))).sorted().toList();
    }
}
