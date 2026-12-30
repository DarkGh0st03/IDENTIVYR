package io.identivyr.app.approvalauthority.web;

import static io.identivyr.app.approvalauthority.support.Authority.CLUSTER;
import static io.identivyr.app.approvalauthority.support.Authority.CORE;
import static io.identivyr.app.approvalauthority.support.Authority.EXECUTOR;
import static io.identivyr.app.approvalauthority.support.Authority.SOURCE;
import static io.identivyr.app.approvalauthority.support.Authority.checkpoint;
import static io.identivyr.app.approvalauthority.support.AuthorityTestDatabase.secret;
import static org.assertj.core.api.Assertions.assertThat;

import io.identivyr.app.approvalauthority.operation.OperationService;
import io.identivyr.app.approvalauthority.operation.OperationView.State;
import io.identivyr.app.approvalauthority.support.Authority;
import io.identivyr.app.approvalauthority.support.AuthorityTestDatabase;
import io.identivyr.app.approvalauthority.support.Browser;
import io.identivyr.approval.RoleBindingDeletion;
import io.identivyr.testsupport.TestPorts;
import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.MethodOrderer;
import org.junit.jupiter.api.Order;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestMethodOrder;
import org.junit.jupiter.api.extension.ExtendWith;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.system.CapturedOutput;
import org.springframework.boot.test.system.OutputCaptureExtension;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.testcontainers.containers.GenericContainer;
import org.testcontainers.containers.wait.strategy.Wait;
import org.testcontainers.images.builder.Transferable;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;
import tools.jackson.databind.node.ArrayNode;
import tools.jackson.databind.node.ObjectNode;

/**
 * Two different people, on the real admin Keycloak with the deployed realm file, take a remediation from the draft to a
 * grant. Only the address of the authority in the realm file changes, because the test uses a free port. Everyone signs
 * in with password and TOTP through the forms, as in a browser.
 */
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.DEFINED_PORT)
@ExtendWith(OutputCaptureExtension.class)
@TestMethodOrder(MethodOrderer.OrderAnnotation.class)
class KeycloakApprovalIT {

    private static final JsonMapper JSON = JsonMapper.builder().build();
    private static final HttpClient HTTP = HttpClient.newHttpClient();
    private static final String CLIENT = "identivyr-approval-authority";
    private static final String CLIENT_SECRET = secret();
    private static final String MASTER_PASSWORD = secret();
    private static final int PORT = TestPorts.reserve();
    private static final String ORIGIN = "http://localhost:" + PORT;

    private record User(String name, String password, String otp, List<String> roles) {
    }

    private static final User REQUESTER = user("it-requester", "remediation-requester");
    private static final User APPROVER = user("it-approver", "remediation-approver");
    private static final User BOTH = user("it-both", "remediation-requester", "remediation-approver");
    private static final User ROLE_REMOVED = user("it-role-removed", "remediation-approver");
    private static final User DISABLED = user("it-disabled", "remediation-approver");
    private static final User SIGNED_OUT = user("it-signed-out", "remediation-approver");
    private static final User DURING_OUTAGE = user("it-outage", "remediation-approver");
    private static final User NO_ROLE = user("it-no-role");
    private static final User NO_OTP = new User("it-no-otp", secret(), null, List.of("remediation-approver"));
    private static final List<User> USERS =
            List.of(REQUESTER, APPROVER, BOTH, ROLE_REMOVED, DISABLED, SIGNED_OUT, DURING_OUTAGE, NO_ROLE, NO_OTP);

    @SuppressWarnings("resource") // Stopped in @AfterAll.
    private static final GenericContainer<?> KEYCLOAK = new GenericContainer<>(AuthorityTestDatabase.pinned("quay.io/keycloak/keycloak"))
            .withExposedPorts(8080, 9000)
            .withEnv("KC_HTTP_ENABLED", "true").withEnv("KC_HOSTNAME_STRICT", "false").withEnv("KC_HEALTH_ENABLED", "true")
            .withEnv("KC_FEATURES_DISABLED", "impersonation,kerberos,device-flow,ciba")
            .withEnv("KC_BOOTSTRAP_ADMIN_USERNAME", "it-master").withEnv("KC_BOOTSTRAP_ADMIN_PASSWORD", MASTER_PASSWORD)
            .withEnv("IDV_INITIAL_ADMIN_PASSWORD", secret()).withEnv("IDV_INITIAL_APPROVER_PASSWORD", secret())
            .withEnv("IDV_APPROVAL_CLIENT_SECRET", CLIENT_SECRET)
            .withEnv("IDV_INITIAL_AUDITOR_PASSWORD", secret()).withEnv("IDV_EVENTS_CLIENT_SECRET", secret())
            .withCopyToContainer(Transferable.of(realm(), 0644), "/opt/keycloak/data/import/identivyr-admin-realm.json")
            .withCommand("start", "--import-realm")
            .waitingFor(Wait.forHttp("/health/ready").forPort(9000).withStartupTimeout(Duration.ofMinutes(5)));

    static {
        KEYCLOAK.start();
    }

    @Autowired
    private OperationService operations;

    @DynamicPropertySource
    static void configure(DynamicPropertyRegistry registry) throws IOException {
        AuthorityTestDatabase.shared().reset();
        AuthorityTestDatabase.shared().register(registry);
        String key = Authority.keyFile(Files.createTempDirectory("authority-key")).toString();
        registry.add("server.port", () -> PORT);
        registry.add("identivyr.authority.signing-key-id", () -> Authority.KEY_ID);
        registry.add("identivyr.authority.signing-key-file", () -> key);
        registry.add("identivyr.authority.targets[0].source", () -> SOURCE);
        registry.add("identivyr.authority.targets[0].cluster-uid", () -> CLUSTER);
        registry.add("identivyr.authority.targets[0].executor", () -> EXECUTOR);
        for (int i = 0; i < USERS.size(); i++) {
            User person = USERS.get(i);
            registry.add("identivyr.authority.people[" + i + "]", () -> id(person));
        }
        registry.add("identivyr.authority.web.public-origin", () -> ORIGIN);
        registry.add("identivyr.authority.web.issuer", KeycloakApprovalIT::issuer);
        registry.add("identivyr.authority.web.client-secret", () -> CLIENT_SECRET);
        registry.add("identivyr.authority.web.timeout", () -> "2s");
    }

    @AfterAll
    static void stop() {
        KEYCLOAK.stop();
    }

    @Test
    @Order(1)
    void aPersonAsksAnotherApprovesAndTheExecutorGetsAGrant(CapturedOutput output) throws Exception {
        RoleBindingDeletion o = submitted(REQUESTER);
        String path = path(o);
        Browser requester = new Browser();
        HttpResponse<String> page = signIn(requester, ORIGIN + path, REQUESTER);
        page = requester.press(page, path + "/confirm");
        assertThat(page.body()).contains("State: Pending approval");

        Browser approver = new Browser();
        page = signIn(approver, ORIGIN + path, APPROVER);
        assertThat(page.body()).contains(o.namespace(), o.name(), o.digest());
        page = approver.press(page, path + "/approve");
        assertThat(page.body()).contains("State: Approved", "it-requester", "it-approver");

        var issued = operations.claim(EXECUTOR, o.operationId(), UUID.randomUUID());
        var grant = Authority.verifier(EXECUTOR, Clock.systemUTC()).verify(issued.grant(), o);
        assertThat(grant.requester()).isEqualTo(id(REQUESTER));
        assertThat(grant.approver()).isEqualTo(id(APPROVER)).isNotEqualTo(grant.requester());

        assertThat(output.getAll()).doesNotContain("eyJ").doesNotContain(CLIENT_SECRET);
        for (User u : USERS) {
            assertThat(output.getAll()).doesNotContain(u.password());
        }
    }

    @Test
    @Order(2)
    void onePersonWithBothRolesDoesNotApproveTheirOwnRequest() {
        RoleBindingDeletion o = submitted(BOTH);
        Browser browser = new Browser();
        HttpResponse<String> page = browser.press(signIn(browser, ORIGIN + path(o), BOTH), path(o) + "/confirm");
        Map<String, String> fields = Browser.fields(page.body(), path(o) + "/reject");
        assertThat(browser.post(ORIGIN + path(o) + "/approve", fields).statusCode()).isEqualTo(403);
        assertThat(state(o)).isEqualTo(State.PENDING_APPROVAL);
    }

    @Test
    @Order(3)
    void withoutTotpOrRoleNobodyComesIn() {
        RoleBindingDeletion o = submitted(REQUESTER);
        HttpResponse<String> page = signIn(new Browser(), ORIGIN + path(o), NO_OTP);
        assertThat(page.uri().toString()).startsWith(issuer());
        assertThat(page.body()).contains("kc-totp-settings-form").doesNotContain(o.name());
        page = signIn(new Browser(), ORIGIN + path(o), NO_ROLE);
        assertThat(page.statusCode()).isEqualTo(403);
        assertThat(page.body()).contains("Not allowed").doesNotContain(o.name());
    }

    @Test
    @Order(4)
    void aRoleAccountOrSessionTakenAwayStopsTheDecision() throws Exception {
        Map<User, ThrowingAction> actions = new HashMap<>();
        actions.put(ROLE_REMOVED, () -> {
            String client = admin("GET", "/clients?clientId=" + CLIENT, null).get(0).get("id").asString();
            JsonNode role = admin("GET", "/clients/" + client + "/roles/remediation-approver", null);
            admin("DELETE", "/users/" + id(ROLE_REMOVED) + "/role-mappings/clients/" + client, "[" + role + "]");
        });
        actions.put(DISABLED, () -> {
            ObjectNode user = (ObjectNode) admin("GET", "/users/" + id(DISABLED), null);
            admin("PUT", "/users/" + id(DISABLED), user.put("enabled", false).toString());
        });
        actions.put(SIGNED_OUT, () -> admin("POST", "/users/" + id(SIGNED_OUT) + "/logout", null));
        for (var action : actions.entrySet()) {
            RoleBindingDeletion o = confirmed();
            Browser browser = new Browser();
            HttpResponse<String> page = signIn(browser, ORIGIN + path(o), action.getKey());
            assertThat(Browser.offers(page, path(o) + "/approve")).as(action.getKey().name()).isTrue();
            action.getValue().run();
            assertThat(browser.press(page, path(o) + "/approve").statusCode()).as(action.getKey().name()).isEqualTo(403);
            assertThat(state(o)).isEqualTo(State.PENDING_APPROVAL);
        }
    }

    @Test
    @Order(5)
    void theRealmGivesTheTwoRolesToTwoDifferentPeople() throws Exception {
        JsonNode client = admin("GET", "/clients?clientId=" + CLIENT, null).get(0);
        assertThat(client.get("publicClient").asBoolean()).isFalse();
        assertThat(client.get("standardFlowEnabled").asBoolean()).isTrue();
        for (String off : List.of("implicitFlowEnabled", "directAccessGrantsEnabled", "serviceAccountsEnabled", "fullScopeAllowed")) {
            assertThat(client.get(off).asBoolean()).as(off).isFalse();
        }
        assertThat(client.get("redirectUris").toString()).isEqualTo("[\"" + ORIGIN + "/approval/callback\"]");
        assertThat(client.get("attributes").get("pkce.code.challenge.method").asString()).isEqualTo("S256");
        assertThat(client.get("attributes").get("minimum.acr.value").asString()).isEqualTo("mfa");
        assertThat(client.get("attributes").get("use.refresh.tokens").asString()).isEqualTo("false");
        for (String[] expected : new String[][] {{"idv-admin", "remediation-requester"}, {"idv-approver", "remediation-approver"}}) {
            JsonNode user = admin("GET", "/users?exact=true&username=" + expected[0], null).get(0);
            assertThat(user.get("requiredActions").toString()).contains("UPDATE_PASSWORD", "CONFIGURE_TOTP");
            JsonNode roles = admin("GET", "/users/" + user.get("id").asString() + "/role-mappings/clients/" + client.get("id").asString(), null);
            assertThat(roles.size()).isEqualTo(1);
            assertThat(roles.get(0).get("name").asString()).isEqualTo(expected[1]);
        }
    }

    @Test
    @Order(6)
    void whileKeycloakIsDownNothingIsApprovedAndGrantsCanBeHalted() {
        RoleBindingDeletion o = confirmed();
        Browser browser = new Browser();
        HttpResponse<String> page = signIn(browser, ORIGIN + path(o), DURING_OUTAGE);
        KEYCLOAK.getDockerClient().pauseContainerCmd(KEYCLOAK.getContainerId()).exec();
        try {
            assertThat(browser.press(page, path(o) + "/approve").statusCode()).isEqualTo(503);
            assertThat(state(o)).isEqualTo(State.PENDING_APPROVAL);
            assertThat(browser.press(browser.get(ORIGIN + "/approval"), "/approval/halt").body()).contains("Halted: no grant is issued.");
        } finally {
            KEYCLOAK.getDockerClient().unpauseContainerCmd(KEYCLOAK.getContainerId()).exec();
        }
        assertThat(browser.press(page, path(o) + "/approve").statusCode()).isEqualTo(200);
        assertThat(state(o)).isEqualTo(State.APPROVED);
        assertThat(operations.halted()).isTrue();
    }

    // --- Help ------------------------------------------------------------------------------------------

    private interface ThrowingAction {
        void run() throws Exception;
    }

    private RoleBindingDeletion submitted(User requester) {
        RoleBindingDeletion o = Authority.operation(Instant.now(), SOURCE, CLUSTER, EXECUTOR, "payments", "ci-deploy", id(requester), Duration.ofHours(1));
        operations.submit(CORE, o.operationId(), o.canonicalBytes(), "", checkpoint());
        return o;
    }

    private RoleBindingDeletion confirmed() {
        RoleBindingDeletion o = submitted(REQUESTER);
        operations.confirm(new io.identivyr.app.approvalauthority.operation.Person(id(REQUESTER), "it-requester", Instant.now(),
                Instant.now().plusSeconds(10)), o.operationId(), o.digest());
        return o;
    }

    private State state(RoleBindingDeletion o) {
        return operations.find(o.operationId()).orElseThrow().state(Instant.now());
    }

    private static String path(RoleBindingDeletion o) {
        return "/approval/operations/" + o.operationId();
    }

    /** Opens a page of the authority and goes through Keycloak's forms. */
    private static HttpResponse<String> signIn(Browser browser, String url, User user) {
        HttpResponse<String> page = browser.get(url);
        page = browser.post(action(page, "kc-form-login"), Map.of("username", user.name(), "password", user.password(), "credentialId", ""));
        return page.body().contains("kc-otp-login-form")
                ? browser.post(action(page, "kc-otp-login-form"), Map.of("otp", totp(user.otp()), "login", "Sign in")) : page;
    }

    private static String action(HttpResponse<String> page, String form) {
        Matcher m = Pattern.compile("<form\\b[^>]*>").matcher(page.body());
        while (m.find()) {
            Matcher action = Pattern.compile("action=\"([^\"]*)\"").matcher(m.group());
            if (m.group().contains("id=\"" + form + "\"") && action.find()) {
                return action.group(1).replace("&amp;", "&");
            }
        }
        throw new AssertionError("no " + form + " at " + page.uri() + " (" + page.statusCode() + ")");
    }

    private static User user(String name, String... roles) {
        return new User(name, secret(), secret(), List.of(roles));
    }

    /** RFC 6238 as the realm's policy asks: HMAC-SHA1, 6 digits, 30 seconds. */
    private static String totp(String secret) {
        try {
            Mac mac = Mac.getInstance("HmacSHA1");
            mac.init(new SecretKeySpec(secret.getBytes(StandardCharsets.UTF_8), "HmacSHA1"));
            byte[] hash = mac.doFinal(ByteBuffer.allocate(8).putLong(Instant.now().getEpochSecond() / 30).array());
            return String.format("%06d", (ByteBuffer.wrap(hash).getInt(hash[hash.length - 1] & 15) & 0x7fffffff) % 1_000_000);
        } catch (java.security.GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
    }

    private static byte[] realm() {
        try {
            String deployed = "http://approval.localhost:8083";
            String text = Files.readString(AuthorityTestDatabase.repository().resolve("infra/admin-plane/keycloak/import/identivyr-admin-realm.json"));
            assertThat(text).contains(deployed + "/approval/callback");
            ObjectNode realm = (ObjectNode) JSON.readTree(text.replace(deployed, ORIGIN));
            ArrayNode users = (ArrayNode) realm.get("users");
            for (User u : USERS) {
                ObjectNode node = users.addObject().put("username", u.name()).put("enabled", true).put("email", u.name() + "@identivyr.invalid")
                        .put("emailVerified", true).put("firstName", "Integration").put("lastName", "Test");
                ArrayNode credentials = node.putArray("credentials");
                credentials.addObject().put("type", "password").put("value", u.password()).put("temporary", false);
                if (u.otp() != null) {
                    credentials.addObject().put("type", "otp").put("secretData", JSON.createObjectNode().put("value", u.otp()).toString())
                            .put("credentialData", "{\"subType\":\"totp\",\"digits\":6,\"counter\":0,\"period\":30,\"algorithm\":\"HmacSHA1\"}");
                }
                ArrayNode roles = node.putObject("clientRoles").putArray(CLIENT);
                u.roles().forEach(roles::add);
            }
            return realm.toString().getBytes(StandardCharsets.UTF_8);
        } catch (IOException e) {
            throw new IllegalStateException(e);
        }
    }

    private static String base() {
        return "http://localhost:" + KEYCLOAK.getMappedPort(8080);
    }

    private static String issuer() {
        return base() + "/realms/identivyr-admin";
    }

    private static String id(User user) {
        try {
            return admin("GET", "/users?exact=true&username=" + user.name(), null).get(0).get("id").asString();
        } catch (IOException e) {
            throw new IllegalStateException(e);
        }
    }

    /** Keycloak's own administration API, with the test container's master administrator. */
    private static JsonNode admin(String method, String path, String body) throws IOException {
        try {
            var login = HTTP.send(HttpRequest.newBuilder(URI.create(base() + "/realms/master/protocol/openid-connect/token"))
                    .header("Content-Type", "application/x-www-form-urlencoded").POST(HttpRequest.BodyPublishers.ofString(
                            "grant_type=password&client_id=admin-cli&username=it-master&password=" + MASTER_PASSWORD)).build(),
                    HttpResponse.BodyHandlers.ofString());
            var request = HttpRequest.newBuilder(URI.create(base() + "/admin/realms/identivyr-admin" + path)).header("Content-Type", "application/json")
                    .header("Authorization", "Bearer " + JSON.readTree(login.body()).get("access_token").asString())
                    .method(method, body == null ? HttpRequest.BodyPublishers.noBody() : HttpRequest.BodyPublishers.ofString(body));
            var response = HTTP.send(request.build(), HttpResponse.BodyHandlers.ofString());
            if (response.statusCode() / 100 != 2) {
                throw new IOException(method + " " + path + ": " + response.statusCode());
            }
            return response.body().isEmpty() ? JSON.nullNode() : JSON.readTree(response.body());
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new IOException(e);
        }
    }
}
