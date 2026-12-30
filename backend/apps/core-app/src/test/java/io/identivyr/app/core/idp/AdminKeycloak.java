package io.identivyr.app.core.idp;

import io.identivyr.app.core.persistence.PlatformTestDatabase;
import io.identivyr.app.core.security.KeycloakBrowserLogin;
import io.identivyr.testsupport.TestServicePki;
import java.io.IOException;
import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyStore;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.regex.Pattern;
import org.testcontainers.containers.Container;
import org.testcontainers.containers.GenericContainer;
import org.testcontainers.containers.wait.strategy.Wait;
import org.testcontainers.images.builder.Transferable;
import org.testcontainers.utility.DockerImageName;
import org.testcontainers.utility.MountableFile;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

/** The Keycloak of the administrative plane, with the image and the realm file that are deployed, and an administrator to change it. */
final class AdminKeycloak implements AutoCloseable {

    static final String REALM = "identivyr-admin";
    final String readerSecret = KeycloakBrowserLogin.randomToken(24);
    final String administratorPassword = KeycloakBrowserLogin.randomToken(24);
    final String auditorPassword = KeycloakBrowserLogin.randomToken(24);
    private final String bootstrapPassword = KeycloakBrowserLogin.randomToken(24);
    private final HttpClient http = HttpClient.newHttpClient();
    private final GenericContainer<?> container;

    AdminKeycloak() {
        this(PlatformTestDatabase.REPOSITORY.resolve("infra/admin-plane/keycloak/import/identivyr-admin-realm.json"));
    }

    /** With the realm file of another version. */
    @SuppressWarnings("resource") // Closed by close(); Testcontainers also reaps it.
    AdminKeycloak(Path realm) {
        List<String> tls = certificate();
        container = new GenericContainer<>(image()).withExposedPorts(8080, 9000).withEnv("KC_HTTP_ENABLED", "true")
                .withEnv("KC_HOSTNAME_STRICT", "false").withEnv("KC_HEALTH_ENABLED", "true")
                // The tests speak HTTP to it; roles.sh, in the container, only TLS, as where it is deployed (ADR-064).
                .withEnv("KC_HTTPS_CERTIFICATE_FILE", "/opt/identivyr/tls/tls.pem")
                .withEnv("KC_HTTPS_CERTIFICATE_KEY_FILE", "/opt/identivyr/tls/tls.key").withEnv("KC_HTTP_MANAGEMENT_SCHEME", "http")
                // Keycloak looks for expired events every 15 minutes.
                .withEnv("KC_SPI_SCHEDULED_INTERVAL", "3")
                .withEnv("KC_FEATURES_DISABLED", "impersonation,kerberos,device-flow,ciba")
                .withEnv("KC_BOOTSTRAP_ADMIN_USERNAME", "it-admin").withEnv("KC_BOOTSTRAP_ADMIN_PASSWORD", bootstrapPassword)
                .withEnv("IDV_INITIAL_ADMIN_PASSWORD", administratorPassword)
                .withEnv("IDV_INITIAL_APPROVER_PASSWORD", KeycloakBrowserLogin.randomToken(24))
                .withEnv("IDV_APPROVAL_CLIENT_SECRET", KeycloakBrowserLogin.randomToken(24))
                .withEnv("IDV_INITIAL_AUDITOR_PASSWORD", auditorPassword).withEnv("IDV_EVENTS_CLIENT_SECRET", readerSecret)
                .withCopyFileToContainer(MountableFile.forHostPath(realm), "/opt/keycloak/data/import/identivyr-admin-realm.json")
                .withCopyFileToContainer(MountableFile.forHostPath(
                        PlatformTestDatabase.REPOSITORY.resolve("infra/admin-plane/keycloak/roles.sh")), "/opt/identivyr/roles.sh")
                .withCopyToContainer(Transferable.of(tls.get(0)), "/opt/identivyr/tls/tls.pem")
                .withCopyToContainer(Transferable.of(tls.get(1)), "/opt/identivyr/tls/tls.key")
                .withCopyToContainer(Transferable.of(readerSecret), "/run/secrets/idp_events_client_secret")
                .withCopyToContainer(Transferable.of(auditorPassword), "/run/secrets/initial_auditor_password")
                .withCommand("start", "--import-realm")
                .waitingFor(Wait.forHttp("/health/ready").forPort(9000).withStartupTimeout(Duration.ofMinutes(5)));
        container.start();
    }

    URI issuer() {
        return URI.create(base() + "/realms/" + REALM);
    }

    private String base() {
        return "http://" + container.getHost() + ":" + container.getMappedPort(8080);
    }

    /** A request to the administration of the realm by an administrator of the whole Keycloak; fails unless it is done. */
    JsonNode admin(String method, String path, String body) throws IOException, InterruptedException {
        return admin(REALM, method, path, body);
    }

    private JsonNode admin(String realm, String method, String path, String body) throws IOException, InterruptedException {
        HttpResponse<String> token = http.send(HttpRequest.newBuilder(URI.create(base() + "/realms/master/protocol/openid-connect/token"))
                .header("Content-Type", "application/x-www-form-urlencoded").POST(HttpRequest.BodyPublishers.ofString(
                        "grant_type=password&client_id=admin-cli&username=it-admin&password="
                                + URLEncoder.encode(bootstrapPassword, StandardCharsets.UTF_8))).build(), HttpResponse.BodyHandlers.ofString());
        HttpResponse<String> answer = send(realm, method, path, body, JsonMapper.shared().readTree(token.body()).get("access_token").asString());
        if (answer.statusCode() / 100 != 2) {
            throw new IllegalStateException(method + " " + path + " answered " + answer.statusCode());
        }
        return answer.body().isEmpty() ? null : JsonMapper.shared().readTree(answer.body());
    }

    /** What {@code admin-plane.sh roles} does in the container, with a temporary administrator made here. */
    Container.ExecResult roles(String... steps) throws IOException, InterruptedException {
        String id = "identivyr-temporary-" + KeycloakBrowserLogin.randomToken(8);
        admin("master", "POST", "/clients", """
                {"clientId": "%s", "secret": "%s", "serviceAccountsEnabled": true, "standardFlowEnabled": false,
                 "defaultClientScopes": ["basic", "roles", "kc-admin-api"]}""".formatted(id, bootstrapPassword));
        String client = admin("master", "GET", "/clients?clientId=" + id, null).get(0).get("id").asString();
        String account = admin("master", "GET", "/clients/" + client + "/service-account-user", null).get("id").asString();
        admin("master", "POST", "/users/" + account + "/role-mappings/realm", "[" + admin("master", "GET", "/roles/admin", null) + "]");
        List<String> command = new ArrayList<>(List.of("bash", "-c",
                "printf '%s\\n' \"$KC_BOOTSTRAP_ADMIN_PASSWORD\" | bash /opt/identivyr/roles.sh \"$@\"", "roles", id));
        command.addAll(List.of(steps));
        return container.execInContainer(command.toArray(String[]::new));
    }

    /** The temporary administrators that are left. */
    long temporaryAdministrators() throws IOException, InterruptedException {
        return admin("master", "GET", "/clients?search=true&clientId=identivyr-temporary-", null).size();
    }

    HttpResponse<String> send(String method, String path, String body, String token) throws IOException, InterruptedException {
        return send(REALM, method, path, body, token);
    }

    private HttpResponse<String> send(String realm, String method, String path, String body, String token)
            throws IOException, InterruptedException {
        return http.send(HttpRequest.newBuilder(URI.create(base() + "/admin/realms/" + realm + path)).header("Authorization", "Bearer " + token)
                .header("Content-Type", "application/json").method(method, body == null ? HttpRequest.BodyPublishers.noBody()
                        : HttpRequest.BodyPublishers.ofString(body)).build(), HttpResponse.BodyHandlers.ofString());
    }

    /** The token of the client that reads events. */
    String readerToken() throws IOException, InterruptedException {
        HttpResponse<String> token = http.send(HttpRequest.newBuilder(URI.create(issuer() + "/protocol/openid-connect/token"))
                .header("Content-Type", "application/x-www-form-urlencoded").POST(HttpRequest.BodyPublishers.ofString(
                        "grant_type=client_credentials&client_id=identivyr-event-reader&client_secret="
                                + URLEncoder.encode(readerSecret, StandardCharsets.UTF_8))).build(), HttpResponse.BodyHandlers.ofString());
        return JsonMapper.shared().readTree(token.body()).get("access_token").asString();
    }

    void stop() {
        container.getDockerClient().pauseContainerCmd(container.getContainerId()).exec();
    }

    void resume() {
        container.getDockerClient().unpauseContainerCmd(container.getContainerId()).exec();
    }

    @Override
    public void close() {
        container.stop();
    }

    /** For localhost: the certificate and its key, in PEM. */
    private static List<String> certificate() {
        try {
            TestServicePki.Store store = TestServicePki.create(Files.createTempDirectory("identivyr-keycloak-pki")).issue(null, TestServicePki.Usage.SERVER);
            KeyStore keys = KeyStore.getInstance(store.path().toFile(), store.passwordText().toCharArray());
            String alias = keys.aliases().nextElement();
            return List.of(pem("CERTIFICATE", keys.getCertificate(alias).getEncoded()),
                    pem("PRIVATE KEY", keys.getKey(alias, store.passwordText().toCharArray()).getEncoded()));
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    private static String pem(String what, byte[] der) {
        return "-----BEGIN " + what + "-----\n" + Base64.getMimeEncoder(64, new byte[] {'\n'}).encodeToString(der) + "\n-----END " + what + "-----\n";
    }

    private static DockerImageName image() {
        try {
            var matcher = Pattern.compile("image:\\s*(quay\\.io/keycloak/keycloak:[^@\\s]+@sha256:[0-9a-f]{64})")
                    .matcher(Files.readString(PlatformTestDatabase.REPOSITORY.resolve("infra/admin-plane/compose.yaml")));
            if (!matcher.find()) {
                throw new IllegalStateException("No digest-pinned Keycloak image in compose.yaml");
            }
            return DockerImageName.parse(matcher.group(1));
        } catch (IOException e) {
            throw new IllegalStateException(e);
        }
    }
}
