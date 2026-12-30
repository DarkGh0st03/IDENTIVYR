package io.identivyr.app.core.console;

import static org.assertj.core.api.Assertions.assertThat;

import io.identivyr.app.core.persistence.PlatformTestDatabase;
import io.identivyr.testsupport.TestServicePki;
import io.identivyr.testsupport.api.ShowsApi;
import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.file.Files;
import java.nio.file.Path;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;

@ShowsApi("GET /api/v1/sign-in")
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
class ConsoleIT {

    private static final String PAGE = "<html><script>alert(1)</script><script src=\"main-ABCDEFGH.js\"></script></html>";
    private static final String BROWSER = "text/html,application/xhtml+xml,*/*;q=0.8";
    @TempDir
    static Path directory;

    private final HttpClient http = HttpClient.newHttpClient();
    @Value("${local.server.port}")
    private int port;

    @DynamicPropertySource
    static void configure(DynamicPropertyRegistry registry) throws IOException {
        PlatformTestDatabase.shared().register(registry);
        Files.writeString(directory.resolve("index.html"), PAGE);
        Files.writeString(directory.resolve("main-ABCDEFGH.js"), "main()");
        registry.add("identivyr.console.directory", directory::toString);
        registry.add("identivyr.identity-provider.ca-file", TestServicePki.create(Files.createTempDirectory("identivyr-console-pki")).caCertificate()::toString);
        registry.add("identivyr.security.admin-oidc.issuer-uri", () -> "https://keycloak.example:8443/realms/identivyr-admin");
    }

    private HttpResponse<String> send(String method, String path, String accept) throws Exception {
        return http.send(HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + port + path)).header("Accept", accept)
                .method(method, HttpRequest.BodyPublishers.noBody()).build(), HttpResponse.BodyHandlers.ofString());
    }

    @Test
    @DisplayName("The page is never stored, and allows only the build's scripts, this server and Keycloak")
    void page() throws Exception {
        for (String path : new String[] {"/", "/index.html", "/identities/3f2a?tab=groups"}) {
            HttpResponse<String> page = send("GET", path, BROWSER);
            assertThat(page.statusCode()).as(path).isEqualTo(200);
            assertThat(page.body()).isEqualTo(PAGE);
            assertThat(page.headers().firstValue("Content-Type")).hasValue("text/html;charset=UTF-8");
            assertThat(page.headers().allValues("Cache-Control")).containsExactly("no-store");
            assertThat(page.headers().allValues("Content-Security-Policy")).containsExactly("default-src 'none'; "
                    + "script-src 'self' 'sha256-bhHHL3z2vDgxUt0W3dWQOrprscmda2Y5pLsLg4GF+pI='; style-src 'self' 'unsafe-inline'; img-src 'self' data:; "
                    + "font-src 'self'; connect-src 'self' https://keycloak.example:8443; base-uri 'self'; form-action 'none'; frame-ancestors 'none'");
            assertThat(page.headers().firstValue("X-Content-Type-Options")).hasValue("nosniff");
            assertThat(page.headers().firstValue("X-Frame-Options")).hasValue("DENY");
            assertThat(page.headers().firstValue("Referrer-Policy")).hasValue("no-referrer");
            assertThat(page.headers().firstValue("Cross-Origin-Opener-Policy")).hasValue("same-origin");
            assertThat(page.headers().firstValue("Cross-Origin-Resource-Policy")).hasValue("same-origin");
            assertThat(page.headers().firstValue("Permissions-Policy")).isPresent();
            assertThat(page.headers().firstValue("Set-Cookie")).isEmpty();
        }
    }

    @Test
    @DisplayName("The console asks where to sign in: an answer that is never stored, and the place its page may connect to")
    void signIn() throws Exception {
        HttpResponse<String> answer = send("GET", "/api/v1/sign-in", "application/json");
        assertThat(answer.statusCode()).isEqualTo(200);
        assertThat(answer.body()).isEqualTo("{\"issuer\":\"https://keycloak.example:8443/realms/identivyr-admin\"}");
        assertThat(answer.headers().allValues("Cache-Control")).containsExactly("no-store");
        assertThat(send("GET", "/", BROWSER).headers().firstValue("Content-Security-Policy").orElseThrow())
                .contains("connect-src 'self' https://keycloak.example:8443;");
        assertThat(send("GET", "/api/v1/sign-in", "text/csv").body()).isEqualTo(answer.body());
        for (String method : new String[] {"POST", "PUT", "DELETE", "OPTIONS"}) {
            assertThat(send(method, "/api/v1/sign-in", "*/*").statusCode()).as(method).isEqualTo(401);
        }
        for (String path : new String[] {"/api/v1/sign-in/", "/api/v1/sign-in/x"}) {
            assertThat(send("GET", path, "*/*").statusCode()).as(path).isIn(400, 401);
        }
    }

    @Test
    @DisplayName("A file with a digest in its name is kept for a year")
    void script() throws Exception {
        HttpResponse<String> script = send("GET", "/main-ABCDEFGH.js", "*/*");
        assertThat(script.statusCode()).isEqualTo(200);
        assertThat(script.body()).isEqualTo("main()");
        assertThat(script.headers().firstValue("Content-Type")).hasValue("text/javascript;charset=UTF-8");
        assertThat(script.headers().allValues("Cache-Control")).containsExactly("max-age=31536000, public, immutable");
        assertThat(send("HEAD", "/main-ABCDEFGH.js", "*/*").body()).isEmpty();
    }

    @Test
    @DisplayName("Nothing else changes: the API, the management endpoints, other files and other methods stay closed")
    void everythingElse() throws Exception {
        for (String path : new String[] {"/api", "/api/v1/admin/audit-events", "/api/v1/none", "/actuator", "/actuator/env", "/actuator/metrics", "/actuator/prometheus", "/error"}) {
            assertThat(send("GET", path, BROWSER).statusCode()).as(path).isEqualTo(401);
        }
        assertThat(send("GET", "/actuator/health", BROWSER).statusCode()).isEqualTo(200);
        for (String path : new String[] {"/other.js", "/main-ABCDEFGH.js.map", "/application.yml", "/metrics"}) {
            assertThat(send("GET", path, "*/*").statusCode()).as(path).isEqualTo(401);
        }
        for (String path : new String[] {"/%2e%2e/etc/passwd", "/..%2f..%2fetc/passwd", "/;/api/v1/admin/audit-events", "/%61pi/v1/admin/audit-events", "//api/v1"}) {
            HttpResponse<String> answer = send("GET", path, BROWSER);
            assertThat(answer.statusCode() >= 400 || answer.body().equals(PAGE)).as("%s: %s", path, answer).isTrue();
        }
        for (String method : new String[] {"POST", "PUT", "DELETE", "OPTIONS"}) {
            assertThat(send(method, "/", BROWSER).statusCode()).as(method).isIn(401, 403);
        }
    }
}
