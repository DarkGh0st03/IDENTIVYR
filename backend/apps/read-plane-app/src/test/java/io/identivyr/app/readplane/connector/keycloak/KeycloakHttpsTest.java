package io.identivyr.app.readplane.connector.keycloak;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.assertj.core.api.Assertions.catchThrowableOfType;

import com.sun.net.httpserver.HttpsConfigurator;
import com.sun.net.httpserver.HttpsServer;
import io.identivyr.connector.spi.ConnectorConfiguration;
import io.identivyr.connector.spi.ConnectorException;
import io.identivyr.observation.ConnectorInstanceId;
import io.identivyr.observation.ErrorClass;
import io.identivyr.observation.SourceSystemKey;
import io.identivyr.testsupport.TestServicePki;
import io.identivyr.testsupport.TestServicePki.Store;
import java.io.IOException;
import java.io.InputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyStore;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CopyOnWriteArrayList;
import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;

/** The transport of the product against a server that speaks HTTPS: where the secret and the token go, and what is asked again. */
@Timeout(60)
class KeycloakHttpsTest {

    private static final String SECRET = "a-secret+with/signs=0123";
    private static final String TOKEN = String.join(".", "header", "payload", "signature");

    private record Request(String method, String address, String authorization, String body) {
    }

    /** What the server answers to a GET: a status, a header if any, and the body. */
    private record Reply(int status, String header, String value, byte[] body) {
        static Reply of(int status, String body) {
            return new Reply(status, null, null, body.getBytes(StandardCharsets.UTF_8));
        }
    }

    @TempDir
    Path directory;
    private TestServicePki pki;
    private HttpsServer server;
    private final List<Request> requests = new CopyOnWriteArrayList<>();
    private volatile List<Reply> replies = List.of();
    private volatile int signInStatus = 200;
    private volatile Duration delay = Duration.ZERO;

    @BeforeEach
    void start() throws Exception {
        pki = TestServicePki.create(directory.resolve("pki"));
        Files.writeString(directory.resolve("secret"), SECRET + "\n");
        server = serve("TLSv1.3");
    }

    private HttpsServer serve(String protocol) throws Exception {
        Store store = pki.issue(null, TestServicePki.Usage.SERVER);
        KeyStore keys = KeyStore.getInstance("PKCS12");
        try (InputStream in = Files.newInputStream(store.path())) {
            keys.load(in, store.password());
        }
        KeyManagerFactory kmf = KeyManagerFactory.getInstance("PKIX");
        kmf.init(keys, store.password());
        SSLContext tls = SSLContext.getInstance(protocol);
        tls.init(kmf.getKeyManagers(), null, null);
        HttpsServer s = HttpsServer.create(new InetSocketAddress(InetAddress.getByName("localhost"), 0), 0);
        s.setHttpsConfigurator(new HttpsConfigurator(tls) {
            @Override
            public void configure(com.sun.net.httpserver.HttpsParameters p) {
                javax.net.ssl.SSLParameters only = tls.getDefaultSSLParameters();
                only.setProtocols(new String[] {protocol});
                p.setSSLParameters(only);
            }
        });
        s.createContext("/", exchange -> {
            String body = new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8);
            requests.add(new Request(exchange.getRequestMethod(), exchange.getRequestURI().toString(),
                    exchange.getRequestHeaders().getFirst("Authorization"), body));
            Reply reply;
            if (exchange.getRequestMethod().equals("POST")) {
                reply = Reply.of(signInStatus, "{\"access_token\":\"" + TOKEN + "\",\"expires_in\":300}");
            } else {
                int n = (int) requests.stream().filter(r -> r.method().equals("GET")).count();
                reply = n <= replies.size() ? replies.get(n - 1) : Reply.of(200, "[]");
                try {
                    Thread.sleep(delay);
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                }
            }
            if (reply.header() != null) {
                exchange.getResponseHeaders().add(reply.header(), reply.value());
            }
            try {
                exchange.sendResponseHeaders(reply.status(), reply.body().length == 0 ? -1 : reply.body().length);
                exchange.getResponseBody().write(reply.body());
            } catch (IOException e) {
                // The client has left: it reads no more than it accepts.
            } finally {
                exchange.close();
            }
        });
        s.start();
        return s;
    }

    @AfterEach
    void stop() {
        server.stop(0);
    }

    private URI address() {
        return URI.create("https://localhost:" + server.getAddress().getPort());
    }

    private KeycloakTransport transport(Duration timeout) throws Exception {
        return KeycloakTransport.https(address(), "corp", "reader", pki.caCertificate(), directory.resolve("secret"), timeout);
    }

    private KeycloakApi api(Duration left) throws Exception {
        return new KeycloakApi(transport(Duration.ofSeconds(10)), Clock.systemUTC(), Instant.now().plus(left), 10, 100, Duration.ofMillis(10));
    }

    private void fails(ErrorClass errorClass, String code, KeycloakApi api) {
        ConnectorException e = catchThrowableOfType(ConnectorException.class, () -> api.list(Route.federations("corp"), Shape.of("id")));
        assertThat(e).as(code).isNotNull();
        assertThat(e.code()).isEqualTo(code);
        assertThat(e.errorClass()).isEqualTo(errorClass);
        assertThat(e.toString()).doesNotContain(SECRET, TOKEN);
    }

    private long gets() {
        return requests.stream().filter(r -> r.method().equals("GET")).count();
    }

    @Test
    @DisplayName("The secret goes to the token address in the body of a POST, and nowhere else; the token goes in a header")
    void wherePartsGo() throws Exception {
        assertThat(api(Duration.ofMinutes(1)).list(Route.users("corp", 0, 10), Shape.of("id"))).contains(List.of());
        assertThat(requests).containsExactly(
                new Request("POST", "/realms/corp/protocol/openid-connect/token", null,
                        "grant_type=client_credentials&client_id=reader&client_secret=a-secret%2Bwith%2Fsigns%3D0123"),
                new Request("GET", "/admin/realms/corp/users?briefRepresentation=true&createdAfter=0&first=0&max=10", "Bearer " + TOKEN, ""));
    }

    @Test
    @DisplayName("A redirect is not followed: the token would go where the server says")
    void redirects() throws Exception {
        replies = List.of(new Reply(302, "Location", address() + "/elsewhere", new byte[0]));
        fails(ErrorClass.INVALID_SOURCE_DATA, "keycloak.unexpected-status", api(Duration.ofMinutes(1)));
        assertThat(gets()).isEqualTo(1);
    }

    @ParameterizedTest
    @CsvSource({"429, keycloak.throttled", "503, keycloak.server-error", "500, keycloak.server-error"})
    @DisplayName("Refused for the moment: asked again, not before the time the server names; always refused, three times and then the cause")
    void refusals(int status, String code) throws Exception {
        replies = List.of(new Reply(status, "Retry-After", "1", new byte[0]));
        long start = System.nanoTime();
        assertThat(api(Duration.ofMinutes(1)).list(Route.federations("corp"), Shape.of("id"))).contains(List.of());
        assertThat(Duration.ofNanos(System.nanoTime() - start)).isGreaterThanOrEqualTo(Duration.ofSeconds(1));
        assertThat(gets()).isEqualTo(2);
        requests.clear();
        replies = List.of(Reply.of(status, "x"), Reply.of(status, "x"), Reply.of(status, "x"));
        fails(ErrorClass.UNAVAILABLE, code, api(Duration.ofMinutes(1)));
        assertThat(gets()).isEqualTo(3);
        requests.clear();
        replies = List.of(new Reply(status, "Retry-After", "120", new byte[0]));
        fails(ErrorClass.UNAVAILABLE, code, api(Duration.ofSeconds(30)));
        assertThat(gets()).as("a wait that passes the deadline is not waited for").isEqualTo(1);
    }

    @Test
    @DisplayName("A token that was revoked: a new one, once")
    void revoked() throws Exception {
        replies = List.of(Reply.of(401, ""));
        assertThat(api(Duration.ofMinutes(1)).list(Route.federations("corp"), Shape.of("id"))).isPresent();
        assertThat(requests).extracting(Request::method).containsExactly("POST", "GET", "POST", "GET");
    }

    @ParameterizedTest
    @ValueSource(ints = {400, 401})
    @DisplayName("A wrong secret is tried once: it may lock the client")
    void wrongSecret(int status) throws Exception {
        signInStatus = status;
        fails(ErrorClass.AUTHENTICATION, "keycloak.unauthenticated", api(Duration.ofMinutes(1)));
        assertThat(requests).hasSize(1);
    }

    @Test
    @DisplayName("An answer over the limit is refused, and not asked for again")
    void tooLarge() throws Exception {
        byte[] body = new byte[KeycloakTransport.MAX_BODY_BYTES + 1];
        java.util.Arrays.fill(body, (byte) ' ');
        body[0] = '[';
        body[body.length - 2] = ']';
        replies = List.of(new Reply(200, null, null, body));
        fails(ErrorClass.LIMIT_EXCEEDED, "keycloak.answer-too-large", api(Duration.ofMinutes(1)));
        assertThat(gets()).isEqualTo(1);
        requests.clear();
        replies = List.of(new Reply(200, null, null, java.util.Arrays.copyOf(body, KeycloakTransport.MAX_BODY_BYTES)));
        body[KeycloakTransport.MAX_BODY_BYTES - 1] = ']';
        replies = List.of(new Reply(200, null, null, java.util.Arrays.copyOf(body, KeycloakTransport.MAX_BODY_BYTES)));
        assertThat(api(Duration.ofMinutes(1)).list(Route.federations("corp"), Shape.of("id"))).as("exactly the limit").contains(List.of());
    }

    @Test
    void slow() throws Exception {
        delay = Duration.ofSeconds(2);
        KeycloakApi api = new KeycloakApi(transport(Duration.ofMillis(300)), Clock.systemUTC(), Instant.now().plusSeconds(30), 10, 100, Duration.ofMillis(10));
        fails(ErrorClass.TIMEOUT, "keycloak.timeout", api);
    }

    @Test
    @DisplayName("Nobody there; an authority that is not the trusted one; a name the certificate doesn't carry; an older TLS")
    void connections() throws Exception {
        KeycloakApi trusted = api(Duration.ofMinutes(1));
        Path other = TestServicePki.create(directory.resolve("other")).caCertificate();
        fails(ErrorClass.AUTHENTICATION, "keycloak.tls", new KeycloakApi(KeycloakTransport.https(address(), "corp", "reader", other,
                directory.resolve("secret"), Duration.ofSeconds(5)), Clock.systemUTC(), Instant.now().plusSeconds(30), 10, 100, Duration.ofMillis(10)));
        assertThat(requests).as("the secret was not sent").isEmpty();
        server.stop(0);
        fails(ErrorClass.UNAVAILABLE, "keycloak.unreachable", trusted);
        server = serve("TLSv1.2");
        fails(ErrorClass.AUTHENTICATION, "keycloak.tls", api(Duration.ofMinutes(1)));
        assertThat(requests).isEmpty();
    }

    @ParameterizedTest
    @ValueSource(strings = {"http://localhost", "https://localhost/auth", "https://u:p@localhost", "https://localhost?x=1", "https://localhost#x", "localhost"})
    void serverMustBeAnOrigin(String server) {
        assertThatThrownBy(() -> KeycloakTransport.https(URI.create(server), "corp", "reader", pki.caCertificate(), directory.resolve("secret"),
                Duration.ofSeconds(1))).isInstanceOf(IllegalArgumentException.class);
    }

    @ParameterizedTest
    @ValueSource(strings = {"", "short", "fifteen-signs-x", "with a space in the middle", "sixteen-signs-\"-and-more", "sixteen-signs-\\-and-more"})
    @DisplayName("A secret that is missing or short is refused, and the refusal doesn't repeat it")
    void secretFile(String secret) throws Exception {
        Path file = Files.writeString(directory.resolve("bad"), secret);
        assertThatThrownBy(() -> KeycloakTransport.https(address(), "corp", "reader", pki.caCertificate(), file, Duration.ofSeconds(1)))
                .isInstanceOf(IllegalArgumentException.class).satisfies(e -> assertThat(secret.isEmpty() || !e.getMessage().contains(secret)).isTrue());
    }

    @ParameterizedTest
    @CsvSource({"request-timeout, never, setting.invalid-request-timeout", "request-timeout, PT0.01S, setting.invalid-request-timeout",
            "request-timeout, PT6M, setting.invalid-request-timeout", "server, http://localhost, setting.invalid-server-or-secret-file",
            "ca-file, ca.pem, setting.invalid-ca-file", "ca-file, /nowhere/ca.pem, setting.invalid-ca-file"})
    void settings(String name, String value, String code) {
        Map<String, String> settings = new HashMap<>(Map.of("server", address().toString(), "realm", "corp", "client-id", "reader", "ca-file",
                pki.caCertificate().toString()));
        settings.put(name, value);
        ConnectorConfiguration c = new ConnectorConfiguration(new ConnectorInstanceId("kc-1"), new SourceSystemKey("kc"), settings);
        assertThatThrownBy(() -> KeycloakConnector.https(c, Clock.systemUTC(), directory.resolve("secret")))
                .isInstanceOfSatisfying(ConnectorException.class, e -> assertThat(e.code()).isEqualTo(code));
    }

    @Test
    @DisplayName("Whether an answer shows the reader's own secret")
    void ownSecret() throws Exception {
        KeycloakTransport t = transport(Duration.ofSeconds(1));
        assertThat(t.showsOwnCredential(("{\"secret\":\"" + SECRET + "\"}").getBytes(StandardCharsets.US_ASCII))).isTrue();
        assertThat(t.showsOwnCredential(SECRET.getBytes(StandardCharsets.US_ASCII))).isTrue();
        assertThat(t.showsOwnCredential(SECRET.substring(1).getBytes(StandardCharsets.US_ASCII))).isFalse();
        assertThat(t.showsOwnCredential(new byte[0])).isFalse();
    }
}
