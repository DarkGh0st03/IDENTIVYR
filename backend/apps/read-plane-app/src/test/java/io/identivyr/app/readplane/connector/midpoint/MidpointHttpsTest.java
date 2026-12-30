package io.identivyr.app.readplane.connector.midpoint;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.assertj.core.api.Assertions.catchThrowableOfType;

import com.sun.net.httpserver.HttpsConfigurator;
import com.sun.net.httpserver.HttpsParameters;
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
import java.util.Arrays;
import java.util.Base64;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CopyOnWriteArrayList;
import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLParameters;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;

/** The transport of the product against a server that speaks HTTPS: where the password goes, and what is asked again. */
@Timeout(60)
class MidpointHttpsTest {

    private static final String PASSWORD = "a-password+with/signs=0123";
    private static final String BASIC = "Basic " + Base64.getEncoder().encodeToString(("reader:" + PASSWORD).getBytes(StandardCharsets.US_ASCII));
    private static final byte[] EMPTY = FakeMidpoint.list(List.of(), 0).body();

    private record Request(String method, String address, String authorization, String type, String body) {
    }

    private record Reply(int status, Map<String, String> headers, byte[] body) {
        static Reply of(int status, String... headers) {
            return new Reply(status, headers.length == 0 ? Map.of() : Map.of(headers[0], headers[1]), new byte[0]);
        }
    }

    private static final Reply FINE = new Reply(200, Map.of("X-Total-Count", "0"), EMPTY);

    @TempDir
    Path directory;
    private TestServicePki pki;
    private HttpsServer server;
    private final List<Request> requests = new CopyOnWriteArrayList<>();
    private volatile List<Reply> replies = List.of();
    private volatile Duration delay = Duration.ZERO;

    @BeforeEach
    void start() throws Exception {
        pki = TestServicePki.create(directory.resolve("pki"));
        Files.writeString(directory.resolve("password"), PASSWORD + "\n");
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
            public void configure(HttpsParameters p) {
                SSLParameters only = tls.getDefaultSSLParameters();
                only.setProtocols(new String[] {protocol});
                p.setSSLParameters(only);
            }
        });
        s.createContext("/", exchange -> {
            requests.add(new Request(exchange.getRequestMethod(), exchange.getRequestURI().toString(), exchange.getRequestHeaders().getFirst("Authorization"),
                    exchange.getRequestHeaders().getFirst("Content-Type"), new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8)));
            Reply reply = requests.size() <= replies.size() ? replies.get(requests.size() - 1) : FINE;
            try {
                Thread.sleep(delay);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
            reply.headers().forEach(exchange.getResponseHeaders()::add);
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

    private MidpointApi api(Path authority, Duration timeout, Duration left) throws Exception {
        return new MidpointApi(MidpointTransport.https(address(), "reader", authority, directory.resolve("password"), timeout), Clock.systemUTC(),
                Instant.now().plus(left), 10, 100, Duration.ofMillis(10));
    }

    private MidpointApi api(Duration left) throws Exception {
        return api(pki.caCertificate(), Duration.ofSeconds(10), left);
    }

    private static MidpointApi.Page people(MidpointApi api) throws ConnectorException {
        return api.search(Question.people(0, 10), Shape.of("oid"));
    }

    private void fails(ErrorClass errorClass, String code, MidpointApi api) {
        ConnectorException e = catchThrowableOfType(ConnectorException.class, () -> people(api));
        assertThat(e).as(code).isNotNull();
        assertThat(e.code()).isEqualTo(code);
        assertThat(e.errorClass()).isEqualTo(errorClass);
        assertThat(e.toString()).doesNotContain(PASSWORD, BASIC);
    }

    @Test
    @DisplayName("The password goes in a header of each request to the server, and the question in the body")
    void wherePartsGo() throws Exception {
        MidpointApi api = api(Duration.ofMinutes(1));
        assertThat(people(api)).isEqualTo(new MidpointApi.Page(List.of(), 0));
        replies = List.of(FINE, new Reply(200, Map.of(), "{\"user\":{\"oid\":\"x\"}}".getBytes(StandardCharsets.US_ASCII)));
        assertThat(api.self(Shape.of("oid")).text("oid")).contains("x");
        assertThat(requests).containsExactly(
                new Request("POST", "/midpoint/ws/rest/users/search?returnTotalCount=true", BASIC, "application/json",
                        "{\"query\":{\"paging\":{\"orderBy\":\"name\",\"offset\":0,\"maxSize\":10}}}"),
                new Request("GET", "/midpoint/ws/rest/self", BASIC, null, ""));
    }

    @Test
    @DisplayName("A redirect is not followed: the password would go where the server says")
    void redirects() throws Exception {
        replies = List.of(Reply.of(307, "Location", address() + "/elsewhere"));
        fails(ErrorClass.INVALID_SOURCE_DATA, "midpoint.unexpected-status", api(Duration.ofMinutes(1)));
        assertThat(requests).hasSize(1);
    }

    @ParameterizedTest
    @CsvSource({"429, midpoint.throttled", "503, midpoint.server-error", "500, midpoint.server-error"})
    @DisplayName("Refused for the moment: asked again, not before the time the server names; always refused, three times and then the cause")
    void refusals(int status, String code) throws Exception {
        replies = List.of(Reply.of(status, "Retry-After", "1"));
        long start = System.nanoTime();
        assertThat(people(api(Duration.ofMinutes(1))).total()).isZero();
        assertThat(Duration.ofNanos(System.nanoTime() - start)).isGreaterThanOrEqualTo(Duration.ofSeconds(1));
        assertThat(requests).hasSize(2);
        requests.clear();
        replies = List.of(Reply.of(status), Reply.of(status), Reply.of(status));
        fails(ErrorClass.UNAVAILABLE, code, api(Duration.ofMinutes(1)));
        assertThat(requests).hasSize(3);
        requests.clear();
        replies = List.of(Reply.of(status, "Retry-After", "120"));
        fails(ErrorClass.UNAVAILABLE, code, api(Duration.ofSeconds(30)));
        assertThat(requests).as("a wait that passes the deadline is not waited for").hasSize(1);
    }

    @ParameterizedTest
    @CsvSource({"401, midpoint.unauthenticated, AUTHENTICATION", "403, midpoint.forbidden, AUTHORIZATION"})
    @DisplayName("A wrong password is tried once: more would lock the reader")
    void once(int status, String code, ErrorClass errorClass) throws Exception {
        replies = List.of(Reply.of(status));
        fails(errorClass, code, api(Duration.ofMinutes(1)));
        assertThat(requests).hasSize(1);
    }

    @Test
    @DisplayName("An answer over the limit is refused, and not asked for again; one at the limit is read")
    void tooLarge() throws Exception {
        byte[] body = Arrays.copyOf(EMPTY, MidpointTransport.MAX_BODY_BYTES + 1);
        Arrays.fill(body, EMPTY.length, body.length, (byte) ' ');
        replies = List.of(new Reply(200, Map.of("X-Total-Count", "0"), body));
        fails(ErrorClass.LIMIT_EXCEEDED, "midpoint.answer-too-large", api(Duration.ofMinutes(1)));
        assertThat(requests).hasSize(1);
        requests.clear();
        replies = List.of(new Reply(200, Map.of("X-Total-Count", "0"), Arrays.copyOf(body, MidpointTransport.MAX_BODY_BYTES)));
        assertThat(people(api(Duration.ofMinutes(1))).total()).isZero();
    }

    @Test
    @DisplayName("Cut in the middle, and slower than the limit: said as such, and nothing is taken for an answer")
    void cutAndSlow() throws Exception {
        replies = List.of(new Reply(200, Map.of("X-Total-Count", "0"), Arrays.copyOf(EMPTY, EMPTY.length / 2)));
        fails(ErrorClass.INVALID_SOURCE_DATA, "midpoint.invalid-response", api(Duration.ofMinutes(1)));
        replies = List.of();
        delay = Duration.ofSeconds(2);
        fails(ErrorClass.TIMEOUT, "midpoint.timeout", api(pki.caCertificate(), Duration.ofMillis(300), Duration.ofSeconds(30)));
    }

    @Test
    @DisplayName("An authority that is not the trusted one, nobody there, and an older TLS: the password is not sent")
    void connections() throws Exception {
        MidpointApi trusted = api(Duration.ofMinutes(1));
        Path other = TestServicePki.create(directory.resolve("other")).caCertificate();
        fails(ErrorClass.AUTHENTICATION, "midpoint.tls", api(other, Duration.ofSeconds(5), Duration.ofSeconds(30)));
        server.stop(0);
        fails(ErrorClass.UNAVAILABLE, "midpoint.unreachable", trusted);
        server = serve("TLSv1.2");
        fails(ErrorClass.AUTHENTICATION, "midpoint.tls", api(Duration.ofMinutes(1)));
        assertThat(requests).isEmpty();
    }

    @ParameterizedTest
    @ValueSource(strings = {"http://localhost", "https://localhost/midpoint", "https://u:p@localhost", "https://localhost?x=1", "https://localhost#x", "localhost"})
    void serverMustBeAnOrigin(String server) {
        assertThatThrownBy(() -> MidpointTransport.https(URI.create(server), "reader", pki.caCertificate(), directory.resolve("password"),
                Duration.ofSeconds(1))).isInstanceOf(IllegalArgumentException.class);
    }

    @ParameterizedTest
    @ValueSource(strings = {"", "short", "fifteen-signs-x", "with a space in the middle"})
    @DisplayName("A password that is missing or short is refused, and the refusal doesn't repeat it")
    void passwordFile(String password) throws Exception {
        Path file = Files.writeString(directory.resolve("bad"), password);
        assertThatThrownBy(() -> MidpointTransport.https(address(), "reader", pki.caCertificate(), file, Duration.ofSeconds(1)))
                .isInstanceOf(IllegalArgumentException.class).satisfies(e -> assertThat(password.isEmpty() || !e.getMessage().contains(password)).isTrue());
    }

    @ParameterizedTest
    @CsvSource({"request-timeout, never, setting.invalid-request-timeout", "request-timeout, PT0.01S, setting.invalid-request-timeout",
            "request-timeout, PT6M, setting.invalid-request-timeout", "server, http://localhost, setting.invalid-server-or-password-file",
            "user, a:b, setting.invalid-user", "directory-resource, x, setting.invalid-directory-resource"})
    void settings(String name, String value, String code) {
        Map<String, String> settings = new HashMap<>(Map.of("server", address().toString(), "user", "reader", "ca-file", pki.caCertificate().toString(),
                "directory-resource", FakeMidpoint.DIRECTORY));
        settings.put(name, value);
        ConnectorConfiguration c = new ConnectorConfiguration(new ConnectorInstanceId("mp-1"), new SourceSystemKey("mp"), settings);
        assertThatThrownBy(() -> MidpointConnector.https(c, Clock.systemUTC(), directory.resolve("password")))
                .isInstanceOfSatisfying(ConnectorException.class, e -> assertThat(e.code()).isEqualTo(code));
    }
}
