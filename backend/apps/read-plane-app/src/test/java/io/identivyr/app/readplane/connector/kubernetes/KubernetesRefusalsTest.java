package io.identivyr.app.readplane.connector.kubernetes;

import static org.assertj.core.api.Assertions.assertThat;

import com.sun.net.httpserver.HttpsConfigurator;
import com.sun.net.httpserver.HttpsServer;
import io.identivyr.app.readplane.connector.kubernetes.KubernetesApi.Failure;
import io.identivyr.app.readplane.connector.kubernetes.KubernetesApi.Found;
import io.identivyr.app.readplane.connector.kubernetes.KubernetesApi.GetFailed;
import io.identivyr.app.readplane.connector.kubernetes.KubernetesApi.GetRead;
import io.identivyr.observation.ErrorClass;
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
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Optional;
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

/** An API server that asks to wait: {@code Retry-After}, over the transport of the product. */
@Timeout(60)
class KubernetesRefusalsTest {

    private static final Duration BACKOFF = Duration.ofMillis(10);

    @TempDir
    Path directory;
    private HttpsServer server;
    private KubernetesTransport transport;
    private final List<Long> requests = new CopyOnWriteArrayList<>();
    /** The answers before the good one: the status, and the header if there is one. */
    private volatile List<String[]> refusals = List.of();

    @BeforeEach
    void start() throws Exception {
        TestServicePki pki = TestServicePki.create(directory.resolve("pki"));
        Store store = pki.issue(null, TestServicePki.Usage.SERVER);
        KeyStore keys = KeyStore.getInstance("PKCS12");
        try (InputStream in = Files.newInputStream(store.path())) {
            keys.load(in, store.password());
        }
        KeyManagerFactory kmf = KeyManagerFactory.getInstance("PKIX");
        kmf.init(keys, store.password());
        SSLContext tls = SSLContext.getInstance("TLSv1.3");
        tls.init(kmf.getKeyManagers(), null, null);
        server = HttpsServer.create(new InetSocketAddress(InetAddress.getByName("localhost"), 0), 0);
        server.setHttpsConfigurator(new HttpsConfigurator(tls));
        server.createContext("/", exchange -> {
            requests.add(System.nanoTime());
            String[] refusal = requests.size() <= refusals.size() ? refusals.get(requests.size() - 1) : null;
            if (refusal != null && refusal[1] != null) {
                exchange.getResponseHeaders().add("Retry-After", refusal[1]);
            }
            byte[] body = "{\"kind\":\"Status\"}".getBytes(StandardCharsets.US_ASCII);
            exchange.sendResponseHeaders(refusal == null ? 200 : Integer.parseInt(refusal[0]), body.length);
            exchange.getResponseBody().write(body);
            exchange.close();
        });
        server.start();
        transport = KubernetesTransport.https(URI.create("https://localhost:" + server.getAddress().getPort()), pki.caCertificate(),
                Files.writeString(directory.resolve("token"), "not-a-real-token"), Duration.ofSeconds(10));
    }

    @AfterEach
    void stop() {
        server.stop(0);
    }

    private GetRead get(Duration left) throws Exception {
        return new KubernetesApi(transport, Clock.systemUTC(), Instant.now().plus(left), 10, 10, BACKOFF).get("/api/v1/namespaces/x");
    }

    private Duration between(int first, int second) {
        return Duration.ofNanos(requests.get(second) - requests.get(first));
    }

    @ParameterizedTest
    @CsvSource({"429", "503"})
    @DisplayName("The server is not asked again before the time it asks for; the next refusal has a time of its own")
    void theWaitIsTheServers(String status) throws Exception {
        refusals = List.of(new String[] {status, "2"}, new String[] {status, null});
        assertThat(get(Duration.ofMinutes(1))).isInstanceOf(Found.class);
        assertThat(requests).hasSize(3);
        assertThat(between(0, 1)).isGreaterThanOrEqualTo(Duration.ofSeconds(2));
        assertThat(between(1, 2)).isLessThan(Duration.ofSeconds(2));
    }

    @Test
    @DisplayName("A time that passes the deadline of the run is not waited for: the cause is said at once, and the server left alone")
    void theDeadlineIsKept() throws Exception {
        refusals = List.<String[]>of(new String[] {"429", "120"});
        long start = System.nanoTime();
        assertThat(get(Duration.ofSeconds(60))).isEqualTo(new GetFailed(new Failure(ErrorClass.UNAVAILABLE, "kubernetes.throttled")));
        assertThat(Duration.ofNanos(System.nanoTime() - start)).isLessThan(Duration.ofSeconds(30));
        assertThat(requests).hasSize(1);
    }

    @Test
    @DisplayName("The connector's own wait stays the shortest one, and a time counts for the next request only")
    void theOwnWait() throws Exception {
        List<Long> asked = new ArrayList<>();
        KubernetesTransport lost = path -> {
            asked.add(System.nanoTime());
            if (asked.size() == 1) {
                return new KubernetesTransport.Response(429, new byte[0], Duration.ofSeconds(2));
            }
            throw new IOException("the connection was lost");
        };
        Duration own = Duration.ofMillis(200);
        assertThat(new KubernetesApi(lost, Clock.systemUTC(), Instant.now().plusSeconds(60), 10, 10, own).get("/api/v1/namespaces/x"))
                .isEqualTo(new GetFailed(new Failure(ErrorClass.UNAVAILABLE, "kubernetes.io-error")));
        assertThat(asked).hasSize(3);
        assertThat(Duration.ofNanos(asked.get(1) - asked.get(0))).isGreaterThanOrEqualTo(Duration.ofSeconds(2));
        assertThat(Duration.ofNanos(asked.get(2) - asked.get(1))).isBetween(own.multipliedBy(2), Duration.ofMillis(1900));
    }

    @Test
    @DisplayName("Always refused: three requests, then the cause")
    void alwaysRefused() throws Exception {
        refusals = Collections.nCopies(9, new String[] {"429", "0"});
        assertThat(get(Duration.ofMinutes(1))).isEqualTo(new GetFailed(new Failure(ErrorClass.UNAVAILABLE, "kubernetes.throttled")));
        assertThat(requests).hasSize(KubernetesApi.REQUEST_ATTEMPTS);
    }

    @ParameterizedTest
    @CsvSource(delimiter = '|', nullValues = "none", value = {"none|0", "7|7", "' 7 '|7", "-1|0", "1.5|0", "Thu, 24 Dec 2026 09:00:00 GMT|0", "''|0",
            "999999999|999999999", "99999999999999999999|0"})
    @DisplayName("Only a whole number of seconds is a time; anything else is as if the server had said nothing")
    void theHeader(String header, long seconds) throws IOException {
        assertThat(KubernetesTransport.Response.retryAfter(Optional.ofNullable(header))).isEqualTo(Duration.ofSeconds(seconds));
    }
}
