package io.identivyr.platform.security;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatIOException;
import static org.assertj.core.api.Assertions.assertThatIllegalArgumentException;

import com.sun.net.httpserver.HttpServer;
import io.identivyr.testsupport.TestServicePki;
import io.identivyr.testsupport.TestServicePki.Usage;
import io.identivyr.testsupport.TestServicePki.Validity;
import io.identivyr.testsupport.TlsStandIn;
import java.io.IOException;
import java.net.HttpURLConnection;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse.BodyHandlers;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.List;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;
import java.util.stream.Stream;
import javax.net.ssl.HttpsURLConnection;
import javax.net.ssl.SSLSocket;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.boot.test.system.CapturedOutput;
import org.springframework.boot.test.system.OutputCaptureExtension;
import org.springframework.http.HttpMethod;

@ExtendWith(OutputCaptureExtension.class)
class IdentityProviderChannelTest {

    private static final Duration TIMEOUT = Duration.ofSeconds(5);
    private static final String NOT_TRUSTED = "The identity provider is not trusted: ";

    @TempDir
    static Path directory;
    private static TestServicePki pki;

    private final AtomicInteger asked = new AtomicInteger();
    private HttpServer server;

    @BeforeAll
    static void authority() throws IOException {
        pki = TestServicePki.create(directory.resolve("pki"));
    }

    @AfterEach
    void stop() {
        if (server != null) {
            server.stop(0);
        }
    }

    /** The three ways in which the runtimes call the identity provider. */
    private interface Client {
        int status(IdentityProviderChannel channel, URI address) throws IOException;
    }

    private static final Client DIRECT = (channel, address) -> {
        HttpURLConnection connection = channel.connection(address, TIMEOUT);
        try {
            return connection.getResponseCode();
        } catch (IOException e) {
            channel.failed(e);
            throw e;
        } finally {
            connection.disconnect();
        }
    };
    private static final Client SPRING = (channel, address) -> {
        try (var response = channel.requests(TIMEOUT).createRequest(address, HttpMethod.GET).execute()) {
            return response.getStatusCode().value();
        }
    };

    private static final Client JAVA = (channel, address) -> {
        try (HttpClient client = channel.client("p", address, TIMEOUT)) {
            return client.send(HttpRequest.newBuilder(address).timeout(TIMEOUT).build(), BodyHandlers.discarding()).statusCode();
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new IOException(e);
        } catch (IOException e) {
            channel.failed(e);
            throw e;
        }
    };

    /** Those that a single call can refuse: the client of Java is refused before it exists, as at the start. */
    static Stream<Client> whoAsks() {
        return Stream.of(DIRECT, SPRING);
    }

    static Stream<Client> clients() {
        return Stream.of(DIRECT, SPRING, JAVA);
    }

    @ParameterizedTest
    @MethodSource("clients")
    @DisplayName("The certificate of the configured authority, for that name, is accepted, and nothing is written")
    void accepted(Client client, CapturedOutput output) throws Exception {
        URI address = https(pki.issue(null, Usage.SERVER));
        assertThat(client.status(channel(), address)).isEqualTo(200);
        assertThat(client.status(channel(), URI.create(address.toString().replace("localhost", "127.0.0.1")))).isEqualTo(200);
        assertThat(asked).hasValue(2);
        assertThat(output.getAll()).doesNotContain(NOT_TRUSTED);
    }

    static Stream<Arguments> wrong() {
        return clients().flatMap(client -> Stream.of(
                Arguments.of(client, (Certificate) () -> pki.issue(null, Usage.SERVER, Validity.EXPIRED, true), "its certificate has expired"),
                Arguments.of(client, (Certificate) () -> pki.issue(null, Usage.SERVER, Validity.NOT_YET_VALID, true), "its certificate is not valid yet"),
                Arguments.of(client, (Certificate) () -> pki.issue(null, Usage.SERVER, Validity.VALID, false),
                        "its certificate is not from the configured certificate authority"),
                Arguments.of(client, (Certificate) () -> pki.issueForHost("keycloak.example"), "its certificate is for another name"),
                Arguments.of(client, (Certificate) () -> pki.issue("spiffe://identivyr.lab/core", Usage.CLIENT), "its certificate is not acceptable")));
    }

    private interface Certificate {
        TestServicePki.Store get() throws IOException;
    }

    @ParameterizedTest(name = "{2}")
    @MethodSource("wrong")
    @DisplayName("A wrong certificate: no request is sent, and the log says why, once")
    void refused(Client client, Certificate certificate, String reason, CapturedOutput output) throws Exception {
        URI address = https(certificate.get());
        IdentityProviderChannel channel = channel();
        for (int i = 0; i < 3; i++) {
            assertThatIOException().isThrownBy(() -> client.status(channel, address));
        }
        assertThat(asked).hasValue(0);
        assertThat(output.getAll()).containsOnlyOnce(NOT_TRUSTED).containsOnlyOnce(NOT_TRUSTED + reason + ". Nobody can sign in");
    }

    @Test
    @DisplayName("The log says again what is still wrong a minute later, and not before")
    void againAfterAMinute(CapturedOutput output) throws Exception {
        URI address = https(pki.issueForHost("keycloak.example"));
        AtomicLong now = new AtomicLong();
        var channel = new IdentityProviderChannel(pki.caCertificate().toString(), "", now::get);
        for (long second : new long[] {0, 59, 60, 119, 120}) {
            now.set(Duration.ofSeconds(second).toNanos());
            assertThatIOException().isThrownBy(() -> DIRECT.status(channel, address));
        }
        assertThat(output.getAll().lines().filter(l -> l.contains(NOT_TRUSTED))).hasSize(3);
    }

    @Test
    @DisplayName("A client that does not ask to check the name is refused, whatever the certificate")
    void nameNotChecked(CapturedOutput output) throws Exception {
        URI address = https(pki.issue(null, Usage.SERVER));
        var sockets = ((HttpsURLConnection) channel().connection(address, TIMEOUT)).getSSLSocketFactory();
        try (var socket = (SSLSocket) sockets.createSocket("localhost", address.getPort())) {
            assertThatIOException().isThrownBy(socket::startHandshake);
        }
        assertThat(output.getAll()).contains(NOT_TRUSTED + "this program was asked not to check the name in the certificate");
    }

    @Test
    @DisplayName("A connection has a limit of time, for the answer too")
    void limitsOfTime() throws IOException {
        HttpURLConnection connection = channel().connection(URI.create("https://localhost:1"), Duration.ofMillis(1234));
        assertThat(connection.getConnectTimeout()).isEqualTo(1234);
        assertThat(connection.getReadTimeout()).isEqualTo(1234);
    }

    @ParameterizedTest
    @MethodSource("clients")
    @DisplayName("An authority out of date is refused, although its certificates are in date")
    void authorityOutOfDate(Client client, CapturedOutput output) throws Exception {
        for (Validity validity : List.of(Validity.EXPIRED, Validity.NOT_YET_VALID)) {
            TestServicePki old = TestServicePki.create(Files.createTempDirectory(directory, "old"), validity);
            URI address = https(old.issue(null, Usage.SERVER));
            var channel = new IdentityProviderChannel(old.caCertificate().toString(), "");
            assertThatIOException().isThrownBy(() -> client.status(channel, address));
            stop();
        }
        assertThat(asked).hasValue(0);
        assertThat(output.getAll()).contains(NOT_TRUSTED + "the configured certificate authority has expired, or is not valid yet");
    }

    @ParameterizedTest
    @MethodSource("clients")
    @DisplayName("A server that does not speak TLS gets no request")
    void withoutTls(Client client, CapturedOutput output) throws Exception {
        URI plain = http();
        assertThatIOException().isThrownBy(() -> client.status(channel(), URI.create(plain.toString().replace("http:", "https:"))));
        assertThat(asked).hasValue(0);
        assertThat(output.getAll()).containsOnlyOnce(NOT_TRUSTED + "it does not speak TLS as required");
    }

    @ParameterizedTest
    @MethodSource("whoAsks")
    @DisplayName("Plain HTTP only if it was chosen, and a server that is only stopped is no matter of trust")
    void plainHttp(Client client, CapturedOutput output) throws Exception {
        URI address = http();
        assertThatIOException().isThrownBy(() -> client.status(channel(), address));
        assertThat(asked).hasValue(0);
        var chosen = new IdentityProviderChannel(null, "loopback");
        assertThat(client.status(chosen, address)).isEqualTo(200);
        stop();
        assertThatIOException().isThrownBy(() -> client.status(chosen, address));
        assertThat(output.getAll()).doesNotContain(NOT_TRUSTED);
    }

    @ParameterizedTest
    @MethodSource("clients")
    @DisplayName("A redirect is not followed")
    void redirect(Client client) throws Exception {
        URI address = http();
        assertThat(client.status(new IdentityProviderChannel("", "loopback"), address.resolve("/elsewhere"))).isEqualTo(302);
        assertThat(asked).hasValue(1);
    }

    @Test
    @DisplayName("The certificate can change while the program runs, within the same authority")
    void renewed() throws Exception {
        IdentityProviderChannel channel = channel();
        assertThat(DIRECT.status(channel, https(pki.issue(null, Usage.SERVER)))).isEqualTo(200);
        stop();
        assertThat(DIRECT.status(channel, https(pki.issue(null, Usage.SERVER)))).isEqualTo(200);
    }

    @Test
    @DisplayName("At the start: https needs the authority, http must be chosen and local, and nothing is less protected than the issuer")
    void addresses() {
        URI https = URI.create("https://keycloak.example/realms/a");
        URI http = URI.create("http://localhost:8180/realms/a");
        var tls = channel();
        var plain = new IdentityProviderChannel(null, "loopback");
        tls.require("p", https, https);
        plain.require("p", http, http);
        plain.require("p", URI.create("http://127.0.0.1:1/a"), http);
        plain.require("p", URI.create("http://[::1]:1/a"), http);
        assertThatIllegalArgumentException().isThrownBy(() -> plain.require("p", https, https)).withMessageContaining("identivyr.identity-provider.ca-file");
        assertThatIllegalArgumentException().isThrownBy(() -> tls.require("p", http, http)).withMessageContaining("identivyr.identity-provider.plain-http=loopback");
        for (String elsewhere : List.of("http://keycloak.example/a", "http://10.0.0.1/a", "http://localhost.example/a", "ftp://localhost/a", "/a")) {
            assertThatIllegalArgumentException().as(elsewhere).isThrownBy(() -> plain.require("p", URI.create(elsewhere), http)).withMessage("p must use https");
        }
        var both = new IdentityProviderChannel(pki.caCertificate().toString(), "loopback");
        assertThatIllegalArgumentException().isThrownBy(() -> both.require("p", http, https)).withMessage("p must use https, as the issuer does");
    }

    @ParameterizedTest
    @ValueSource(strings = {"true", "yes", "LOOPBACK", "any", "*"})
    @DisplayName("Plain HTTP has one value")
    void plainHttpValues(String value) {
        assertThatIllegalArgumentException().isThrownBy(() -> new IdentityProviderChannel(null, value));
    }

    @Test
    @DisplayName("The file holds one certificate, of an authority")
    void authorityFile() throws Exception {
        Path none = directory.resolve("none.pem");
        Path empty = Files.writeString(directory.resolve("empty.pem"), "");
        Path text = Files.writeString(directory.resolve("text.pem"), "not a certificate");
        String ca = Files.readString(pki.caCertificate());
        Path two = Files.writeString(directory.resolve("two.pem"), ca + ca);
        pki.issue(null, Usage.SERVER);
        Path leaf;
        try (var files = Files.list(directory.resolve("pki"))) {
            leaf = files.filter(f -> f.getFileName().toString().matches("leaf-[0-9]+\\.pem")).findFirst().orElseThrow();
        }
        URI address = URI.create("https://localhost/a");
        assertThatIllegalArgumentException().isThrownBy(() -> new IdentityProviderChannel(none.toString(), null).require("p", address, address))
                .withMessageContaining("identivyr.identity-provider.ca-file").withMessageEndingWith("there is no file " + none);
        for (Path wrong : List.of(empty, text, two, leaf)) {
            assertThatIllegalArgumentException().as(wrong.toString()).isThrownBy(() -> new IdentityProviderChannel(wrong.toString(), null))
                    .withMessageContaining("identivyr.identity-provider.ca-file");
        }
    }

    // --- helpers

    private static IdentityProviderChannel channel() {
        return new IdentityProviderChannel(pki.caCertificate().toString(), null);
    }

    private URI http() throws IOException {
        return start(HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0), "http");
    }

    private URI https(TestServicePki.Store certificate) throws Exception {
        return start(TlsStandIn.create(certificate), "https");
    }

    private URI start(HttpServer created, String scheme) {
        server = created;
        server.createContext("/", exchange -> {
            asked.incrementAndGet();
            if (exchange.getRequestURI().getPath().equals("/elsewhere")) {
                exchange.getResponseHeaders().set("Location", "/");
                exchange.sendResponseHeaders(302, -1);
            } else {
                exchange.sendResponseHeaders(200, -1);
            }
            exchange.close();
        });
        server.start();
        return URI.create(scheme + "://localhost:" + server.getAddress().getPort() + "/");
    }
}
