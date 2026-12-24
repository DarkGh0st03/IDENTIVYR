package io.identivyr.app.executor;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatIOException;

import com.sun.net.httpserver.HttpExchange;
import io.identivyr.app.executor.http.BoundedHttp;
import io.identivyr.testsupport.TestServicePki.Store;
import java.io.InputStream;
import java.nio.file.Files;
import java.security.KeyStore;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import javax.net.ssl.SSLContext;
import javax.net.ssl.TrustManagerFactory;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/** What every connection of the executor refuses, whoever is at the other end. */
class BoundedHttpTest {

    private static final int MEBIBYTE = 1024 * 1024;

    /** Gives the same answer to every request. */
    private static final class Server extends LocalHttps {
        private final Reply reply;
        final List<String> requests = new ArrayList<>();

        Server(String address, Reply reply) throws Exception {
            super(ExecutorHarness.Pki.get().cluster, null, address);
            this.reply = reply;
        }

        @Override
        Reply answer(HttpExchange exchange, String request, String body) {
            requests.add(request);
            return reply;
        }
    }

    private static BoundedHttp client(LocalHttps server) throws Exception {
        Store trust = ExecutorHarness.Pki.get().pki.truststore();
        KeyStore authorities = KeyStore.getInstance("PKCS12");
        try (InputStream in = Files.newInputStream(trust.path())) {
            authorities.load(in, trust.password());
        }
        TrustManagerFactory factory = TrustManagerFactory.getInstance("PKIX");
        factory.init(authorities);
        SSLContext tls = SSLContext.getInstance("TLS");
        tls.init(null, factory.getTrustManagers(), null);
        return new BoundedHttp(server.endpoint(), tls, Duration.ofSeconds(10), "TLSv1.3");
    }

    @Test
    @DisplayName("A redirect is an answer, not an order: the request, and its token, go nowhere else")
    void redirect() throws Exception {
        try (Server elsewhere = new Server("127.0.0.1", new LocalHttps.Reply(200, "{}"));
                Server server = new Server("127.0.0.1", new LocalHttps.Reply(307, "{}", elsewhere.endpoint() + "/taken"))) {
            BoundedHttp client = client(server);
            assertThat(client.send(client.request("/path").GET().build()).status()).isEqualTo(307);
            assertThat(elsewhere.requests).isEmpty();
        }
    }

    @Test
    @DisplayName("A trusted certificate for another host is refused before anything is sent")
    void otherHost() throws Exception {
        try (Server server = new Server("127.0.0.2", new LocalHttps.Reply(200, "{}"))) {
            BoundedHttp client = client(server);
            assertThatIOException().isThrownBy(() -> client.send(client.request("/path").GET().build()))
                    .withRootCauseInstanceOf(java.security.cert.CertificateException.class);
            assertThat(server.requests).isEmpty();
        }
    }

    @Test
    @DisplayName("An answer of more than one mebibyte is no answer")
    void bodyLimit() throws Exception {
        try (Server full = new Server("127.0.0.1", new LocalHttps.Reply(200, "x".repeat(MEBIBYTE)));
                Server over = new Server("127.0.0.1", new LocalHttps.Reply(200, "x".repeat(MEBIBYTE + 1)))) {
            BoundedHttp client = client(full);
            assertThat(client.send(client.request("/path").GET().build()).body()).hasSize(MEBIBYTE);
            BoundedHttp other = client(over);
            assertThatIOException().isThrownBy(() -> other.send(other.request("/path").GET().build()));
        }
    }
}
