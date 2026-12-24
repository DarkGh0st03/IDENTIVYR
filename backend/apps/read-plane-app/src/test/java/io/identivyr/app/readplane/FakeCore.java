package io.identivyr.app.readplane;

import com.sun.net.httpserver.HttpsConfigurator;
import com.sun.net.httpserver.HttpsExchange;
import com.sun.net.httpserver.HttpsParameters;
import com.sun.net.httpserver.HttpsServer;
import io.identivyr.platform.security.ServiceIdentity;
import io.identivyr.testsupport.TestServicePki.Store;
import java.io.IOException;
import java.io.InputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.security.KeyStore;
import java.security.cert.X509Certificate;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.Executors;
import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.TrustManagerFactory;

/**
 * A stand-in for the core's ingest listener (JDK HTTPS server, TLS 1.3, client certificate
 * required), recording what it receives and answering scripted statuses. The real listener is
 * tested in the core's own integration tests and in the lab end-to-end run.
 */
public final class FakeCore implements AutoCloseable {

    /** Instead of a status: the request is received and never answered. */
    public static final int LOST = -1;
    /** Instead of a status: the request is received, and answered with the default status after two seconds. */
    public static final int SLOW = -2;

    /** One received request and the peer's service identity. */
    public record Received(String method, String path, String contentType, String body, Optional<String> peer) {
    }

    private final HttpsServer server;
    private final List<Received> received = new ArrayList<>();
    private final Deque<Integer> statuses = new ArrayDeque<>();
    private final Deque<Integer> completions = new ArrayDeque<>();
    private int defaultStatus = 201;
    private String conflict = "{\"error\":\"run-closed\"}";

    private FakeCore(Store serverKey, Store truststore, int port) throws Exception {
        SSLContext context = SSLContext.getInstance("TLSv1.3");
        context.init(keyManagers(serverKey), trustManagers(truststore), null);
        server = HttpsServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), port), 16);
        server.setHttpsConfigurator(new HttpsConfigurator(context) {
            @Override
            public void configure(HttpsParameters params) {
                SSLParameters parameters = getSSLContext().getDefaultSSLParameters();
                parameters.setNeedClientAuth(true);
                parameters.setProtocols(new String[] {"TLSv1.3"});
                params.setSSLParameters(parameters);
            }
        });
        server.createContext("/", exchange -> {
            HttpsExchange https = (HttpsExchange) exchange;
            Optional<String> peer = Optional.empty();
            try {
                peer = ServiceIdentity.of((X509Certificate) https.getSSLSession().getPeerCertificates()[0]);
            } catch (IOException e) {
                // no peer certificate
            }
            String body;
            try (InputStream in = exchange.getRequestBody()) {
                body = new String(in.readAllBytes(), StandardCharsets.UTF_8);
            }
            int status;
            synchronized (this) {
                received.add(new Received(exchange.getRequestMethod(), exchange.getRequestURI().getPath(),
                        exchange.getRequestHeaders().getFirst("Content-Type"), body, peer));
                boolean completion = exchange.getRequestURI().getPath().endsWith("/completion");
                status = completion && !completions.isEmpty() ? completions.removeFirst() : statuses.isEmpty() ? defaultStatus : statuses.removeFirst();
            }
            byte[] response = (status == 409 ? conflict : "{}").getBytes(StandardCharsets.UTF_8);
            if (status == LOST) { // received, and the connection ends without an answer
                exchange.close();
                return;
            }
            if (status == SLOW) {
                try {
                    Thread.sleep(2000);
                } catch (InterruptedException e) {
                    exchange.close();
                    return;
                }
                status = defaultStatus;
            }
            exchange.getResponseHeaders().add("Content-Type", "application/json");
            exchange.sendResponseHeaders(status, response.length);
            exchange.getResponseBody().write(response);
            exchange.close();
        });
        server.setExecutor(Executors.newFixedThreadPool(2));
        server.start();
    }

    public static FakeCore start(Store serverKey, Store truststore) throws Exception {
        return start(serverKey, truststore, 0);
    }

    /** On a port that the test opens again after this core has ended. */
    public static FakeCore start(Store serverKey, Store truststore, int port) throws Exception {
        return new FakeCore(serverKey, truststore, port);
    }

    public URI endpoint() {
        return URI.create("https://127.0.0.1:" + server.getAddress().getPort());
    }

    /** Answers the next requests with these statuses, then with the default. */
    public synchronized FakeCore respond(Integer... next) {
        statuses.addAll(List.of(next));
        return this;
    }

    /** Answers the next completions with these statuses ({@link #LOST}: with nothing), then like any request. */
    public synchronized FakeCore respondToCompletion(Integer... next) {
        completions.addAll(List.of(next));
        return this;
    }

    /** The body of every 409. */
    public synchronized FakeCore conflict(String body) {
        conflict = body;
        return this;
    }

    public synchronized FakeCore respondAlways(int status) {
        defaultStatus = status;
        return this;
    }

    public synchronized List<Received> received() {
        return List.copyOf(received);
    }

    @Override
    public void close() {
        server.stop(0);
        ((java.util.concurrent.ExecutorService) server.getExecutor()).shutdownNow();
    }

    private static javax.net.ssl.KeyManager[] keyManagers(Store store) throws Exception {
        KeyStore keys = KeyStore.getInstance("PKCS12");
        try (InputStream in = Files.newInputStream(store.path())) {
            keys.load(in, store.password());
        }
        KeyManagerFactory kmf = KeyManagerFactory.getInstance("PKIX");
        kmf.init(keys, store.password());
        return kmf.getKeyManagers();
    }

    private static javax.net.ssl.TrustManager[] trustManagers(Store store) throws Exception {
        KeyStore trust = KeyStore.getInstance("PKCS12");
        try (InputStream in = Files.newInputStream(store.path())) {
            trust.load(in, store.password());
        }
        TrustManagerFactory tmf = TrustManagerFactory.getInstance("PKIX");
        tmf.init(trust);
        return tmf.getTrustManagers();
    }
}
