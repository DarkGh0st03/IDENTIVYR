package io.identivyr.app.executor;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpHandler;
import com.sun.net.httpserver.HttpsConfigurator;
import com.sun.net.httpserver.HttpsParameters;
import com.sun.net.httpserver.HttpsServer;
import io.identivyr.testsupport.TestServicePki.Store;
import java.io.InputStream;
import java.net.InetSocketAddress;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.security.KeyStore;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.IntConsumer;
import java.util.concurrent.TimeUnit;
import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.TrustManager;
import javax.net.ssl.TrustManagerFactory;

/**
 * An HTTPS server on a free loopback port for the stand-ins of the authority and the cluster. A test can hold it at a
 * request, before or after the request takes effect, and stop the executor exactly there.
 */
abstract class LocalHttps implements AutoCloseable {

    /** A point where the server waits until released. */
    static final class Hold {
        private final String request;
        private final boolean afterEffect;
        private final CountDownLatch reached = new CountDownLatch(1);
        private final CountDownLatch released = new CountDownLatch(1);

        private Hold(String request, boolean afterEffect) {
            this.request = request;
            this.afterEffect = afterEffect;
        }

        void await() throws InterruptedException {
            if (!reached.await(60, TimeUnit.SECONDS)) {
                throw new AssertionError("the executor never reached " + request);
            }
        }

        void release() {
            released.countDown();
        }

        private void pause() throws InterruptedException {
            reached.countDown();
            released.await(120, TimeUnit.SECONDS);
        }
    }

    record Reply(int status, String body, String location) {

        Reply(int status, String body) {
            this(status, body, null);
        }
    }

    private final HttpsServer server;
    private final ExecutorService threads = Executors.newCachedThreadPool();
    private volatile Hold hold;
    private final AtomicInteger connections = new AtomicInteger();
    /** Runs before the TLS handshake of each connection, with its number. */
    volatile IntConsumer connecting = n -> { };
    /** Every request needs a new connection. */
    volatile boolean closeAfterEach;

    LocalHttps(Store key, Store clientTrust) throws Exception {
        this(key, clientTrust, "127.0.0.1");
    }

    /** @param address a loopback address; the test certificates name only 127.0.0.1 */
    LocalHttps(Store key, Store clientTrust, String address) throws Exception {
        SSLContext context = SSLContext.getInstance("TLS");
        KeyManagerFactory keys = KeyManagerFactory.getInstance("PKIX");
        keys.init(load(key), key.password());
        TrustManager[] trust = null;
        if (clientTrust != null) {
            TrustManagerFactory factory = TrustManagerFactory.getInstance("PKIX");
            factory.init(load(clientTrust));
            trust = factory.getTrustManagers();
        }
        context.init(keys.getKeyManagers(), trust, null);
        server = HttpsServer.create(new InetSocketAddress(address, 0), 16);
        server.setHttpsConfigurator(new HttpsConfigurator(context) {
            @Override
            public void configure(HttpsParameters parameters) {
                connecting.accept(connections.incrementAndGet());
                SSLParameters p = context.getDefaultSSLParameters();
                p.setNeedClientAuth(clientTrust != null);
                parameters.setSSLParameters(p);
            }
        });
        HttpHandler handler = this::serve;
        server.createContext("/", handler);
        server.setExecutor(threads);
        server.start();
    }

    URI endpoint() {
        return URI.create("https://" + server.getAddress().getHostString() + ":" + server.getAddress().getPort());
    }

    /** Holds the next request that begins with this text ("METHOD path"), before or after it takes effect. */
    Hold holdAt(String request, boolean afterEffect) {
        hold = new Hold(request, afterEffect);
        return hold;
    }

    /** Answers a request; null drops the connection without an answer. */
    abstract Reply answer(HttpExchange exchange, String request, String body) throws Exception;

    private void serve(HttpExchange exchange) {
        try (exchange) {
            String request = exchange.getRequestMethod() + " " + exchange.getRequestURI().getRawPath();
            String body = new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8);
            Hold here = hold != null && request.startsWith(hold.request) ? hold : null;
            if (here != null) {
                hold = null;
                if (!here.afterEffect) {
                    here.pause();
                }
            }
            Reply reply;
            synchronized (this) {
                reply = answer(exchange, request, body);
            }
            if (here != null && here.afterEffect) {
                here.pause();
            }
            if (reply == null) {
                return;
            }
            byte[] bytes = reply.body().getBytes(StandardCharsets.UTF_8);
            exchange.getResponseHeaders().add("Content-Type", "application/json");
            if (closeAfterEach) {
                exchange.getResponseHeaders().add("Connection", "close");
            }
            if (reply.location() != null) {
                exchange.getResponseHeaders().add("Location", reply.location());
            }
            exchange.sendResponseHeaders(reply.status(), reply.status() == 204 ? -1 : bytes.length);
            if (reply.status() != 204) {
                exchange.getResponseBody().write(bytes);
            }
        } catch (Exception e) {
            // The client went away, or the test ended.
        }
    }

    @Override
    public void close() {
        server.stop(0);
        threads.shutdownNow();
    }

    private static KeyStore load(Store store) throws Exception {
        KeyStore keys = KeyStore.getInstance("PKCS12");
        try (InputStream in = Files.newInputStream(store.path())) {
            keys.load(in, store.password());
        }
        return keys;
    }
}
