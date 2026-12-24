package io.identivyr.platform.security.metrics;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.Set;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import org.springframework.context.SmartLifecycle;

/**
 * Answers {@code GET /metrics} on a port of its own, on loopback and nowhere else; without a port it does not exist. The
 * ports of the application never serve the measures. There is no sign-in: any process of this computer can read them,
 * and they hold only what {@link Metrics} allows.
 */
final class MetricsListener implements SmartLifecycle {

    private final Metrics metrics;
    private final int port;
    private HttpServer server;
    private ExecutorService thread;

    MetricsListener(Metrics metrics, int port) {
        this.metrics = metrics;
        this.port = port;
    }

    @Override
    public synchronized void start() {
        if (server != null) {
            return;
        }
        try {
            server = HttpServer.create(new InetSocketAddress(InetAddress.getByAddress(new byte[] {127, 0, 0, 1}), port), 4);
        } catch (IOException e) {
            throw new UncheckedIOException("the port of the metrics cannot be opened", e);
        }
        thread = Executors.newSingleThreadExecutor(Thread.ofPlatform().daemon().name("metrics").factory());
        server.setExecutor(thread);
        server.createContext("/", this::answer);
        server.start();
    }

    private void answer(HttpExchange exchange) throws IOException {
        try (exchange) {
            int own = exchange.getLocalAddress().getPort();
            String host = exchange.getRequestHeaders().getFirst("Host");
            // A page in a browser can reach loopback under a name of its own: only the address itself is answered.
            boolean known = host != null && Set.of("127.0.0.1:" + own, "localhost:" + own).contains(host);
            if (!known || !exchange.getRequestURI().toString().equals("/metrics")) {
                exchange.sendResponseHeaders(404, -1);
            } else if (!exchange.getRequestMethod().equals("GET")) {
                exchange.sendResponseHeaders(405, -1);
            } else {
                byte[] body = metrics.text().getBytes(StandardCharsets.UTF_8);
                exchange.getResponseHeaders().set("Content-Type", "text/plain; version=0.0.4; charset=utf-8");
                exchange.getResponseHeaders().set("Cache-Control", "no-store");
                exchange.getResponseHeaders().set("X-Content-Type-Options", "nosniff");
                exchange.sendResponseHeaders(200, body.length);
                exchange.getResponseBody().write(body);
            }
        }
    }

    synchronized int port() {
        return server.getAddress().getPort();
    }

    @Override
    public synchronized void stop() {
        if (server != null) {
            server.stop(0);
            thread.shutdownNow();
            server = null;
        }
    }

    @Override
    public synchronized boolean isRunning() {
        return server != null;
    }
}
